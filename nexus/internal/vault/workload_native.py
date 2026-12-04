"""Install the owned Vault connector for one selected systemd service."""

import base64
import fcntl
import http.client
import json
import os
import pwd
import re
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
from contextlib import closing
from pathlib import Path


def systemctl(*args, capture=False, check=True):
    return subprocess.run(
        ["systemctl", *args],
        stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        text=True,
        timeout=20,
        check=check,
    )


def directory(path, mode, owner=0, group=0, *, preserve=False):
    try:
        path.mkdir(mode=mode)
    except FileExistsError:
        pass
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if info.st_uid not in {0, owner} or stat.S_IMODE(info.st_mode) & 0o022:
            raise ValueError("unsafe connector directory")
        if not preserve:
            os.fchown(fd, owner, group)
            os.fchmod(fd, mode)
    finally:
        os.close(fd)


def control_file(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(file.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != 0
            or info.st_nlink != 1
            or info.st_mode & 0o022
            or info.st_size > 8192
        ):
            raise ValueError("unsafe connector control file")
        return file.read(8193)


def owned_file(path, data, mode, owner=0, group=0):
    try:
        info = path.lstat()
    except FileNotFoundError:
        pass
    else:
        if not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_nlink != 1:
            raise ValueError("unsafe connector file")
    fd, pending = tempfile.mkstemp(prefix=".nexus-vault-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(data)
            file.flush()
            os.fchown(file.fileno(), owner, group)
            os.fchmod(file.fileno(), mode)
            os.fsync(file.fileno())
        os.replace(pending, path)
    finally:
        Path(pending).unlink(missing_ok=True)


def unit_account(unit):
    raw = systemctl(
        "show",
        "-p",
        "Id",
        "-p",
        "LoadState",
        "-p",
        "User",
        "-p",
        "DynamicUser",
        "--",
        unit,
        capture=True,
    ).stdout
    fields = dict(line.split("=", 1) for line in raw.splitlines() if "=" in line)
    if (
        fields.get("Id") != unit
        or fields.get("LoadState") != "loaded"
        or fields.get("DynamicUser") != "no"
    ):
        raise ValueError("unsupported systemd workload")
    name = fields.get("User", "")
    user = pwd.getpwuid(int(name)) if name.isdecimal() else pwd.getpwnam(name)
    if user.pw_uid in {0, 65534}:
        raise ValueError("the workload requires a dedicated account")
    return user


def probe(path, user, port, secret):
    # Read the same files the application will use under its effective UID.
    pid = os.fork()
    if pid == 0:
        try:
            os.setgroups([])
            os.setgid(user.pw_gid)
            os.setuid(user.pw_uid)
            context = ssl.create_default_context(cafile=str(path / "trust.pem"))
            context.minimum_version = ssl.TLSVersion.TLSv1_3
            context.load_cert_chain(path / "client.pem", path / "client-key.pem")
            with closing(
                http.client.HTTPSConnection(
                    "127.0.0.1", port, timeout=5, context=context
                )
            ) as connection:
                connection.request("GET", "/v1/nexus/data/" + secret)
                result = connection.getresponse()
                limit = (1 << 20) + 4096
                os._exit(
                    0
                    if result.status == 200 and 0 < len(result.read(limit + 1)) <= limit
                    else 1
                )
        except (OSError, ValueError, http.client.HTTPException):
            os._exit(1)
    if os.waitpid(pid, 0)[1] != 0:
        raise ValueError("workload TLS check failed")


def main(request):
    if os.geteuid() != 0:
        raise ValueError("administrator rights are required")
    identity, unit, action = (request[key] for key in ("id", "unit", "action"))
    if (
        not re.fullmatch(r"[a-f0-9]{32}", identity)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.@:-]{0,125}\.service", unit)
        or unit.startswith("nexus-vault-")
    ):
        raise ValueError("invalid workload binding")
    secret, port = request["path"], request["port"]
    if len(secret) > 1024 or any(
        not re.fullmatch(r"[A-Za-z0-9_@.-]+", part) or part in {".", ".."}
        for part in secret.split("/")
    ):
        raise ValueError("invalid workload secret path")
    if type(port) is not int or not 1024 <= port <= 65535:
        raise ValueError("invalid workload port")
    revision = request["revision"]
    if type(revision) is not int or not 1 <= revision <= 2**31 - 1:
        raise ValueError("invalid connection revision")
    if action == "inspect":
        unit_account(unit)
        print(json.dumps({"architecture": os.uname().machine}))
        return

    persistent = Path("/var/lib/nexus-vault")
    root = persistent / identity
    directory(persistent, 0o755)
    directory(root, 0o711)
    lock = os.open(root / "lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        configure(request, root, revision)
    finally:
        os.close(lock)


def configure(request, root, revision):
    identity, unit, action = (request[key] for key in ("id", "unit", "action"))
    secret, port = request["path"], request["port"]
    control = pwd.getpwuid(int(os.environ.get("SUDO_UID", "0")))
    app = root / "app"
    sockets = Path("/run/nexus-vault")
    sockdir = sockets / identity
    service = "nexus-vault-" + identity + ".service"
    units = Path("/etc/systemd/system")
    bridge_unit = units / service
    dropins = units / (unit + ".d")
    dropin = dropins / ("90-nexus-vault-" + identity + ".conf")
    marker = (identity + "\n" + unit + "\n" + str(port) + "\n").encode()
    ownership = control_file(root / "owner")
    if ownership is not None and ownership != marker:
        raise ValueError("connector owner mismatch")
    if control_file(root / "retired") is not None and action != "remove":
        raise ValueError("connection has been revoked")
    block = f"""# Nexus Vault connection {identity}
[Service]
Environment=VAULT_ADDR=https://127.0.0.1:{port}
Environment=VAULT_CACERT={app}/trust.pem
Environment=VAULT_CLIENT_CERT={app}/client.pem
Environment=VAULT_CLIENT_KEY={app}/client-key.pem
Environment=VAULT_SECRET_PATH=nexus/data/{secret}
""".encode()
    prepared = int(control_file(root / "prepared") or b"0")
    revision_bytes = str(revision).encode()

    if action == "prepare":
        user = unit_account(unit)
        if revision < prepared:
            raise ValueError("connection has been replaced")
        if ownership is None:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
                listener.bind(("127.0.0.1", port))
            owned_file(root / "owner", marker, 0o600)
        owned_file(root / "prepared", revision_bytes, 0o600)
        directory(app, 0o700, user.pw_uid, user.pw_gid)
        directory(sockets, 0o755)
        directory(sockdir, 0o700, control.pw_uid, control.pw_gid)
        binary = base64.b64decode(request["binary"], validate=True)
        if len(binary) > 16 * 1024 * 1024 or not binary.startswith(b"\x7fELF"):
            raise ValueError("invalid connector binary")
        owned_file(root / "bridge", binary, 0o755)
        for name, field in (
            ("trust.pem", "trust"),
            ("client.pem", "clientCert"),
            ("client-key.pem", "clientKey"),
        ):
            data = base64.b64decode(request[field], validate=True)
            if len(data) > 4096 or not data.startswith(b"-----BEGIN "):
                raise ValueError("invalid workload identity")
            owned_file(app / name, data, 0o600, user.pw_uid, user.pw_gid)
        bridge_configuration = f"""[Unit]
Description=Nexus Vault connection {identity}
After=network.target

[Service]
User={control.pw_uid}
Group={control.pw_gid}
ExecStart={root}/bridge {identity} {port}
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX AF_INET
UMask=0077

[Install]
WantedBy=multi-user.target
"""
        existing = control_file(bridge_unit)
        if existing is not None and existing != bridge_configuration.encode():
            raise ValueError("connector unit ownership mismatch")
        owned_file(root / "bridge-unit", bridge_configuration.encode(), 0o600)
        owned_file(bridge_unit, bridge_configuration.encode(), 0o644)
        systemctl("daemon-reload")
        systemctl("enable", "--now", "--", service)
    elif action == "activate":
        if revision != prepared:
            raise ValueError("connection has been replaced")
        probe(app, unit_account(unit), port, secret)
        directory(dropins, 0o755, preserve=True)
        existing = control_file(dropin)
        if existing is not None and existing != block:
            raise ValueError("workload drop-in ownership mismatch")
        if control_file(root / "dispatched") == revision_bytes:
            if control_file(root / "applied") != revision_bytes:
                raise ValueError("the workload restart requires inspection")
        else:
            owned_file(dropin, block, 0o644)
            systemctl("daemon-reload")
            owned_file(root / "dispatched", revision_bytes, 0o600)
            systemctl("try-restart", "--", unit)
            owned_file(root / "applied", revision_bytes, 0o600)
    elif action == "remove":
        existing_unit = control_file(bridge_unit)
        if existing_unit is not None and existing_unit != control_file(
            root / "bridge-unit"
        ):
            raise ValueError("connector unit ownership mismatch")
        if dropins.exists():
            directory(dropins, 0o755, preserve=True)
        existing = control_file(dropin)
        if existing is not None and existing != block:
            raise ValueError("workload drop-in ownership mismatch")
        owned_file(root / "owner", marker, 0o600)
        owned_file(root / "retired", marker, 0o600)
        if existing_unit is not None:
            systemctl("disable", "--now", "--", service)
            bridge_unit.unlink(missing_ok=True)
        if existing is not None:
            dropin.unlink()
        systemctl("daemon-reload")
        try:
            shutil.rmtree(app)
        except FileNotFoundError:
            pass
        (root / "bridge").unlink(missing_ok=True)
    elif action == "socket":
        if revision != prepared:
            raise ValueError("connection has been replaced")
        directory(sockets, 0o755)
        directory(sockdir, 0o700, control.pw_uid, control.pw_gid)
        path = sockdir / "vault.sock"
        try:
            info = path.lstat()
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISSOCK(info.st_mode) or info.st_uid != control.pw_uid:
                raise ValueError("unexpected connector socket")
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                listener.settimeout(1)
                try:
                    listener.connect(str(path))
                except ConnectionRefusedError:
                    path.unlink()
                else:
                    raise ValueError("the connector socket is still active")
    else:
        raise ValueError("unsupported connector operation")
    print("{}")


if __name__ == "__main__":
    try:
        main(json.loads(sys.stdin.buffer.read(23 * 1024 * 1024 + 1)))
    except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError):
        sys.exit(1)
