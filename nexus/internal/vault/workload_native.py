"""Install the owned Vault connector for one selected systemd service."""

import base64
import fcntl
import hashlib
import http.client
import io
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
import tarfile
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


def control_file(path, owner=0):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(file.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != owner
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


def compose_cli(control, *args, data=None):
    # Compose runs as the same account that normally manages this deployment.
    # sudo is used only for the files and private socket Nexus owns.
    return subprocess.run(
        ["docker", "--host", "unix:///var/run/docker.sock", *args],
        input=data,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": control.pw_dir},
        user=control.pw_uid,
        group=control.pw_gid,
        extra_groups=os.getgrouplist(control.pw_name, control.pw_gid),
        timeout=15,
        check=True,
    ).stdout


def compose_recipe(application, control):
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", application):
        raise ValueError("invalid saved Compose app")
    root = Path("/opt/nexus-apps")
    project = root / application
    directory_flags = os.O_DIRECTORY | os.O_NOFOLLOW
    base = os.open(root, directory_flags)
    try:
        folder = os.open(application, directory_flags, dir_fd=base)
        try:
            owner = os.fstat(folder)
            if owner.st_uid not in {0, control.pw_uid} or owner.st_mode & 0o022:
                raise ValueError("the managed deployment directory is not private")
            return project, compose_recipe_digest(folder, control)
        finally:
            os.close(folder)
    finally:
        os.close(base)


def compose_recipe_digest(folder, control):
    checksum = hashlib.sha256()
    limit = 512 * 1024
    for name in ("docker-compose.yml", ".env"):
        try:
            fd = os.open(
                name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder
            )
        except FileNotFoundError:
            if name == ".env":
                continue
            raise
        with os.fdopen(fd, "rb") as file:
            info = os.fstat(file.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid not in {0, control.pw_uid}
                or info.st_mode & 0o022
                or info.st_size > limit
            ):
                raise ValueError("unsupported Compose configuration")
            content = file.read(limit + 1)
            if len(content) != info.st_size:
                raise ValueError("Compose configuration changed during inspection")
            checksum.update(name.encode() + b"\0" + str(len(content)).encode() + b"\0")
            checksum.update(content)
    return checksum.digest()


COMPOSE_INSPECT = """{
"id":{{json .Id}},
"image":{{json .Image}},
"running":{{json .State.Running}},
"network":{{json .HostConfig.NetworkMode}},
"privileged":{{json .HostConfig.Privileged}},
"user":{{json .Config.User}},
"env":{{json .Config.Env}},
"mounts":{{json .Mounts}},
"project":{{json (index .Config.Labels "com.docker.compose.project")}},
"service":{{json (index .Config.Labels "com.docker.compose.service")}},
"folder":{{json (index .Config.Labels "com.docker.compose.project.working_dir")}},
"recipe":{{json (index .Config.Labels "com.docker.compose.project.config_files")}}
}"""


def inspect_compose(application, control, override=False):
    project, recipe = compose_recipe(application, control)
    security = json.loads(
        compose_cli(control, "info", "--format", "{{json .SecurityOptions}}")
    )
    if any("name=rootless" in option or "name=userns" in option for option in security):
        raise ValueError(
            "the connector needs a local Docker Engine without user remapping"
        )
    ids = (
        compose_cli(
            control,
            "ps",
            "--no-trunc",
            "--filter",
            f"label=com.docker.compose.project.working_dir={project}",
            "--format",
            "{{.ID}}",
        )
        .decode()
        .splitlines()
    )
    if len(ids) > 32 or any(not re.fullmatch(r"[a-f0-9]{64}", item) for item in ids):
        raise ValueError("too many running containers in the managed deployment")
    targets = {}
    for container in ids:
        info = json.loads(
            compose_cli(control, "inspect", "--format", COMPOSE_INSPECT, container)
        )
        service = info["service"]
        if (
            info["id"] != container
            or info["folder"] != str(project)
            or info["recipe"] != compose_files(project, override)
            or not info["running"]
            or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", info["project"])
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", service)
            or service.startswith("nexus-vault-")
        ):
            continue
        key = (info["project"], service)
        if key in targets:
            targets[key] = None  # The connection targets one service instance.
            continue
        network = info["network"]
        environment = dict(
            item.split("=", 1) for item in info.pop("env") or [] if "=" in item
        )
        mounts = info.pop("mounts") or []
        if (
            info["privileged"]
            or network in {"host", "none"}
            or network.startswith("container:")
            or not re.fullmatch(r"(?:[0-9]{1,9}:[0-9]{1,9})?", info["user"])
            or not re.fullmatch(r"sha256:[a-f0-9]{64}", info["image"])
            or (
                not override
                and (
                    any(name in environment for name in VAULT_ENVIRONMENT)
                    or any(mount.get("Destination") == CLIENT_DIR for mount in mounts)
                )
            )
        ):
            targets[key] = None
            continue
        material = json.dumps(info, separators=(",", ":"), sort_keys=True).encode()
        if override:
            info["environment"] = {
                name: environment.get(name) for name in VAULT_ENVIRONMENT
            }
            info["mounts"] = [
                mount for mount in mounts if mount.get("Destination") == CLIENT_DIR
            ]
        targets[key] = (info, hashlib.sha256(recipe + material).hexdigest())
    return [
        {
            "project": project,
            "service": service,
            "fingerprint": target[1],
            "container": target[0],
        }
        for (project, service), target in sorted(targets.items())
        if target is not None
    ]


OVERRIDE = "docker-compose.override.yml"
CLIENT_DIR = "/run/nexus-vault-client"
VAULT_ENVIRONMENT = (
    "VAULT_ADDR",
    "VAULT_CACERT",
    "VAULT_CLIENT_CERT",
    "VAULT_CLIENT_KEY",
    "VAULT_SECRET_PATH",
)


def compose_files(project, override):
    base = str(project / "docker-compose.yml")
    return base + "," + str(project / OVERRIDE) if override else base


def selected_container(request, control, override=False):
    for target in inspect_compose(request["application"], control, override):
        if (target["service"], target["project"]) == (
            request["service"],
            request["project"],
        ):
            return target
    raise ValueError("the selected Compose service is unavailable")


def prepare_socket(folder, control):
    directory(folder, 0o700, control.pw_uid, control.pw_gid)
    path = folder / "vault.sock"
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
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


def update_project_override(path, contents, control):
    # Stay within the deployment account when changing its project directory.
    pid = os.fork()
    if pid == 0:
        try:
            os.setgroups(os.getgrouplist(control.pw_name, control.pw_gid))
            os.setgid(control.pw_gid)
            os.setuid(control.pw_uid)
            if contents is None:
                path.unlink()
            else:
                owned_file(path, contents, 0o644, control.pw_uid, control.pw_gid)
            os._exit(0)
        except (OSError, ValueError):
            os._exit(1)
    if os.waitpid(pid, 0)[1] != 0:
        raise ValueError("could not update the Compose override")


def compose_bridge_image(control, name, bridge):
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w") as tar:
        entry = tarfile.TarInfo("bridge")
        entry.mode = 0o755
        entry.size = len(bridge)
        tar.addfile(entry, io.BytesIO(bridge))
    digest = compose_cli(control, "image", "import", "-", name, data=archive.getvalue())
    if not re.fullmatch(rb"sha256:[a-f0-9]{64}", digest.strip()):
        raise ValueError("the local connector image could not be verified")
    return digest.strip()


def compose_environment(request):
    return {
        "VAULT_ADDR": f"https://127.0.0.1:{request['port']}",
        "VAULT_CACERT": CLIENT_DIR + "/trust.pem",
        "VAULT_CLIENT_CERT": CLIENT_DIR + "/client.pem",
        "VAULT_CLIENT_KEY": CLIENT_DIR + "/client-key.pem",
        "VAULT_SECRET_PATH": "nexus/data/" + request["path"],
    }


def compose_overlay(request, root, control, image):
    identity, service, port = (request[key] for key in ("id", "service", "port"))
    bind = {"type": "bind", "read_only": True, "bind": {"create_host_path": False}}
    return (
        json.dumps(
            {
                "services": {
                    service: {
                        "environment": compose_environment(request),
                        "volumes": [
                            bind | {"source": str(root / "app"), "target": CLIENT_DIR}
                        ],
                    },
                    "nexus-vault-" + identity: {
                        "image": image,
                        "entrypoint": ["/bridge", identity, str(port)],
                        "network_mode": "service:" + service,
                        "pull_policy": "never",
                        "user": f"{control.pw_uid}:{control.pw_gid}",
                        "restart": "unless-stopped",
                        "read_only": True,
                        "cap_drop": ["ALL"],
                        "security_opt": ["no-new-privileges:true"],
                        "mem_limit": "32m",
                        "pids_limit": 32,
                        "labels": {"io.nexus.vault.connection": identity},
                        "volumes": [
                            bind
                            | {
                                "source": str(root / "forward"),
                                "target": "/run/nexus-vault/" + identity,
                            }
                        ],
                    },
                }
            },
            sort_keys=True,
        ).encode()
        + b"\n"
    )


def write_compose_credentials(request, root, user):
    uid, gid = (int(value) for value in (user or "0:0").split(":"))
    app = root / "app"
    directory(app, 0o700, uid, gid)
    for name, field in (
        ("trust.pem", "trust"),
        ("client.pem", "clientCert"),
        ("client-key.pem", "clientKey"),
    ):
        data = base64.b64decode(request[field], validate=True)
        if len(data) > 4096 or not data.startswith(b"-----BEGIN "):
            raise ValueError("invalid workload identity")
        owned_file(app / name, data, 0o600, uid, gid)


def compose_configure(request, root, control):
    identity, service, project = (request[key] for key in ("id", "service", "project"))
    app_folder, recipe = compose_recipe(request["application"], control)
    marker = json.dumps(
        {
            key: request[key]
            for key in (
                "id",
                "service",
                "application",
                "project",
                "path",
                "port",
            )
        },
        sort_keys=True,
    ).encode()
    stored = control_file(root / "owner")
    if stored is not None and stored != marker:
        raise ValueError("connector owner mismatch")
    action = request["action"]
    if action != "remove" and control_file(root / "retired") is not None:
        raise ValueError("connection has been revoked")
    revision = str(request["revision"]).encode()
    prepared = control_file(root / "prepared")
    external = app_folder / OVERRIDE
    overlay = control_file(root / "overlay")
    current = control_file(external, owner=control.pw_uid)
    if current is not None and (current != overlay or stored != marker):
        raise ValueError("the project has its own Compose override")
    image = "nexus-vault-bridge:" + identity
    sidecar = "nexus-vault-" + identity
    command = [
        "compose",
        "--project-name",
        project,
        "--project-directory",
        str(app_folder),
        "--file",
        str(app_folder / "docker-compose.yml"),
    ]

    if action in {"check", "prepare"}:
        actual = selected_container(request, control, current is not None)
        if stored is None and actual["fingerprint"] != request["fingerprint"]:
            raise ValueError("the Compose service changed after review")
        if stored is not None and control_file(root / "recipe") != recipe:
            raise ValueError("the Compose recipe changed")
        if action == "check":
            return {"architecture": os.uname().machine}
        if prepared and request["revision"] < int(prepared):
            raise ValueError("connection has been replaced")
        if stored is None:
            # Keep ownership with the saved app registration on the controller.
            owned_file(root / "owner", marker, 0o600)
            owned_file(root / "recipe", recipe, 0o600)
        if overlay is None:
            bridge = base64.b64decode(request["binary"], validate=True)
            if len(bridge) > 16 * 1024 * 1024 or not bridge.startswith(b"\x7fELF"):
                raise ValueError("invalid connector binary")
            bridge_id = compose_bridge_image(control, image, bridge)
            owned_file(root / "bridge-image", bridge_id, 0o600)
            overlay = compose_overlay(request, root, control, image)
            owned_file(root / "overlay", overlay, 0o600)
        write_compose_credentials(request, root, actual["container"]["user"])
        directory(root / "forward", 0o700, control.pw_uid, control.pw_gid)
        owned_file(root / "target", actual["fingerprint"].encode(), 0o600)
        owned_file(root / "target-image", actual["container"]["image"].encode(), 0o600)
        owned_file(root / "prepared", revision, 0o600)
    elif action == "socket":
        if stored is None or revision != prepared:
            raise ValueError("connection has been replaced")
        prepare_socket(root / "forward", control)
    elif action == "activate":
        if (
            revision != prepared
            or overlay is None
            or control_file(root / "recipe") != recipe
        ):
            raise ValueError("the reviewed Compose service changed")
        if control_file(root / "dispatched") != revision:
            target = selected_container(request, control, current is not None)
            if target["fingerprint"].encode() != control_file(root / "target"):
                raise ValueError("the reviewed running Compose service changed")
            if current is None:
                # Leave other default Compose files under the owner's control.
                for other in (
                    "compose.yml",
                    "compose.yaml",
                    "docker-compose.yaml",
                    "compose.override.yml",
                    "compose.override.yaml",
                    "docker-compose.override.yaml",
                ):
                    if os.path.lexists(app_folder / other):
                        raise ValueError("the project has additional Compose files")
            model = json.loads(
                compose_cli(control, *command, "config", "--format", "json")
            )
            app_image = model["services"][service]["image"]
            if (
                not isinstance(app_image, str)
                or not app_image
                or app_image.startswith("-")
            ):
                raise ValueError(
                    "the selected Compose service needs a local tagged image"
                )
            local_image = compose_cli(
                control, "image", "inspect", "--format", "{{.Id}}", app_image
            )
            if local_image.strip() != control_file(root / "target-image"):
                raise ValueError("the local app image changed after review")
            bridge_id = compose_cli(
                control, "image", "inspect", "--format", "{{.Id}}", image
            )
            if bridge_id.strip() != control_file(root / "bridge-image"):
                raise ValueError("the local Vault connector image changed")
            update_project_override(external, overlay, control)
            owned_file(root / "dispatched", revision, 0o600)
            compose_cli(
                control,
                *command,
                "--file",
                str(external),
                "up",
                "-d",
                "--no-deps",
                "--force-recreate",
                "--no-build",
                "--pull",
                "never",
                service,
                sidecar,
            )
            owned_file(root / "applied", revision, 0o600)
        if control_file(root / "applied") != revision:
            raise ValueError("the Compose service restart requires inspection")
        target = selected_container(request, control, True)["container"]
        if (
            target["image"].encode() != control_file(root / "target-image")
            or target["environment"] != compose_environment(request)
            or len(target["mounts"]) != 1
        ):
            raise ValueError("the app did not receive its connection settings")
        mount = target["mounts"][0]
        if (
            mount["Type"] != "bind"
            or mount["RW"]
            or mount["Source"] != str(root / "app")
        ):
            raise ValueError("the app credential mount is not private")
        compose_cli(
            control,
            "run",
            "--rm",
            "--network",
            "container:" + target["id"],
            "--user",
            target["user"] or "0:0",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--read-only",
            "--pids-limit",
            "32",
            "--memory",
            "32m",
            "--mount",
            f"type=bind,source={root / 'app'},target={CLIENT_DIR},readonly",
            "--entrypoint",
            "/bridge",
            image,
            "check",
            str(request["port"]),
            request["path"],
        )
    elif action == "remove":
        owned_file(root / "owner", marker, 0o600)
        owned_file(root / "retired", marker, 0o600)
        if current is not None:
            compose_cli(
                control, *command, "--file", str(external), "rm", "-fs", sidecar
            )
            update_project_override(external, None, control)
        app = root / "app"
        if app.exists():
            shutil.rmtree(app)
    else:
        raise ValueError("unsupported Compose connector operation")
    return {}


def compose_setup(request):
    control = pwd.getpwuid(int(os.environ.get("SUDO_UID", "0")))
    application, action = (request[key] for key in ("application", "action"))
    if action == "inspect":
        return [
            {key: value for key, value in target.items() if key != "container"}
            for target in inspect_compose(application, control)
        ]
    identity, service, project = (request[key] for key in ("id", "service", "project"))
    if (
        not re.fullmatch(r"[a-f0-9]{32}", identity)
        or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", application)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", service)
        or service.startswith("nexus-vault-")
        or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", project)
        or not re.fullmatch(r"[a-f0-9]{64}", request["fingerprint"])
    ):
        raise ValueError("invalid Compose connector binding")
    check_endpoint(request)
    persistent = Path("/var/lib/nexus-vault")
    directory(persistent, 0o755)
    root = persistent / identity
    directory(root, 0o711)
    locks = persistent / "compose-locks"
    directory(locks, 0o700)
    lock = os.open(locks / application, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return compose_configure(request, root, control)
    finally:
        os.close(lock)


def main(request):
    if os.geteuid() != 0:
        raise ValueError("administrator rights are required")
    if request.get("layout") == "compose":
        print(json.dumps(compose_setup(request)))
        return
    identity, unit, action = (request[key] for key in ("id", "unit", "action"))
    if (
        not re.fullmatch(r"[a-f0-9]{32}", identity)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.@:-]{0,125}\.service", unit)
        or unit.startswith("nexus-vault-")
    ):
        raise ValueError("invalid workload binding")
    check_endpoint(request)
    revision = request["revision"]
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


def check_endpoint(request):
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
        prepare_socket(sockdir, control)
    else:
        raise ValueError("unsupported connector operation")
    print("{}")


if __name__ == "__main__":
    try:
        main(json.loads(sys.stdin.buffer.read(23 * 1024 * 1024 + 1)))
    except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError):
        sys.exit(1)
