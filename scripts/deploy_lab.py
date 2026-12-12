#!/usr/bin/env python3
"""Test guided fresh setup and container migration using owned temporary installs.
Requires an already-built current local image. No user configuration is read.
"""

import argparse
import http.client
import json
import os
import pty
import secrets
import select
import signal
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time
import uuid
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

from ansible_collections_test import artifact
from tools_image_lab import run_worker

ROOT = Path(__file__).resolve().parent.parent


class FixtureTLSProxy(ThreadingHTTPServer):
    # Idle browser preconnects must not block acceptance of other TLS clients.
    def process_request_thread(self, request, address):
        try:
            request.settimeout(10)
            request.do_handshake()
        except (OSError, ssl.SSLError):
            self.shutdown_request(request)
            return
        super().process_request_thread(request, address)


def tls_proxy_server(context, handler):
    server = FixtureTLSProxy(("127.0.0.1", 0), handler)
    server.socket = context.wrap_socket(
        server.socket, server_side=True, do_handshake_on_connect=False
    )
    return server


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def guided(image, installation, env, dialogue, source=False, release_fixture=None):
    primary, child = pty.openpty()
    image_args = ["--build"] if source else ["--image", image]
    script = [str(ROOT / "scripts/deploy.py"), *image_args, "--directory"]
    if release_fixture:
        script = [str(ROOT / "scripts/ci/deploy_release_fixture.py"), release_fixture]
    process = subprocess.Popen(
        [sys.executable, *script, str(installation)],
        env=env,
        stdin=child,
        stdout=child,
        stderr=child,
        start_new_session=True,
    )
    os.close(child)
    output = b""
    pending = b""
    deadline = time.monotonic() + (720 if source else 120)
    try:
        while time.monotonic() < deadline:
            if select.select([primary], [], [], 0.2)[0]:
                try:
                    chunk = os.read(primary, 16384)
                except OSError:
                    break
                if not chunk:
                    break
                output += chunk
                pending += chunk
                if dialogue and dialogue[0][0] in pending:
                    _, answer = dialogue.pop(0)
                    # Wait for the complete prompt, including password echo setup.
                    while not pending.rstrip().endswith(b":"):
                        if not select.select([primary], [], [], 5)[0]:
                            raise RuntimeError("Fixture prompt did not complete.")
                        chunk = os.read(primary, 16384)
                        pending += chunk
                        output += chunk
                    os.write(primary, answer + b"\n")
                    pending = b""
            if process.poll() is not None:
                break
        if process.poll() is None:
            process.wait(timeout=5)
        if process.returncode or dialogue or b"Nexus is ready." not in output:
            stages = (
                (b"Nexus started, but the managed tools helper did not respond.", "managed tools"),
                (b"Nexus did not become ready.", "application readiness"),
                (b"A Docker command failed.", "Docker command"),
            )
            stage = next((name for marker, name in stages if marker in output), "unknown")
            raise RuntimeError(
                f"Guided setup did not complete ({stage}, exit={process.returncode}, prompts_left={len(dialogue)})."
            )
        if b"Disposable fixture password" in output or b"NEXUS_ENCRYPTION_KEY=" in output:
            raise RuntimeError("Guided setup printed fixture credentials.")
        if (installation / ".env").stat().st_mode & 0o777 != 0o600:
            raise RuntimeError("Configuration is not private.")
        if not (installation / "data" / "nexus.db").is_file():
            raise RuntimeError("Guided setup did not create the database.")
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=10)
        os.close(primary)


def first_run(installation, env):
    """Exercise a fresh owner through a real local TLS proxy and owned SSH target."""
    container = subprocess.check_output(
        ["docker", "compose", "-f", str(installation / "compose.yaml"), "ps", "-q", "nexus"],
        env=env,
        text=True,
    ).strip()
    inspected = json.loads(subprocess.check_output(["docker", "inspect", container], env=env))[0]
    networks = inspected["NetworkSettings"]["Networks"]
    if len(networks) != 1:
        raise RuntimeError("An owned single-network installation is required.")
    network = next(iter(networks))
    upstream = inspected["NetworkSettings"]["Ports"]["8080/tcp"][0]
    if upstream["HostIp"] != "127.0.0.1":
        raise RuntimeError("Loopback-only installation required.")
    name = "nexus-onboarding-" + uuid.uuid4().hex[:12]
    ssh_image = name + ":ssh"
    subprocess.run(
        ["docker", "build", "-t", ssh_image, str(ROOT / "scripts/demo_lab")],
        env=env,
        check=True,
        stdout=subprocess.DEVNULL,
    )
    try:
        subprocess.run(
            [
                "docker",
                "run",
                "-d",
                "--name",
                name,
                "--network",
                network,
                "--read-only",
                "--cap-drop",
                "ALL",
                "--cap-add",
                "SETUID",
                "--cap-add",
                "SETGID",
                "--cap-add",
                "SYS_CHROOT",
                "--security-opt",
                "no-new-privileges",
                "--pids-limit",
                "80",
                "--memory",
                "128m",
                "--cpus",
                "0.5",
                "--tmpfs",
                "/run:rw,noexec,nosuid,size=8m,mode=0755",
                "--tmpfs",
                "/tmp:rw,noexec,nosuid,size=8m",
                "--tmpfs",
                "/srv/notes:rw,noexec,nosuid,size=8m,uid=1000,gid=1000",
                "--env",
                "NEXUS_LAB_NONCE=" + secrets.token_hex(12),
                ssh_image,
            ],
            env=env,
            check=True,
            stdout=subprocess.DEVNULL,
        )
        for _ in range(50):
            if (
                subprocess.run(
                    ["docker", "exec", name, "test", "-f", "/run/nexus-demo/ready"],
                    env=env,
                    capture_output=True,
                ).returncode
                == 0
            ):
                break
            time.sleep(0.2)
        else:
            raise RuntimeError("Owned SSH fixture was not ready.")
        ssh_host = json.loads(subprocess.check_output(["docker", "inspect", name], env=env))[0][
            "NetworkSettings"
        ]["Networks"][network]["IPAddress"]
        with tempfile.TemporaryDirectory(prefix="nexus-onboarding-tls-") as directory:
            cert, key = [str(Path(directory) / n) for n in ("cert.pem", "key.pem")]
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-days",
                    "1",
                    "-subj",
                    "/CN=localhost",
                    "-addext",
                    "subjectAltName=IP:127.0.0.1,DNS:localhost",
                    "-keyout",
                    key,
                    "-out",
                    cert,
                ],
                check=True,
                capture_output=True,
            )

            class Proxy(BaseHTTPRequestHandler):
                def forward(self):
                    size = int(self.headers.get("Content-Length", "0"))
                    limit = (16 << 20) + 8192 if self.path == "/api/vault/restore" else 4096
                    if size > limit or self.headers.get("Transfer-Encoding"):
                        self.send_error(413)
                        return
                    body = self.rfile.read(size)
                    if self.command == "POST" and self.path == "/api/servers":
                        payload = json.loads(body)
                        if (
                            payload.get("host") != ssh_host
                            or payload.get("username") != "fixture"
                            or payload.get("port") != 2222
                        ):
                            self.send_error(403)
                            return
                    # The runtime allows 18 seconds for Vault bootstrap. Give
                    # the application time to return its actual result.
                    vault_operation = self.command == "POST" and self.path in {
                        "/api/vault/setup",
                        "/api/vault/snapshot",
                        "/api/vault/restore",
                    }
                    connection = http.client.HTTPConnection(
                        "127.0.0.1",
                        int(upstream["HostPort"]),
                        timeout=25 if vault_operation else 10,
                    )
                    headers = {
                        k: v
                        for k, v in self.headers.items()
                        if k.lower()
                        not in ("connection", "x-forwarded-for", "x-real-ip", "x-forwarded-proto")
                    }
                    headers.update(
                        {
                            "X-Forwarded-Proto": "https",
                            "X-Forwarded-For": "127.0.0.1",
                            "X-Real-IP": "127.0.0.1",
                        }
                    )
                    try:
                        connection.request(self.command, self.path, body or None, headers)
                        response = connection.getresponse()
                        data = response.read()
                    except TimeoutError:
                        self.send_error(504, "Fixture upstream timed out")
                        return
                    except (OSError, http.client.HTTPException):
                        self.send_error(502, "Fixture upstream closed the connection")
                        return
                    finally:
                        connection.close()
                    self.send_response(response.status)
                    for k, v in response.getheaders():
                        if k.lower() not in ("connection", "transfer-encoding", "content-length"):
                            self.send_header(k, v)
                    self.send_header("Content-Length", str(len(data)))
                    try:
                        self.end_headers()
                        self.wfile.write(data)
                    except (BrokenPipeError, ConnectionResetError):
                        pass

                do_GET = forward
                do_POST = forward
                do_PUT = forward

                def log_message(self, *args):
                    pass

            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.minimum_version = ssl.TLSVersion.TLSv1_2
            tls.load_cert_chain(cert, key)
            server = tls_proxy_server(tls, Proxy)
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                fixture_env = {
                    **env,
                    "NEXUS_LAB_URL": f"https://127.0.0.1:{server.server_port}",
                    "NEXUS_LAB_PASSWORD": "Disposable fixture password",
                    "NEXUS_LAB_SSH_CONTAINER": name,
                    "NEXUS_LAB_SSH_ADDRESS": ssh_host,
                }
                if (installation / "runtime" / "collections").is_dir():
                    lock = artifact(Path(directory))
                    fixture_env["NEXUS_LAB_COLLECTION"] = str(
                        Path(directory) / (lock["sha256"] + ".tar.gz")
                    )
                subprocess.run(
                    ["node", str(ROOT / "scripts/onboarding_browser_smoke.mjs")],
                    env=fixture_env,
                    check=True,
                    timeout=150,
                )
                if "NEXUS_LAB_COLLECTION" in fixture_env:
                    check_runtime_restart(installation, env)
                    check_collection(installation, lock)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)
    finally:
        subprocess.run(
            ["docker", "rm", "-f", name],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            ["docker", "image", "rm", ssh_image],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )


def check_runtime_restart(installation, env):
    compose = ["docker", "compose", "-f", str(installation / "compose.yaml")]
    subprocess.run(compose + ["restart", "tools-runtime"], env=env, check=True, timeout=30)
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        result = subprocess.run(
            compose + ["exec", "-T", "nexus", "/app/nexus", "runtime-health"],
            env=env,
            capture_output=True,
            check=False,
            timeout=7,
        )
        if result.returncode == 0:
            print("The managed helper restarted with the Vault setup receipt intact.")
            return
        time.sleep(0.25)
    raise RuntimeError("The managed helper did not restart after Vault setup.")


def check_collection(installation, lock):
    config = json.loads((installation / "runtime" / "installation.json").read_text())
    payload = {
        "id": uuid.uuid4().hex,
        "options": {
            "mode": "apply",
            "tags": [],
            "skipTags": [],
            "verbosity": 0,
            "timeoutSeconds": 20,
        },
        "bundle": {
            "main": "main.yml",
            "variables": [],
            "collections": [lock],
            "files": {
                "main.yml": """---
- hosts: all
  connection: local
  gather_facts: false
  tasks:
    - ansible.builtin.assert:
        that:
          - "lookup('file', playbook_dir + '/collections/ansible_collections/fixture/example/plugins/modules/example.py') == 'approved-fixture-code'"
"""
            },
        },
        "variables": {},
        "targets": [
            {
                "serverId": "fixture",
                "alias": "nexus_host_" + "a" * 64,
                "host": "192.0.2.1",
                "port": 22,
                "user": "fixture",
                "privateKey": "unused local fixture",
                "knownHosts": "",
            }
        ],
    }
    worker = run_worker(
        config["toolsImage"], payload, collection_cache=installation / "runtime" / "collections"
    )
    if worker.returncode != 0 or json.loads(worker.stdout).get("exitCode") != 0:
        raise RuntimeError("The packaged worker could not use the staged collection.")
    print("Staged Ansible collection passed checksum and offline worker installation.")


def common(mode):
    return [
        (b"(new/migrate)", mode),
        (b"Local host port", str(free_port()).encode()),
        (b"HTTPS proxy", b"y"),
    ]


def reclaim_runtime(directory, image, env):
    if not directory.is_dir():
        return
    configuration = directory / "installation.json"
    if configuration.is_file():
        identity = json.loads(configuration.read_text())["installationId"]
        if uuid.UUID(hex=identity).hex != identity:
            raise RuntimeError("Invalid fixture installation identity.")
        label = "label=io.nexus.installation=" + identity
        containers = subprocess.check_output(
            ["docker", "ps", "--all", "--quiet", "--no-trunc", "--filter", label],
            env=env,
            text=True,
            timeout=15,
        ).split()
        for container in containers:
            subprocess.run(
                ["docker", "rm", "--force", container],
                env=env,
                check=True,
                capture_output=True,
                timeout=15,
            )
        networks = subprocess.check_output(
            ["docker", "network", "ls", "--quiet", "--no-trunc", "--filter", label],
            env=env,
            text=True,
            timeout=15,
        ).split()
        for network in networks:
            subprocess.run(
                ["docker", "network", "rm", network],
                env=env,
                check=True,
                capture_output=True,
                timeout=15,
            )
    # The disposable helper wrote root-owned receipts. Give them back to the
    # fixture owner before its temp cleanup.
    subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "--user",
            "0:0",
            "--cap-drop",
            "ALL",
            "--cap-add",
            "DAC_OVERRIDE",
            "--cap-add",
            "CHOWN",
            "--mount",
            f"type=bind,source={directory},target=/fixture",
            "--entrypoint",
            "/bin/sh",
            image,
            "-euc",
            'chown -R "$1" /fixture',
            "--",
            f"{os.getuid()}:{os.getgid()}",
        ],
        env=env,
        check=True,
        capture_output=True,
        timeout=30,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    variants = parser.add_mutually_exclusive_group()
    variants.add_argument(
        "--source",
        action="store_true",
        help="Exercise a fresh source install with the managed tool companion",
    )
    variants.add_argument(
        "--release-fixture", help="Owned loopback registry with tested OCI archives"
    )
    args = parser.parse_args()
    image = args.image
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("NEXUS_", "COMPOSE_"))
    }
    env.update(
        {
            key: os.environ[key]
            for key in (
                "NEXUS_BROWSER_EXECUTABLE",
                "NEXUS_BROWSER_SANDBOX",
                "NEXUS_LAB_SCREENSHOT_DIR",
            )
            if key in os.environ
        }
    )
    with tempfile.TemporaryDirectory(prefix="nexus-deploy-lab-") as directory:
        original, migrated = [Path(directory) / name for name in ("original", "migrated")]
        try:
            guided(
                image,
                original,
                env,
                common(b"new")
                + [
                    (b"start it?", b"y"),
                    (b"Administrator username", b"owner"),
                    (b"Enter password", b"Disposable fixture password"),
                    (b"Confirm password", b"Disposable fixture password"),
                ],
                source=args.source,
                release_fixture=args.release_fixture,
            )
            with closing(sqlite3.connect(original / "data" / "nexus.db")) as db, db:
                mode, owner = db.execute(
                    "SELECT mode,owner_user_id FROM auth_state WHERE id=1"
                ).fetchone()
                if (
                    mode != "owner"
                    or not db.execute(
                        "SELECT 1 FROM users WHERE id=? AND username='owner'", (owner,)
                    ).fetchone()
                ):
                    raise RuntimeError(
                        "Fresh installation did not activate its named administrator."
                    )
                initial = json.loads(
                    db.execute("SELECT overrides FROM tool_settings WHERE id=1").fetchone()[0]
                )
                if len(initial) != 7 or any(initial.values()):
                    raise RuntimeError(
                        "Fresh setup did not leave optional tools disabled in Settings."
                    )
                if args.source or args.release_fixture:
                    # The disposable owner exercises explicit project and secret permissions.
                    db.executemany(
                        """INSERT INTO role_grants
                           (id, principal_id, principal_kind, role_id, scope_type, scope_id,
                            created_by, created_at)
                           VALUES (?, ?, 'user', ?, 'global', '', ?, CURRENT_TIMESTAMP)""",
                        [
                            (uuid.uuid4().hex, owner, role, owner)
                            for role in ("ansible-projects", "secret-reader")
                        ],
                    )
            first_run(original, env)
            with closing(sqlite3.connect(original / "data" / "nexus.db")) as db, db:
                db.execute("CREATE TABLE deployment_fixture(value text)")
                db.execute("INSERT INTO deployment_fixture VALUES('preserved fixture')")
                db.execute(
                    "UPDATE tool_settings SET revision=2,overrides=? WHERE id=1",
                    (
                        json.dumps(
                            {
                                "ansible": False,
                                "github": False,
                                "backups": True,
                                "vault": False,
                                "inventory": False,
                                "jobSupervision": True,
                                "operationSupervision": True,
                            }
                        ),
                    ),
                )
            config = (original / ".env").read_bytes()
            if b"NEXUS_ENABLE_" in config:
                raise RuntimeError("The installer still configured optional tools.")
            container = subprocess.check_output(
                ["docker", "compose", "-f", str(original / "compose.yaml"), "ps", "-q", "nexus"],
                env=env,
            ).strip()
            if not container:
                raise RuntimeError("Missing owned source container.")
            guided(
                image,
                migrated,
                env,
                common(b"migrate")
                + [
                    (b"Existing matching .env", str(original / ".env").encode()),
                    (b"Old Nexus container", container),
                    (b"Database path INSIDE", b"/data/nexus.db"),
                    (b"start it?", b"y"),
                ],
            )
            if (migrated / "recovery" / ".env").read_bytes() != config or not (
                migrated / ".env"
            ).read_bytes().startswith(config):
                raise RuntimeError("Migration replaced the original configuration/key.")
            for path in (
                original / "data" / "nexus.db",
                migrated / "data" / "nexus.db",
                migrated / "recovery" / "nexus.db",
            ):
                with closing(sqlite3.connect(path)) as db:
                    if (
                        db.execute("SELECT value FROM deployment_fixture").fetchone()[0]
                        != "preserved fixture"
                    ):
                        raise RuntimeError("Migration lost fixture data.")
                    revision, settings = db.execute(
                        "SELECT revision,overrides FROM tool_settings WHERE id=1"
                    ).fetchone()
                    if revision != 2 or not json.loads(settings).get("backups"):
                        raise RuntimeError("Migration lost saved tool settings.")
            running = subprocess.check_output(
                ["docker", "inspect", "--format", "{{.State.Running}}", container.decode()], env=env
            ).strip()
            if running != b"false":
                raise RuntimeError("Old container was restarted.")
            print(
                "Guided deployment passed: fresh private setup, Compose readiness, stopped-container migration, matching key/configuration, copied data and rollback files."
            )
        finally:
            for installation in (migrated, original):
                if (installation / "compose.yaml").exists():
                    subprocess.run(
                        [
                            "docker",
                            "compose",
                            "-f",
                            str(installation / "compose.yaml"),
                            "down",
                            "--remove-orphans",
                        ],
                        env=env,
                        check=True,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=60,
                    )
                reclaim_runtime(installation / "runtime", image, env)


if __name__ == "__main__":
    main()
