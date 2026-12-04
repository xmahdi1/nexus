"""Exercise a Vault connection to a Compose app on a disposable hosted runner."""

import getpass
import json
import os
import socket
import subprocess
import tempfile
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
IMAGE = "python:3.14-slim-trixie@sha256:9aaa474097d094040649f2162a627c0049b408f52138d980916788d80f04802f"
DOCKER = ["docker", "--host", "unix:///var/run/docker.sock"]

APP = """
import json, os, ssl, time, urllib.request

while True:
    if "VAULT_ADDR" in os.environ:
        try:
            context = ssl.create_default_context(cafile=os.environ["VAULT_CACERT"])
            context.load_cert_chain(os.environ["VAULT_CLIENT_CERT"], os.environ["VAULT_CLIENT_KEY"])
            request = os.environ["VAULT_ADDR"] + "/v1/" + os.environ["VAULT_SECRET_PATH"]
            with urllib.request.urlopen(request, context=context, timeout=2) as response:
                if json.load(response)["data"]["data"]["color"] == "blue":
                    print("fixture-vault-read-ok", flush=True)
                    time.sleep(3)
        except urllib.error.URLError as error:
            if isinstance(error.reason, ssl.SSLError):
                detail = getattr(error.reason, "verify_message", error.reason.reason)
                print("fixture-vault-tls:", detail, flush=True)
        except (OSError, ValueError):
            pass
    time.sleep(0.5)
"""


def run(args, timeout=90, **options):
    return subprocess.run(args, check=True, timeout=timeout, **options)


def wait_for_ssh(port):
    for _ in range(60):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1) as peer:
                if peer.recv(128).startswith(b"SSH-"):
                    return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError("The disposable loopback SSH daemon did not start.")


def main():
    if (
        os.environ.get("GITHUB_ACTIONS") != "true"
        or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"
    ):
        raise RuntimeError("Run this integration fixture on a disposable GitHub-hosted runner.")
    nonce = uuid.uuid4().hex
    user = getpass.getuser()
    app = "nexus-fixture-" + nonce
    project = Path("/opt/nexus-apps") / app
    compose = DOCKER + ["compose", "--project-directory", str(project)]
    with (
        tempfile.TemporaryDirectory(prefix="nexus-vault-compose-lab-", dir="/tmp") as directory,
        tempfile.TemporaryDirectory(
            prefix=".nexus-compose-ssh-", dir=Path.home()
        ) as auth_directory,
    ):
        scratch = Path(directory)
        client = scratch / "client"
        host = scratch / "host"
        for key in (client, host):
            run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)])
        authorized_keys = Path(auth_directory) / "authorized_keys"
        authorized_keys.write_bytes(client.with_suffix(".pub").read_bytes())
        authorized_keys.chmod(0o600)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        config = scratch / "sshd_config"
        config.write_text(
            f"Port {port}\nListenAddress 127.0.0.1\nHostKey {host}\n"
            f"PidFile {scratch / 'sshd.pid'}\nAuthorizedKeysFile {authorized_keys}\n"
            f"PermitRootLogin no\nAllowUsers {user}\nUsePAM yes\n"
            "PasswordAuthentication no\nKbdInteractiveAuthentication no\n"
            # OpenSSH uses the remote forwarding permission set for Unix sockets too.
            "AllowTcpForwarding remote\nPermitListen 127.0.0.1:1\nGatewayPorts no\n"
            "AllowStreamLocalForwarding remote\nStreamLocalBindMask 0177\n"
        )
        (scratch / "nonce").write_text(nonce)
        arch = {"x86_64": "amd64", "aarch64": "arm64"}[os.uname().machine]
        run(
            ["go", "build", "-trimpath", "-o", str(scratch / arch), "./cmd/nexus-vault-bridge"],
            cwd=ROOT / "nexus",
            env=os.environ | {"CGO_ENABLED": "0"},
        )
        run(["sudo", "-n", "mkdir", "-p", "/opt/nexus-apps", "/run/sshd"])
        run(["sudo", "-n", "mkdir", "-m", "0700", str(project)])
        run(["sudo", "-n", "chown", f"{os.getuid()}:{os.getgid()}", str(project)])
        compose_file = project / "docker-compose.yml"
        compose_file.write_text(
            json.dumps(
                {
                    "services": {
                        "web": {
                            "image": IMAGE,
                            "user": "23456:23456",
                            "command": ["python3", "-I", "-c", APP],
                        },
                        "neighbor": {
                            "image": IMAGE,
                            "user": "23457:23457",
                            "command": ["python3", "-I", "-c", "import time; time.sleep(600)"],
                        },
                    },
                }
            )
        )
        compose_file.chmod(0o600)
        with subprocess.Popen(
            ["sudo", "-n", "/usr/sbin/sshd", "-D", "-e", "-f", str(config)],
            stdout=subprocess.DEVNULL,
        ) as sshd:
            try:
                wait_for_ssh(port)
                run(compose + ["up", "-d"])
                env = {
                    key: value for key, value in os.environ.items() if not key.startswith("NEXUS_")
                }
                env.update(
                    NEXUS_COMPOSE_FIXTURE_ADDR=f"127.0.0.1:{port}",
                    NEXUS_COMPOSE_FIXTURE_USER=user,
                    NEXUS_COMPOSE_FIXTURE_KEY=str(client),
                    NEXUS_COMPOSE_FIXTURE_PIN=host.with_suffix(".pub").read_text(),
                    NEXUS_COMPOSE_FIXTURE_NONCE=nonce,
                )
                run(
                    [
                        "go",
                        "test",
                        "-race",
                        "./internal/vault",
                        "-run",
                        "^TestComposeWorkloadLab$",
                        "-count=1",
                        "-v",
                    ],
                    env=env,
                    cwd=ROOT / "nexus",
                    timeout=230,
                )
            finally:
                subprocess.run(compose + ["down", "--remove-orphans"], check=False, timeout=30)
                sshd.terminate()
                sshd.wait(timeout=10)


if __name__ == "__main__":
    main()
