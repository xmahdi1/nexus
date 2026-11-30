#!/usr/bin/env python3
"""Test guided fresh setup and container migration using owned temporary installs.
Requires an already-built current local image. No user configuration is read.
"""

import argparse
import json
import os
from pathlib import Path
import pty
import select
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def guided(image, installation, env, dialogue):
    primary, child = pty.openpty()
    process = subprocess.Popen(
        [
            sys.executable,
            str(ROOT / "scripts/deploy.py"),
            "--image",
            image,
            "--directory",
            str(installation),
        ],
        env=env,
        stdin=child,
        stdout=child,
        stderr=child,
        start_new_session=True,
    )
    os.close(child)
    output = b""
    pending = b""
    deadline = time.monotonic() + 120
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
            raise RuntimeError(
                f"Guided setup did not complete (exit={process.returncode}, prompts_left={len(dialogue)}). No credential transcript is printed."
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


def common(mode):
    return [
        (b"(new/migrate)", mode),
        (b"Local host port", str(free_port()).encode()),
        (b"HTTPS proxy", b"y"),
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    image = parser.parse_args().image
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("NEXUS_", "COMPOSE_"))
    }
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
            )
            with sqlite3.connect(original / "data" / "nexus.db") as db:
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
                with sqlite3.connect(path) as db:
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


if __name__ == "__main__":
    main()
