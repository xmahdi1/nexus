#!/usr/bin/env python3
"""Check a local managed execution image in disposable, network-disabled containers."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
DOCKER = ["docker", "--host", "unix:///var/run/docker.sock"]
ENVIRONMENT = "/var/lib/nexus-ansible/environment"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    image = parser.parse_args().image
    inspected = json.loads(
        subprocess.check_output(DOCKER + ["image", "inspect", image], timeout=10)
    )
    image = inspected[0]["Id"]
    base = DOCKER + [
        "run",
        "--rm",
        "--read-only",
        "--network",
        "none",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--pids-limit",
        "32",
        "--memory",
        "256m",
        "--cpus",
        "1",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=8m",
        "--tmpfs",
        ENVIRONMENT + "/tmp:rw,noexec,nosuid,size=8m,uid=10001,gid=10001,mode=0700",
    ]

    def run(options=(), arguments=(), check=True):
        return subprocess.run(
            base + list(options) + [image] + list(arguments),
            check=check,
            capture_output=True,
            text=True,
            timeout=30,
        )

    ready = json.loads(run().stdout)
    expected = hashlib.sha256(
        (ROOT / "integrations/ansible/requirements.lock").read_bytes()
    ).hexdigest()
    if ready != {"state": "ready", "version": "2.22.0", "lockHash": expected, "sshAvailable": True}:
        raise RuntimeError("Packaged environment does not match the reviewed lock.")
    # The runtime must not carry a package installer or permit environment writes.
    script = f'''import errno,importlib.util,os
from pathlib import Path
assert os.geteuid() == 10001
assert importlib.util.find_spec("pip") is None
assert importlib.util.find_spec("setuptools") is None
try:
    Path("{ENVIRONMENT}/requirements.lock").write_text("changed")
except OSError as error:
    assert error.errno == errno.EROFS
else:
    raise AssertionError("Environment was writable")
'''
    run(("--entrypoint", ENVIRONMENT + "/venv/bin/python"), ("-I", "-c", script))
    # A different lock must fail closed even when its content is readable.
    with tempfile.TemporaryDirectory(prefix="nexus-tools-image-") as directory:
        lock = Path(directory) / "requirements.lock"
        lock.write_text("ansible-core==0.0.0\n")
        lock.chmod(0o444)
        failed = run(
            (
                "--mount",
                f"type=bind,source={lock},target=/opt/nexus-tools/requirements.lock,readonly",
            ),
            check=False,
        )
        if failed.returncode == 0 or failed.stdout or "verification failed" not in failed.stderr:
            raise RuntimeError("A mismatched execution lock was accepted.")
    print(
        "Managed execution image passed: locked versions, offline non-root readiness, readonly environment, no runtime installer and rejected lock mismatch."
    )


if __name__ == "__main__":
    main()
