"""Use the guided release installer against an owned loopback registry."""

import re
import shutil
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import deploy


def main():
    reference, directory = sys.argv[1:]
    match = re.fullmatch(rf"(127\.0\.0\.1:[0-9]{{1,5}}/nexus)@({deploy.DIGEST})", reference)
    if not match:
        raise ValueError("the release fixture requires a loopback registry and an exact digest")
    repository, digest = match.groups()
    run, which = subprocess.run, shutil.which
    expected = [
        "cosign",
        "verify",
        "--certificate-identity",
        deploy.RELEASE_IDENTITY,
        "--certificate-oidc-issuer",
        deploy.RELEASE_ISSUER,
        reference,
    ]
    verified = False

    def execute(args, **options):
        nonlocal verified
        if args[:1] == ["cosign"]:
            if args != expected or verified:
                raise RuntimeError("the installer did not verify the exact fixture release")
            verified = True
            return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
        if not verified and args[:2] == ["docker", "pull"]:
            raise RuntimeError("the installer pulled a digest before verifying it")
        return run(args, **options)

    with (
        patch.object(deploy, "RELEASE_IMAGE", repository),
        patch.object(sys, "argv", ["deploy.py", "--release", digest, "--directory", directory]),
        patch.object(
            shutil,
            "which",
            side_effect=lambda command: "fixture-cosign" if command == "cosign" else which(command),
        ),
        patch.object(subprocess, "run", side_effect=execute),
    ):
        deploy.main()
    if not verified:
        raise RuntimeError("the installer skipped the verification step")


if __name__ == "__main__":
    main()
