#!/usr/bin/env python3
"""Assemble the public installation files without changing a release or registry."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil

ROOT = Path(__file__).resolve().parents[2]


def assemble(output, version, digest):
    if not re.fullmatch(
        r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-(?:rc|edge)\.(?:0|[1-9][0-9]*))?",
        version,
    ):
        raise ValueError("invalid release version")
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
        raise ValueError("invalid image digest")
    output.mkdir(exist_ok=False, parents=True)
    image = "ghcr.io/xmahdi1/nexus@" + digest
    shutil.copyfile(ROOT / "scripts/deploy.py", output / "deploy.py")
    shutil.copyfile(ROOT / ".env.example", output / "env.example")
    compose = (ROOT / "deploy/compose.yaml").read_text().replace("__IMAGE__", image)
    (output / "compose.yaml").write_text(compose)
    (output / "installation.json").write_text(
        json.dumps(
            {
                "version": version,
                "image": image,
                "setupOwner": True,
                "architectures": ["amd64", "arm64"],
            },
            indent=2,
        )
        + "\n"
    )
    checksums(output)


def checksums(output):
    files = sorted(p for p in output.iterdir() if p.is_file() and p.name != "SHA256SUMS")
    (output / "SHA256SUMS").write_text(
        "".join(hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name + "\n" for p in files)
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--version", required=True)
    parser.add_argument("--digest", required=True)
    options = parser.parse_args()
    assemble(options.output, options.version, options.digest)
