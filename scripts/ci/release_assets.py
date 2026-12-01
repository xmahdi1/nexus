#!/usr/bin/env python3
"""Assemble the public installation files without changing a release or registry."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil

import release

ROOT = Path(__file__).resolve().parents[2]


def assemble(output, version, digest):
    release.version_parts(version)
    if not release.DIGEST.fullmatch(digest):
        raise ValueError("invalid image digest")
    output.mkdir(exist_ok=False, parents=True)
    image = "ghcr.io/xmahdi1/nexus@" + digest
    installer = (ROOT / "scripts/deploy.py").read_text()
    installer = re.sub(
        r'^DEFAULT_RELEASE = "[^"\n]+"$',
        "DEFAULT_RELEASE = " + json.dumps(version),
        installer,
        flags=re.M,
    )
    (output / "deploy.py").write_text(installer)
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
    parser.add_argument("--version")
    parser.add_argument("--digest")
    parser.add_argument(
        "--checksums", action="store_true", help="refresh checksums after adding evidence"
    )
    options = parser.parse_args()
    if options.checksums:
        if options.version or options.digest:
            parser.error("--checksums cannot be combined with --version or --digest")
        checksums(options.output)
    else:
        if not options.version or not options.digest:
            parser.error("--version and --digest are required when assembling files")
        assemble(options.output, options.version, options.digest)
