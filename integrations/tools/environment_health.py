#!/usr/bin/env python3
"""Check the immutable execution environment without writing locks or installing."""

import json
from pathlib import Path
import runpy
import sys

ROOT = Path("/var/lib/nexus-ansible/environment")


def main():
    # The installer module is fixed image content, never a project import.
    environment = runpy.run_path(
        "/opt/nexus-tools/environment.py", run_name="nexus_environment"
    )
    record = environment["read_owned"](ROOT)
    # The immutable image passed pip check during its build. Its runtime
    # contains only the locked packages, without an unused package installer.
    result = environment["verify"](ROOT, record, check_installer=False)
    print(
        json.dumps(
            {
                key: result[key]
                for key in ("state", "version", "lockHash", "sshAvailable")
            }
        )
    )


if __name__ == "__main__":
    try:
        main()
    except Exception:
        print("Packaged Ansible environment verification failed.", file=sys.stderr)
        sys.exit(1)
