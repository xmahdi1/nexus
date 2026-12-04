#!/usr/bin/env python3
"""One fixed Ansible invocation in a private container PID/filesystem namespace."""

import json
import os
from pathlib import Path
import runpy
import signal
import sys

SOURCE = Path("/opt/nexus-tools")
WORKER = {}


def main():
    global WORKER
    # PID 1 leaving the private namespace terminates every descendant, including
    # processes which detached from Ansible's process group. Never share host PID.
    if os.getpid() != 1 or os.geteuid() != 0:
        raise ValueError("worker isolation")
    signal.signal(signal.SIGTERM, lambda *_: os._exit(143))
    signal.signal(signal.SIGALRM, lambda *_: os._exit(124))
    signal.alarm(600)
    WORKER = runpy.run_path(
        str(SOURCE / "job_remote.py"),
        run_name="nexus_container_job",
        init_globals={
            "CALLBACK": (SOURCE / "job_callback.py").read_text(),
            "COLLECTIONS": (SOURCE / "collections.py").read_text(),
        },
    )
    return WORKER["main"](container=True)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        entry = WORKER.get("main")
        stage = entry.__globals__["STAGE"] if entry else "prerequisites"
        print(json.dumps({"state": "playbook_setup_or_process_failed", "stage": stage}))
        sys.exit(1)
