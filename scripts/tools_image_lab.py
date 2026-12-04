#!/usr/bin/env python3
"""Check a local managed execution image in disposable, network-disabled containers."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
DOCKER = ["docker", "--host", "unix:///var/run/docker.sock"]
ENVIRONMENT = "/var/lib/nexus-ansible/environment"


def run_worker(image, payload, network="none", collection_cache=None):
    name = "nexus-tools-worker-lab-" + uuid.uuid4().hex
    command = DOCKER + [
        "run",
        "--rm",
        "--name",
        name,
        "-i",
        "--read-only",
        "--network",
        network,
        "--user",
        "0:0",
        "--cap-drop",
        "ALL",
        "--cap-add",
        "CHOWN",
        "--cap-add",
        "DAC_OVERRIDE",
        "--cap-add",
        "SETUID",
        "--cap-add",
        "SETGID",
        "--security-opt",
        "no-new-privileges",
        "--pids-limit",
        "128",
        "--memory",
        "1g",
        "--cpus",
        "1",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,nodev,size=8m",
        "--tmpfs",
        "/run/nexus-ansible-job:rw,exec,nosuid,nodev,size=512m,nr_inodes=32768,mode=0711",
    ]
    if collection_cache is not None:
        command += [
            "--mount",
            f"type=bind,source={collection_cache},target=/var/lib/nexus-ansible/collections/artifacts,readonly",
        ]
    command += [
        "--entrypoint",
        "python3",
        image,
        "-I",
        "/opt/nexus-tools/ansible_worker.py",
    ]
    try:
        return subprocess.run(
            command, input=json.dumps(payload), text=True, capture_output=True, timeout=90
        )
    finally:
        subprocess.run(DOCKER + ["rm", "--force", name], capture_output=True, timeout=15)


def check_ssh(image, fixture_image, payload, managed=False):
    inspected = json.loads(
        subprocess.check_output(DOCKER + ["image", "inspect", fixture_image], timeout=10)
    )
    fixture_image = inspected[0]["Id"]
    nonce = uuid.uuid4().hex
    name = "nexus-tools-ssh-lab-" + nonce
    network = "nexus-tools-lab-" + nonce
    # No published ports or route to external hosts. The target and worker are
    # the only members of this disposable network; keys exist only for this run.
    subprocess.run(
        DOCKER + ["network", "create", "--internal", network],
        check=True,
        capture_output=True,
        timeout=15,
    )
    try:
        with tempfile.TemporaryDirectory(prefix="nexus-tools-ssh-") as directory:
            key = Path(directory) / "client"
            subprocess.run(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                check=True,
                capture_output=True,
                timeout=10,
            )
            setup = """import os,pwd,subprocess
from pathlib import Path
subprocess.run(['adduser','-D','-s','/bin/sh','fixture-target'],check=True,stdout=subprocess.DEVNULL)
subprocess.run(['chpasswd'],input='fixture-target:'+os.urandom(32).hex()+'\\n',text=True,check=True,stdout=subprocess.DEVNULL)
user=pwd.getpwnam('fixture-target')
directory=Path(user.pw_dir)/'.ssh';directory.mkdir(mode=0o700)
path=directory/'authorized_keys';path.write_text(PUBLIC);path.chmod(0o600)
os.chown(directory,user.pw_uid,user.pw_gid);os.chown(path,user.pw_uid,user.pw_gid)
subprocess.run(['ssh-keygen','-A'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
Path('/run/sshd').mkdir(exist_ok=True)
Path('/run/sshd/config').write_text('Port 22\\nHostKey /etc/ssh/ssh_host_ed25519_key\\nPasswordAuthentication no\\nKbdInteractiveAuthentication no\\nPermitRootLogin no\\nAllowUsers fixture-target\\nSubsystem sftp internal-sftp\\n')
os.execv('/usr/sbin/sshd',['/usr/sbin/sshd','-D','-e','-f','/run/sshd/config'])
"""
            subprocess.run(
                DOCKER
                + [
                    "run",
                    "--detach",
                    "--name",
                    name,
                    "--network",
                    network,
                    "--network-alias",
                    "target",
                    "--memory",
                    "256m",
                    "--pids-limit",
                    "64",
                    "--security-opt",
                    "no-new-privileges",
                    "--entrypoint",
                    "python3",
                    fixture_image,
                    "-I",
                    "-c",
                    "PUBLIC=" + repr(key.with_suffix(".pub").read_text()) + "\n" + setup,
                ],
                check=True,
                capture_output=True,
                timeout=15,
            )
            for _ in range(100):
                ready = subprocess.run(
                    DOCKER
                    + [
                        "exec",
                        name,
                        "python3",
                        "-I",
                        "-c",
                        "import socket; c=socket.create_connection(('127.0.0.1',22),timeout=1); assert c.recv(128).startswith(b'SSH-'); c.close()",
                    ],
                    capture_output=True,
                    timeout=5,
                )
                if ready.returncode == 0:
                    break
                time.sleep(0.1)
            else:
                logs = subprocess.run(
                    DOCKER + ["logs", "--tail", "20", name],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                raise RuntimeError(
                    "Disposable SSH target failed to start: " + (logs.stdout + logs.stderr)[-2048:]
                )
            host_key = subprocess.check_output(
                DOCKER + ["exec", name, "cat", "/etc/ssh/ssh_host_ed25519_key.pub"],
                text=True,
                timeout=5,
            )
            payload["bundle"]["files"] = {
                "main.yml": """---
- hosts: all
  gather_facts: false
  tasks:
    - ansible.builtin.copy:
        dest: /home/fixture-target/proof
        content: "{{ private_value }}"
        mode: '0600'
      no_log: true
"""
            }
            payload["targets"][0].update(
                host="target",
                user="fixture-target",
                privateKey=key.read_text(),
                knownHosts="target " + host_key,
            )
            payload["id"] = uuid.uuid4().hex
            result = run_worker(image, payload, network)
            report = json.loads(result.stdout)
            if (
                result.returncode
                or report.get("state") != "playbook_exited"
                or report["hosts"]["fixture"]["changed"] != 1
            ):
                raise RuntimeError("Packaged SSH playbook failed: " + json.dumps(report))
            proof = subprocess.check_output(
                DOCKER + ["exec", name, "cat", "/home/fixture-target/proof"], text=True, timeout=5
            )
            if (
                proof != payload["variables"]["private_value"]
                or proof in result.stdout + result.stderr
            ):
                raise RuntimeError("Remote write or output redaction failed.")
            # A different valid key is not a trusted server. The failed run must
            # leave the previously written remote value unchanged.
            payload["id"] = uuid.uuid4().hex
            payload["targets"][0]["knownHosts"] = "target " + key.with_suffix(".pub").read_text()
            payload["variables"]["private_value"] = uuid.uuid4().hex
            result = run_worker(image, payload, network)
            report = json.loads(result.stdout)
            if result.returncode == 0 or report["hosts"]["fixture"]["unreachable"] != 1:
                raise RuntimeError("A changed SSH host key was accepted.")
            if (
                subprocess.check_output(
                    DOCKER + ["exec", name, "cat", "/home/fixture-target/proof"],
                    text=True,
                    timeout=5,
                )
                != proof
            ):
                raise RuntimeError("A rejected SSH target was modified.")
            if managed:
                # The Go test uses its own managed worker network and Unix socket.
                # Reuse this target, including the deliberately incorrect host key.
                container = subprocess.check_output(
                    DOCKER + ["inspect", "--format", "{{.Id}}", name], text=True, timeout=5
                ).strip()
                fixture = Path(directory) / "managed-ssh.json"
                payload["variables"]["private_value"] = uuid.uuid4().hex
                with fixture.open("x", encoding="utf-8") as output:
                    fixture.chmod(0o600)
                    json.dump(
                        {
                            "container": container,
                            "input": payload,
                            "hostKey": "target " + host_key,
                        },
                        output,
                    )
                subprocess.run(
                    [
                        "go",
                        "test",
                        "-race",
                        "-v",
                        "-count=1",
                        "-run",
                        "^TestManagedRuntimeReachesVerifiedSSH$",
                        "./internal/toolruntime",
                        "-runtime-tools-image",
                        image,
                        "-runtime-ssh-fixture",
                        str(fixture),
                    ],
                    cwd=ROOT / "nexus",
                    check=True,
                    timeout=150,
                )
                observed = subprocess.check_output(
                    DOCKER + ["exec", name, "cat", "/home/fixture-target/proof"],
                    text=True,
                    timeout=5,
                )
                if observed != payload["variables"]["private_value"]:
                    raise RuntimeError("The side effect of the managed worker was not observed.")
        print(
            "Packaged SSH worker passed: private target, real write, scoped key input, redacted output and rejected host-key change."
        )
    finally:
        subprocess.run(DOCKER + ["rm", "--force", name], capture_output=True, timeout=15)
        subprocess.run(DOCKER + ["network", "rm", network], capture_output=True, timeout=15)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--ssh-image", help="Already-local disposable SSH fixture image")
    parser.add_argument(
        "--managed-ssh", action="store_true", help="Also test SSH through the managed helper"
    )
    args = parser.parse_args()
    if args.managed_ssh and not args.ssh_image:
        parser.error("--managed-ssh needs --ssh-image")
    image = args.image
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
    probe = """import ctypes,errno,os
from pathlib import Path
assert os.geteuid() == 10002 and os.getegid() == 10002 and os.getgroups() == []
status=Path('/proc/self/status').read_text().splitlines()
for key in ('CapInh:', 'CapPrm:', 'CapEff:', 'CapAmb:'):
    assert int(next(line.split()[1] for line in status if line.startswith(key)),16) == 0
assert next(line.split()[1] for line in status if line.startswith('NoNewPrivs:')) == '1'
assert not Path('/var/run/docker.sock').exists()
assert 'SSH_AUTH_SOCK' not in os.environ and 'NEXUS_ENCRYPTION_KEY' not in os.environ
for path in ('/proc/1/fd/1', '/proc/1/mem', '/var/lib/nexus-ansible/environment/.nexus-environment.json'):
    try:
        os.close(os.open(path, os.O_RDONLY))
    except PermissionError:
        pass
    else:
        raise AssertionError('supervisor boundary was readable')
libc=ctypes.CDLL(None,use_errno=True)
assert libc.ptrace(16,1,0,0) == -1 and ctypes.get_errno() == errno.EPERM
os.write(1,b'isolated')
"""
    playbook = """---
- hosts: all
  connection: local
  gather_facts: false
  tasks:
    - ansible.builtin.assert:
        that:
          - lookup('pipe', '/usr/bin/python3 -I ' + playbook_dir + '/probe.py') == 'isolated'
    - ansible.builtin.debug:
        msg: "{{ private_value }}"
"""
    payload = {
        "id": uuid.uuid4().hex,
        "bundle": {
            "main": "main.yml",
            "files": {"main.yml": playbook, "probe.py": probe},
            "variables": [],
        },
        "options": {
            "mode": "apply",
            "tags": [],
            "skipTags": [],
            "verbosity": 0,
            "timeoutSeconds": 60,
        },
        "variables": {"private_value": uuid.uuid4().hex},
        "targets": [
            {
                "serverId": "fixture",
                "alias": "nexus_host_" + "a" * 64,
                "host": "192.0.2.1",
                "port": 22,
                "user": "fictional",
                "privateKey": "unused local-test credential",
                "knownHosts": "",
            }
        ],
    }
    result = run_worker(image, payload)
    report = json.loads(result.stdout)
    if (
        result.returncode
        or report.get("state") != "playbook_exited"
        or report["exitCode"] != 0
        or report["hosts"]["fixture"]["ok"] != 2
        or len(report["tasks"]) != 2
        or payload["variables"]["private_value"] in result.stdout + result.stderr
    ):
        raise RuntimeError("Isolated packaged playbook failed: " + json.dumps(report))
    # A project may create malicious artifacts. The trusted parent must reject
    # non-regular files without following a link or blocking on a FIFO.
    for kind, task in (
        ("fifo", "mkfifo /run/nexus-ansible-job/home/recap.json"),
        ("symlink", "ln -s /proc/1/mem /run/nexus-ansible-job/home/recap.json"),
    ):
        payload["id"] = uuid.uuid4().hex
        payload["bundle"]["files"]["main.yml"] = (
            "---\n- hosts: all\n  connection: local\n  gather_facts: false\n  tasks:\n"
            + "    - ansible.builtin.command: "
            + task
            + "\n"
        )
        result = run_worker(image, payload)
        if (
            result.returncode == 0
            or json.loads(result.stdout).get("state") != "playbook_setup_or_process_failed"
        ):
            raise RuntimeError("Unsafe " + kind + " job artifact was accepted.")
    payload["id"] = uuid.uuid4().hex
    payload["bundle"]["files"] = {
        "main.yml": """---
- hosts: all
  connection: local
  gather_facts: false
  tasks:
    - ansible.builtin.command: /usr/bin/python3 {{ playbook_dir }}/detach.py
""",
        "detach.py": """import os,time
if os.fork() == 0:
    os.setsid()
    descriptor=os.open('/dev/null',os.O_RDWR)
    for target in (0,1,2): os.dup2(descriptor,target)
    time.sleep(120)
""",
    }
    started = time.monotonic()
    result = run_worker(image, payload)
    if (
        result.returncode
        or json.loads(result.stdout).get("exitCode") != 0
        or time.monotonic() - started > 30
    ):
        raise RuntimeError("A detached descendant prevented worker termination.")
    payload["id"] = uuid.uuid4().hex
    payload["options"]["timeoutSeconds"] = 10
    payload["bundle"]["files"]["main.yml"] += "    - ansible.builtin.command: sleep 120\n"
    result = run_worker(image, payload)
    if result.returncode != 124 or result.stdout:
        raise RuntimeError("The worker deadline did not terminate the private PID namespace.")
    payload["options"]["timeoutSeconds"] = 60
    if args.ssh_image:
        check_ssh(image, args.ssh_image, payload, managed=args.managed_ssh)
    print(
        "Managed execution image passed: locked offline readiness, readonly environment, no runtime installer, rejected lock mismatch, actual playbook as UID10002 without capabilities/supervisor access, private output and rejected FIFO/symlink artifacts."
    )


if __name__ == "__main__":
    main()
