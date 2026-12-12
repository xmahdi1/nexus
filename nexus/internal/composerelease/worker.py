"""Fixed Compose release worker. Only validated release metadata arrives on stdin."""

import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile


ROOT = "/opt/nexus-apps"
TEMP_ROOT = "/run"
RECIPE = "docker-compose.yml"
OVERRIDE = "docker-compose.override.yml"
ALTERNATES = (
    ".env",
    "compose.yaml",
    "compose.yml",
    "docker-compose.yaml",
    "compose.override.yaml",
    "compose.override.yml",
    "docker-compose.override.yaml",
)
DOCKER = ["docker", "--host", "unix:///var/run/docker.sock"]
LIMIT = 64 << 10
project_lock = None
IMAGE = re.compile(r"[a-z0-9][a-z0-9._:/-]{1,254}@sha256:[a-f0-9]{64}")
SHA = re.compile(r"sha256:[a-f0-9]{64}")
SERVICE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}")


class ReleaseError(Exception):
    """A fixed message that can be included in the operator's run log."""


def open_project(directory):
    if not directory.startswith(ROOT + "/") or not re.fullmatch(
        r"[a-zA-Z0-9][a-zA-Z0-9-]{0,63}", directory.removeprefix(ROOT + "/")
    ):
        raise ReleaseError("invalid project")
    descriptor = os.open("/", os.O_DIRECTORY)
    try:
        for name in directory[1:].split("/"):
            child = os.open(name, os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
            info = os.fstat(descriptor)
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise ReleaseError("unsafe project directory")
        return os.dup(descriptor)
    finally:
        os.close(descriptor)


def lock_project(project):
    descriptor = os.dup(project)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(descriptor)
        raise ReleaseError("Compose project is busy") from None
    return descriptor


def read_file(project, name, optional=False):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=project)
    except FileNotFoundError:
        if optional:
            return b""
        raise
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ReleaseError("unsafe Compose file")
        data = source.read(LIMIT + 1)
    if not data or len(data) > LIMIT:
        raise ReleaseError("invalid Compose file size")
    return data


def docker(args, timeout=20, capture=True):
    return subprocess.run(
        DOCKER + args,
        check=True,
        text=True,
        stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        pass_fds=() if project_lock is None else (project_lock,),
        timeout=timeout,
    ).stdout


def container(compose, service, directory):
    ids = docker(compose + ["ps", "--all", "--quiet", service]).split()
    if len(ids) != 1 or not re.fullmatch(r"[a-f0-9]{64}", ids[0]):
        raise ReleaseError("release needs a single existing Compose container")
    fields = docker(
        [
            "inspect",
            "--type",
            "container",
            "--format",
            '{{.Image}} {{.State.Running}} {{with index .State "Health"}}{{.Status}}{{else}}none{{end}} '
            '{{index .Config.Labels "com.docker.compose.project.working_dir"}}',
            ids[0],
        ]
    ).split()
    if len(fields) != 4 or fields[3] != directory or not SHA.fullmatch(fields[0]):
        raise ReleaseError("Compose project identity changed")
    return fields[:3]


def previous_images(previous, repository, running, health):
    print("Previous local image " + previous, flush=True)
    digests = (
        json.loads(
            docker(["image", "inspect", "--format", "{{json .RepoDigests}}", previous])
        )
        or []
    )
    candidates = set()
    for image in digests[:8]:
        if isinstance(image, str) and IMAGE.fullmatch(image):
            print("Previous repository digest " + image, flush=True)
            if image.startswith(repository + "@"):
                candidates.add(image)
    if (
        running == "true"
        and health in ("healthy", "none")
        and len(digests) <= 8
        and len(candidates) == 1
    ):
        print("Rollback candidate " + candidates.pop(), flush=True)


def verify_attestation(image, attestation):
    scope = attestation["scope"]
    repository = scope["repository"]
    args = [
        "gh",
        "attestation",
        "verify",
        "oci://" + image,
        "--hostname",
        "github.com",
        "--repo",
        repository,
        "--signer-workflow",
        repository + "/" + scope["workflow"],
        "--source-ref",
        "refs/heads/" + scope["branch"],
        "--cert-oidc-issuer",
        "https://token.actions.githubusercontent.com",
    ]
    if attestation.get("commit"):
        args.extend(["--source-digest", attestation["commit"]])
    try:
        subprocess.run(
            args,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=60,
        )
    except (OSError, subprocess.SubprocessError):
        raise ReleaseError("GitHub build attestation could not be verified") from None
    print("GitHub build attestation verified.", flush=True)


def has_health_check(selected, image):
    health = selected.get("healthcheck", {})
    if health.get("disable"):
        return False
    if "test" in health:
        return bool(health["test"]) and health["test"][0] != "NONE"
    inherited = json.loads(
        docker(["image", "inspect", "--format", "{{json .Config.Healthcheck}}", image])
    )
    test = inherited and inherited.get("Test")
    return bool(test) and test[0] != "NONE"


def managed_override(raw):
    if not raw:
        return {"x-nexus-release": 1, "services": {}}
    data = json.loads(raw)
    if set(data) != {"x-nexus-release", "services"} or data["x-nexus-release"] != 1:
        raise ReleaseError("existing override is unmanaged")
    for service, options in data["services"].items():
        if (
            not SERVICE.fullmatch(service)
            or set(options) != {"image"}
            or not IMAGE.fullmatch(options["image"])
        ):
            raise ReleaseError("invalid managed Compose override")
    return data


def write_project_file(project, name, data):
    temporary = ".nexus-release-" + os.urandom(8).hex()
    descriptor = os.open(
        temporary,
        os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
        0o600,
        dir_fd=project,
    )
    try:
        with os.fdopen(descriptor, "wb") as target:
            target.write(data)
            target.flush()
            os.fsync(target.fileno())
        os.replace(temporary, name, src_dir_fd=project, dst_dir_fd=project)
        os.fsync(project)
    finally:
        try:
            os.unlink(temporary, dir_fd=project)
        except FileNotFoundError:
            pass


def check_recipe_files(project):
    for alternate in ALTERNATES:
        try:
            os.stat(alternate, dir_fd=project, follow_symlinks=False)
        except FileNotFoundError:
            continue
        raise ReleaseError("unexpected Compose file")


def apply(project, request, recipe):
    directory, service, image = (
        request[key] for key in ("directory", "service", "image")
    )
    if not SERVICE.fullmatch(service) or not IMAGE.fullmatch(image):
        raise ReleaseError("invalid release")
    require_health = request.get("requireHealth", False)
    check_recipe_files(project)
    old_override = read_file(project, OVERRIDE, optional=True)
    override = managed_override(old_override)
    with tempfile.TemporaryDirectory(
        prefix="nexus-compose-release-", dir=TEMP_ROOT
    ) as temp:
        base = Path(temp, RECIPE)
        base.write_bytes(recipe)
        current = Path(temp, "current.json")
        current.write_text(json.dumps(override))
        compose = [
            "compose",
            "--env-file",
            "/dev/null",
            "--project-directory",
            directory,
            "-f",
            str(base),
            "-f",
        ]
        previous, running, health = container(
            compose + [str(current)], service, directory
        )
        previous_images(previous, image.split("@", 1)[0], running, health)
        override["services"][service] = {"image": image}
        next_file = Path(temp, "release.json")
        payload = json.dumps(override, sort_keys=True).encode()
        next_file.write_bytes(payload)
        release = compose + [str(next_file)]
        model = json.loads(docker(release + ["config", "--format", "json"]))
        selected = model["services"][service]
        if selected["image"] != image:
            raise ReleaseError("resolved image does not match approval")
        if (
            selected.get("scale", 1) != 1
            or selected.get("deploy", {}).get("replicas", 1) != 1
        ):
            raise ReleaseError("this rollout requires a single replica")
        if request.get("attestation"):
            verify_attestation(image, request["attestation"])
        print("Pulling approved image.", flush=True)
        docker(
            release + ["pull", "--policy", "always", service],
            timeout=240,
            capture=False,
        )
        expected = docker(["image", "inspect", "--format", "{{.Id}}", image]).strip()
        if not SHA.fullmatch(expected):
            raise ReleaseError("approved image was not found after pull")
        if require_health and not has_health_check(selected, image):
            raise ReleaseError(
                "the destination requires a health check for this service"
            )
        if (
            read_file(project, RECIPE) != recipe
            or read_file(project, OVERRIDE, optional=True) != old_override
        ):
            raise ReleaseError("Compose files changed before rollout")
        print("Applying approved image and waiting for health.", flush=True)
        docker(
            release
            + [
                "up",
                "--detach",
                "--no-deps",
                "--no-build",
                "--pull",
                "never",
                "--wait",
                "--wait-timeout",
                "90",
                service,
            ],
            timeout=120,
            capture=False,
        )
        actual, running, health = container(release, service, directory)
        if actual != expected or running != "true" or health not in ("healthy", "none"):
            raise ReleaseError("running container does not match the approved image")
        if require_health and health != "healthy":
            raise ReleaseError("the destination requires a healthy container")
        if (
            read_file(project, RECIPE) != recipe
            or read_file(project, OVERRIDE, optional=True) != old_override
        ):
            raise ReleaseError("Compose files changed before saving the override")
        write_project_file(project, OVERRIDE, payload)
        print(
            "Approved image verified. "
            + (
                "Container health check passed."
                if health == "healthy"
                else "Container is running. It has no health check."
            )
        )


def main():
    global project_lock
    mode = sys.argv[1]
    request = json.loads(
        sys.stdin.buffer.read(512 * 1024 if mode.startswith("config-") else 4096)
    )
    with_project = open_project(request["directory"])
    lock = None
    try:
        if mode.startswith("config-") or mode == "apply":
            lock = lock_project(with_project)
            project_lock = lock
        recipe = read_file(with_project, RECIPE)
        if mode.startswith("config-"):
            config_operation(with_project, request, recipe, mode)
            return
        if sys.argv[1] == "inspect":
            check_recipe_files(with_project)
            managed_override(read_file(with_project, OVERRIDE, optional=True))
            docker(["version", "--format", "{{.Server.Version}}"], timeout=3)
            docker(["compose", "version", "--short"], timeout=3)
            print(base64.b64encode(recipe).decode("ascii"))
            return
        if request["revision"] != "sha256:" + hashlib.sha256(recipe).hexdigest():
            raise ReleaseError("reviewed Compose recipe changed")
        if sys.argv[1] == "read":
            print(base64.b64encode(recipe).decode("ascii"))
        elif sys.argv[1] == "apply":
            apply(with_project, request, recipe)
        else:
            raise ReleaseError("invalid mode")
    finally:
        project_lock = None
        if lock is not None:
            os.close(lock)
        os.close(with_project)


if __name__ == "__main__":
    try:
        main()
    except ReleaseError as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
    except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError):
        print(
            "Rollout stopped. Review the last completed step and inspect the app before another deployment.",
            file=sys.stderr,
        )
        sys.exit(1)
