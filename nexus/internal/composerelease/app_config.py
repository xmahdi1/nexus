CONFIG_ID = re.compile(r"[a-f0-9]{32}")
CONTAINER_ID = re.compile(r"[a-f0-9]{64}")
SECRET_FILE = re.compile(r"[a-f0-9]{64}")
RECEIPT = ".nexus-config-receipt"


def checksum(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def config_base(directory):
    return [
        "compose",
        "--env-file",
        "/dev/null",
        "--project-name",
        Path(directory).name,
        "--project-directory",
        directory,
    ]


def running_services(directory):
    name = Path(directory).name
    ids = docker(
        [
            "ps",
            "-aq",
            "--no-trunc",
            "--filter",
            "label=com.docker.compose.project=" + name,
        ]
    ).split()
    if len(ids) > 80 or any(not CONTAINER_ID.fullmatch(identity) for identity in ids):
        raise ReleaseError("could not identify Compose services")
    if not ids:
        return {}
    raw = docker(
        [
            "inspect",
            "--type",
            "container",
            "--format",
            '{{.Id}} {{.Image}} {{.State.Running}} {{with index .State "Health"}}{{.Status}}{{else}}none{{end}} '
            '{{index .Config.Labels "com.docker.compose.project.working_dir"}} '
            '{{index .Config.Labels "com.docker.compose.service"}} '
            '{{index .Config.Labels "com.docker.compose.config-hash"}}',
            *ids,
        ]
    )
    result = {}
    seen = set()
    for line in raw.splitlines():
        fields = line.split()
        if (
            len(fields) != 7
            or fields[4] != directory
            or not SERVICE.fullmatch(fields[5])
        ):
            raise ReleaseError("Compose project identity changed")
        identity, image, running, health, _, service, config_hash = fields
        if not CONTAINER_ID.fullmatch(identity) or not SHA.fullmatch(image):
            raise ReleaseError("unexpected container identity")
        if service in seen:
            result.pop(service, None)
        elif running == "true" and health in ("none", "healthy"):
            result[service] = {
                "id": identity,
                "image": image,
                "configHash": config_hash,
            }
        seen.add(service)
    return result


def write_config_secrets(project, secrets):
    if not secrets:
        return
    if len(secrets) > 16:
        raise ReleaseError("too many secret references")
    try:
        os.mkdir(".nexus-secrets", 0o700, dir_fd=project)
    except FileExistsError:
        pass
    folder = os.open(".nexus-secrets", os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=project)
    try:
        info = os.fstat(folder)
        if info.st_uid != 0 or info.st_mode & 0o077:
            raise ReleaseError("unsafe secret directory")
        for name, encoded in secrets.items():
            value = base64.b64decode(encoded, validate=True)
            if not SECRET_FILE.fullmatch(name) or not 1 <= len(value) <= 4096:
                raise ReleaseError("invalid secret file")
            existing = read_file(folder, name, optional=True)
            if existing and existing != value:
                raise ReleaseError("a pinned secret changed")
            if not existing:
                write_project_file(folder, name, value)
            os.chmod(name, 0o444, dir_fd=folder, follow_symlinks=False)
    finally:
        os.close(folder)


def configuration_files(parent, name, recipe, override, image, service):
    base = parent / (name + ".yml")
    base.write_bytes(recipe)
    overlay = parent / (name + ".json")
    merged = dict(override["services"])
    merged[service] = {"image": image}
    overlay.write_text(json.dumps({"services": merged}))
    return ["-f", str(base), "-f", str(overlay)]


def restart_config(compose, service):
    docker(
        compose
        + [
            "up",
            "-d",
            "--no-deps",
            "--no-build",
            "--pull",
            "never",
            "--wait",
            "--wait-timeout",
            "45",
            service,
        ],
        timeout=65,
        capture=False,
    )


def matches_running(directory, recipe, override, service, live):
    with tempfile.TemporaryDirectory(
        prefix="nexus-app-config-check-", dir=TEMP_ROOT
    ) as scratch:
        parent = Path(scratch)
        base = config_base(directory)
        recipe_file = parent / RECIPE
        recipe_file.write_bytes(recipe)
        override_file = parent / OVERRIDE
        override_file.write_text(json.dumps(override))
        original = base + ["-f", str(recipe_file), "-f", str(override_file)]
        pinned = base + configuration_files(
            parent, "pinned", recipe, override, live["image"], service
        )
        expected = [service, live["configHash"]]
        for compose in (original, pinned):
            if docker(compose + ["config", "--hash", service]).split() == expected:
                return True
    return False


def apply_configuration(project, request, before, override, raw_override, current):
    directory, service = request["directory"], request["service"]
    identity = request["operation"]
    candidate = base64.b64decode(request["candidate"], validate=True)
    desired_image = request.get("image", "") or current["image"]
    if (
        not CONFIG_ID.fullmatch(identity)
        or not 0 < len(candidate) <= LIMIT
        or len(desired_image) > 255
    ):
        raise ReleaseError("invalid configuration request")
    if not SHA.fullmatch(desired_image) and not re.fullmatch(
        r"[a-zA-Z0-9][a-zA-Z0-9._:/-]*(?:@sha256:[a-f0-9]{64})?", desired_image
    ):
        raise ReleaseError("invalid configuration image")

    def complete(state):
        receipt = {"id": identity, "state": state}
        write_project_file(project, RECEIPT, json.dumps(receipt).encode())
        print(json.dumps(receipt))

    def files_unchanged():
        return (
            read_file(project, RECIPE) == before
            and read_file(project, OVERRIDE, optional=True) == raw_override
        )

    if (
        request["revision"] != checksum(before)
        or request["override"] != checksum(raw_override)
        or request["container"] != current["id"]
    ):
        complete("stale")
        return

    with tempfile.TemporaryDirectory(
        prefix="nexus-app-config-", dir=TEMP_ROOT
    ) as scratch:
        parent = Path(scratch)
        base = config_base(directory)
        previous = base + configuration_files(
            parent, "previous", before, override, current["image"], service
        )
        try:
            if not SHA.fullmatch(desired_image):
                if "@sha256:" not in desired_image:
                    raise ReleaseError("select an immutable image digest")
                # Resolve the selected image through Docker without logging registry output.
                docker(["pull", desired_image], timeout=100, capture=False)
            image_id = docker(
                ["image", "inspect", "--format", "{{.Id}}", desired_image]
            ).strip()
            if not SHA.fullmatch(image_id):
                raise ReleaseError("approved image was not found")
            write_config_secrets(project, request.get("secrets", {}))
            selected = base + configuration_files(
                parent, "selected", candidate, override, image_id, service
            )
            docker(selected + ["config", "--quiet"], capture=False)
            if (
                not files_unchanged()
                or running_services(directory).get(service) != current
            ):
                complete("stale")
                return
        except (ReleaseError, OSError, subprocess.SubprocessError):
            complete("rejected")
            return

        try:
            restart_config(selected, service)
            live = running_services(directory).get(service)
            if not live or live["image"] != image_id or not files_unchanged():
                raise ReleaseError("running configuration could not be verified")
        except (ReleaseError, OSError, subprocess.SubprocessError):
            if files_unchanged():
                try:
                    restart_config(previous, service)
                    live = running_services(directory).get(service)
                    if live and live["image"] == current["image"]:
                        complete("restored")
                        return
                except (ReleaseError, OSError, subprocess.SubprocessError):
                    pass
            complete("unknown")
            return

        write_project_file(project, RECIPE, candidate)
        complete("applied")


def config_operation(project, request, recipe, mode):
    directory = request["directory"]
    check_recipe_files(project)
    raw_override = read_file(project, OVERRIDE, optional=True)
    override = managed_override(raw_override)
    if mode == "config-stop":
        if request["revision"] != checksum(recipe):
            raise ReleaseError("Compose recipe changed")
        base = config_base(directory) + ["-f", str(Path(directory) / RECIPE)]
        if raw_override:
            base += ["-f", str(Path(directory) / OVERRIDE)]
        docker(base + ["down"], timeout=45, capture=False)
        return
    if mode == "config-inspect":
        services = running_services(directory)
        service = request.get("service", "")
        result = {
            "recipe": base64.b64encode(recipe).decode("ascii"),
            "override": checksum(raw_override),
            "imageOverrides": sorted(override["services"]),
            "services": services,
            "matches": service in services
            and matches_running(
                directory, recipe, override, service, services[service]
            ),
            "receipt": json.loads(
                read_file(project, RECEIPT, optional=True) or b"null"
            ),
        }
        print(json.dumps(result))
        return
    service = request.get("service", "")
    if mode != "config-apply" or not SERVICE.fullmatch(service):
        raise ReleaseError("invalid configuration operation")
    current = running_services(directory).get(service)
    if not current or not matches_running(
        directory, recipe, override, service, current
    ):
        raise ReleaseError("selected service is unavailable")
    apply_configuration(project, request, recipe, override, raw_override, current)
