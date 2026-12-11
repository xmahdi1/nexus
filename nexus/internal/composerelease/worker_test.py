"""Run the real release worker against a fixture Docker command interface."""

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


path = Path(__file__).with_name("worker.py")
spec = importlib.util.spec_from_file_location("compose_release_fixture", path)
worker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(worker)

PREVIOUS = "sha256:" + "a" * 64
APPROVED = "sha256:" + "b" * 64
IMAGE = "ghcr.io/example/web@" + APPROVED
RECIPE = b"services:\n  web:\n    image: ghcr.io/example/web:old\n"


class RolloutFixture(unittest.TestCase):
    def run_worker(
        self, tamper=False, unhealthy=False, scaled=False, require_health=False
    ):
        with tempfile.TemporaryDirectory(prefix="compose-release-test-") as raw:
            root = Path(raw)
            (root / worker.RECIPE).write_bytes(RECIPE)
            project = os.open(root, os.O_DIRECTORY)
            self.addCleanup(os.close, project)
            request = {
                "directory": raw,
                "service": "web",
                "image": IMAGE,
                "requireHealth": require_health,
            }
            actions = []
            inspect_file = os.fstat

            def fixture_stat(descriptor):
                # The worker runs as root on the managed host. CI owns these
                # temporary files, so only substitute their expected owner.
                info = list(inspect_file(descriptor))
                info[4] = 0  # st_uid
                return os.stat_result(info)

            def docker(args, timeout=20, capture=True):
                if "ps" in args:
                    return "c" * 64
                if args[0] == "inspect":
                    identity = APPROVED if "up" in actions else PREVIOUS
                    health = "unhealthy" if unhealthy else "healthy"
                    return f"{identity} true {health} {raw}"
                if args[:2] == ["image", "inspect"]:
                    if args[-2] == "{{json .Config.Healthcheck}}":
                        return "null"
                    return (
                        json.dumps(["ghcr.io/example/web@" + PREVIOUS])
                        if args[-1] == PREVIOUS
                        else APPROVED
                    )
                if "config" in args:
                    data = json.loads(Path(args[args.index("config") - 1]).read_text())
                    self.assertEqual(data["services"], {"web": {"image": IMAGE}})
                    if scaled:
                        data["services"]["web"]["scale"] = 2
                    return json.dumps(data)
                if "pull" in args:
                    self.assertEqual(args[-4:], ["pull", "--policy", "always", "web"])
                    actions.append("pull")
                    if tamper:
                        (root / worker.RECIPE).write_bytes(RECIPE + b"# changed\n")
                    return ""
                if "up" in args:
                    self.assertEqual(
                        args[-10:],
                        [
                            "up",
                            "--detach",
                            "--no-deps",
                            "--no-build",
                            "--pull",
                            "never",
                            "--wait",
                            "--wait-timeout",
                            "90",
                            "web",
                        ],
                    )
                    actions.append("up")
                    return ""
                self.fail(f"unexpected Docker call {args!r}")

            log = io.StringIO()
            with (
                patch.object(worker, "docker", docker),
                patch.object(worker, "TEMP_ROOT", raw),
                patch.object(worker.os, "fstat", side_effect=fixture_stat),
                contextlib.redirect_stdout(log),
            ):
                if tamper or unhealthy or scaled or require_health:
                    with self.assertRaises(worker.ReleaseError):
                        worker.apply(project, request, RECIPE)
                    self.assertFalse((root / worker.OVERRIDE).exists())
                else:
                    worker.apply(project, request, RECIPE)
                    self.assertEqual((root / worker.RECIPE).read_bytes(), RECIPE)
                    self.assertEqual(
                        json.loads((root / worker.OVERRIDE).read_text())["services"][
                            "web"
                        ]["image"],
                        IMAGE,
                    )
                    self.assertIn("Approved image verified", log.getvalue())
            self.assertIn(
                "Previous repository digest ghcr.io/example/web@" + PREVIOUS,
                log.getvalue(),
            )
            self.assertEqual(
                actions,
                []
                if scaled
                else ["pull"]
                if tamper or require_health
                else ["pull", "up"],
            )

    def test_rollout_persists_pin_and_previous_image(self):
        self.run_worker()

    def test_changed_reviewed_file_stops_before_up(self):
        self.run_worker(tamper=True)

    def test_unhealthy_rollout_never_claims_success(self):
        self.run_worker(unhealthy=True)

    def test_replica_changes_do_not_reach_docker(self):
        self.run_worker(scaled=True)

    def test_required_health_check_blocks_up_when_missing(self):
        self.run_worker(require_health=True)

    def test_incomplete_digest_list_has_no_rollback_candidate(self):
        digests = ["ghcr.io/example/web@" + PREVIOUS]
        digests.extend(
            f"ghcr.io/example/other-{number}@{PREVIOUS}" for number in range(7)
        )
        digests.append(IMAGE)
        log = io.StringIO()
        with (
            patch.object(worker, "docker", return_value=json.dumps(digests)),
            contextlib.redirect_stdout(log),
        ):
            worker.previous_images(PREVIOUS, "ghcr.io/example/web", "true", "healthy")
        self.assertNotIn("Rollback candidate", log.getvalue())

    def test_attestation_checks_exact_artifact_and_workflow(self):
        scope = {
            "repository": "fixture/project",
            "workflow": ".github/workflows/build.yml",
            "branch": "main",
        }
        commit = "c" * 40
        with (
            patch.object(worker.subprocess, "run") as verify,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            worker.verify_attestation(IMAGE, {"scope": scope, "commit": commit})
        args = verify.call_args.args[0]
        self.assertEqual(args[:4], ["gh", "attestation", "verify", "oci://" + IMAGE])
        self.assertEqual(
            args[args.index("--signer-workflow") + 1],
            "fixture/project/.github/workflows/build.yml",
        )
        self.assertEqual(args[args.index("--source-ref") + 1], "refs/heads/main")
        self.assertEqual(args[args.index("--source-digest") + 1], commit)
        self.assertEqual(verify.call_args.kwargs["timeout"], 60)


if __name__ == "__main__":
    unittest.main()
