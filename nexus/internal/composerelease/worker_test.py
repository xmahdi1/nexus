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
    def run_worker(self, tamper=False, unhealthy=False, scaled=False):
        with tempfile.TemporaryDirectory(prefix="compose-release-test-") as raw:
            root = Path(raw)
            (root / worker.RECIPE).write_bytes(RECIPE)
            project = os.open(root, os.O_DIRECTORY)
            self.addCleanup(os.close, project)
            request = {"directory": raw, "service": "web", "image": IMAGE}
            actions = []

            def docker(args, timeout=20, capture=True):
                if "ps" in args:
                    return "c" * 64
                if args[0] == "inspect":
                    identity = APPROVED if "up" in actions else PREVIOUS
                    health = "unhealthy" if unhealthy else "healthy"
                    return f"{identity} true {health} {raw}"
                if args[:2] == ["image", "inspect"]:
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
                contextlib.redirect_stdout(log),
            ):
                if tamper or unhealthy or scaled:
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
                actions, [] if scaled else ["pull"] if tamper else ["pull", "up"]
            )

    def test_rollout_persists_pin_and_previous_image(self):
        self.run_worker()

    def test_changed_reviewed_file_stops_before_up(self):
        self.run_worker(tamper=True)

    def test_unhealthy_rollout_never_claims_success(self):
        self.run_worker(unhealthy=True)

    def test_replica_changes_do_not_reach_docker(self):
        self.run_worker(scaled=True)


if __name__ == "__main__":
    unittest.main()
