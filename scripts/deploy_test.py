#!/usr/bin/env python3
"""Deployment preparation tests. Docker and service starts are replaced by fixtures."""

import argparse
import http.client
import importlib.util
import json
import os
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import unittest
from contextlib import closing
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from threading import Thread
from unittest.mock import MagicMock, patch

import yaml

spec = importlib.util.spec_from_file_location("deploy", Path(__file__).with_name("deploy.py"))
deploy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(deploy)

fixture_spec = importlib.util.spec_from_file_location(
    "deploy_lab", Path(__file__).with_name("deploy_lab.py")
)
fixture = importlib.util.module_from_spec(fixture_spec)
fixture_spec.loader.exec_module(fixture)


class DeploymentTests(unittest.TestCase):
    def test_managed_install_mounts_docker_only_in_the_helper(self):
        helper = "sha256:" + "a" * 64
        worker = "sha256:" + "b" * 64
        vault = "sha256:" + "c" * 64
        with tempfile.TemporaryDirectory() as directory:
            config_root = Path(directory) / "runtime"
            with patch.object(deploy.os, "getuid", return_value=1000):
                execute = MagicMock()
                mounts = deploy.managed_tools_mounts(
                    execute, config_root, "/var/run/docker.sock", helper, worker, vault, 1000, 1000
                )
            args = execute.call_args.args[0]
            config = json.loads(execute.call_args.kwargs["stdin"])
            self.assertNotIn("/var/run/docker.sock", " ".join(args))
            self.assertNotIn(config["installationId"], " ".join(args))
            self.assertEqual(config["toolsImage"], worker)
            self.assertEqual(config["vaultImage"], vault)
            self.assertEqual(config["collectionsDir"], str(config_root / "collections"))
            compose = yaml.safe_load("services:\n  nexus:\n    volumes:\n" + mounts)
            services = compose["services"]
            api_mounts = services["nexus"]["volumes"]
            self.assertEqual(len(api_mounts), 2)
            self.assertTrue(all(mount.endswith(":ro") for mount in api_mounts))
            self.assertTrue(
                all(
                    "docker.sock" not in mount and "runtime/state" not in mount
                    for mount in api_mounts
                )
            )
            self.assertEqual(services["tools-runtime"]["networks"], ["vault-control"])
            self.assertTrue(compose["networks"]["vault-control"]["internal"])
            self.assertEqual(
                compose["networks"]["vault-control"]["labels"]["io.nexus.installation"],
                config["installationId"],
            )
            self.assertEqual(
                services["tools-runtime"]["volumes"][0]["target"], "/var/run/docker.sock"
            )
            self.assertFalse(services["tools-runtime"]["volumes"][0]["bind"]["create_host_path"])
            self.assertIn(
                "./runtime/collections:/var/lib/nexus-ansible/collections/artifacts",
                services["tools-runtime"]["volumes"],
            )
            self.assertIn(
                "./runtime/vault/private:/var/lib/nexus-vault",
                services["tools-runtime"]["volumes"],
            )

    def test_idle_tcp_preconnect_does_not_block_tls_proxy(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", "5")
                self.end_headers()
                self.wfile.write(b"ready")

            def log_message(self, *_):
                pass

        with tempfile.TemporaryDirectory(prefix="nexus-proxy-test-") as directory:
            cert, key = [Path(directory) / name for name in ("cert.pem", "key.pem")]
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:prime256v1",
                    "-nodes",
                    "-days",
                    "1",
                    "-subj",
                    "/CN=127.0.0.1",
                    "-addext",
                    "subjectAltName=IP:127.0.0.1",
                    "-keyout",
                    str(key),
                    "-out",
                    str(cert),
                ],
                check=True,
                capture_output=True,
            )
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(cert, key)
            server = fixture.tls_proxy_server(context, Handler)
            # Queue an idle browser preconnect first. It sends no ClientHello.
            idle = socket.create_connection(server.server_address, timeout=1)
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            client = http.client.HTTPSConnection(
                "127.0.0.1",
                server.server_port,
                timeout=1,
                context=ssl.create_default_context(cafile=str(cert)),
            )
            try:
                client.request("GET", "/fixture")
                response = client.getresponse()
                self.assertEqual(response.status, 200)
                self.assertEqual(response.read(), b"ready")
            finally:
                client.close()
                idle.close()
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)
                self.assertFalse(thread.is_alive())

    def test_default_install_requires_signature_tool_before_any_build(self):
        with (
            patch.object(deploy.sys, "argv", ["deploy.py"]),
            patch.object(deploy.sys.stdin, "isatty", return_value=True),
            patch.object(deploy.shutil, "which", return_value=None),
            patch.object(deploy.subprocess, "run") as execute,
        ):
            with self.assertRaisesRegex(RuntimeError, "cosign"):
                deploy.main()
            execute.assert_not_called()

    def test_default_directory_preserves_the_ignored_developer_layout(self):
        with tempfile.TemporaryDirectory() as directory:
            prompts = []

            def answer(label, default=""):
                prompts.append((label, default))
                return default

            with (
                patch.object(deploy.sys, "argv", ["deploy.py", "--image", "fixture"]),
                patch.object(deploy.sys.stdin, "isatty", return_value=True),
                patch.object(deploy.Path, "cwd", return_value=Path(directory)),
                patch.object(deploy, "ask", side_effect=answer),
                patch.object(deploy, "yes", return_value=False),
                patch.object(
                    deploy.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess([], 0, stdout="fixture", stderr=""),
                ),
                patch.dict(os.environ, {"DOCKER_HOST": "unix:///fixture"}),
            ):
                deploy.main()
            self.assertIn(
                ("New installation directory", str(Path(directory) / "deployment")), prompts
            )
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_module_switch_cleanup_preserves_credentials_and_other_values(self):
        preserved = b"NEXUS_PASSWORD_HASH='fixture=hash'\r\nNEXUS_ENCRYPTION_KEY='fixture-key'\r\n"
        suffix = b"NEXUS_NOTE='NEXUS_ENABLE_EXAMPLE=true'\r\nNEXUS_SESSION_IDLE_TTL=2h"
        source = (
            preserved
            + b" export NEXUS_ENABLE_EXAMPLE=true\r\n # NEXUS_ENABLE_EXAMPLE=false\r\n"
            + suffix
        )
        self.assertEqual(deploy.deployment_config(source), preserved + suffix)

    def test_snapshot_includes_wal_and_never_overwrites(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original = sqlite3.connect(root / "source.db")
            original.execute("PRAGMA journal_mode=WAL")
            original.execute("CREATE TABLE sample(value text)")
            original.execute("INSERT INTO sample VALUES('preserved')")
            original.commit()
            deploy.snapshot(root / "source.db", root / "copy.db")
            with closing(sqlite3.connect(root / "copy.db")) as copied:
                self.assertEqual(
                    copied.execute("SELECT value FROM sample").fetchone()[0], "preserved"
                )
            self.assertEqual((root / "copy.db").stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                deploy.snapshot(root / "source.db", root / "copy.db")
            original.close()

    def test_release_tag_is_verified_and_pinned_before_use(self):
        key = "sha256:" + "a" * 64
        pinned = deploy.RELEASE_IMAGE + "@" + key
        reference = deploy.release_reference("1.2.3-rc.4")
        execute = MagicMock(
            side_effect=[MagicMock(stdout=f"Digest: {key}\n"), MagicMock(), MagicMock()]
        )
        self.assertEqual(deploy.pull_release(execute, reference), pinned)
        commands = [call.args[0] for call in execute.call_args_list]
        self.assertEqual(commands[0], ["docker", "pull", reference])
        self.assertEqual(commands[1][:2], ["cosign", "verify"])
        self.assertIn(deploy.RELEASE_IDENTITY, commands[1])
        self.assertEqual(commands[1][-1], pinned)
        self.assertEqual(commands[2], ["docker", "pull", pinned])

    def test_release_digest_failure_stops_before_pull(self):
        key = "sha256:" + "f" * 64
        execute = MagicMock(side_effect=subprocess.CalledProcessError(1, ["cosign", "verify"]))
        with self.assertRaises(subprocess.CalledProcessError):
            deploy.pull_release(execute, deploy.release_reference(key))
        execute.assert_called_once()
        with self.assertRaises(argparse.ArgumentTypeError):
            deploy.release_reference("other.example/nexus:latest")

    def test_release_tools_are_pulled_by_signed_native_binding(self):
        image = deploy.release_reference("sha256:" + "a" * 64)
        bindings = dict(
            zip(deploy.COMPONENTS, ["sha256:" + char * 64 for char in "bcd"], strict=True)
        )
        image_ids = dict(
            zip(deploy.COMPONENTS, ["sha256:" + char * 64 for char in "ef1"], strict=True)
        )
        outputs = [
            json.dumps({deploy.COMPANION_LABEL: json.dumps(bindings)}),
            "linux/arm64",
        ]
        for component in deploy.COMPONENTS:
            outputs.extend(["", "linux/arm64 " + image_ids[component]])
        execute = MagicMock(side_effect=[MagicMock(stdout=output) for output in outputs])
        self.assertEqual(deploy.release_companions(execute, image), image_ids)
        pulls = [
            call.args[0]
            for call in execute.call_args_list
            if call.args[0][:2] == ["docker", "pull"]
        ]
        self.assertEqual(
            pulls,
            [
                ["docker", "pull", "--platform", "linux/arm64", deploy.RELEASE_IMAGE + "@" + digest]
                for digest in bindings.values()
            ],
        )

    def test_release_tools_refuse_external_or_partial_bindings(self):
        image = deploy.release_reference("sha256:" + "a" * 64)
        execute = MagicMock(
            return_value=MagicMock(
                stdout=json.dumps(
                    {deploy.COMPANION_LABEL: json.dumps({"helper": "other.example/nexus:latest"})}
                )
            )
        )
        with self.assertRaisesRegex(RuntimeError, "invalid managed tool"):
            deploy.release_companions(execute, image)
        execute.assert_called_once()
        execute = MagicMock(return_value=MagicMock(stdout="{}"))
        self.assertEqual(deploy.release_companions(execute, image), {})
        execute.assert_called_once()

    def migration(self, fails=False, source=False):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            old = root / "old.db"
            with closing(sqlite3.connect(old)) as database, database:
                database.execute("CREATE TABLE sample(value text)")
                database.execute("INSERT INTO sample VALUES('old database')")
            config = root / "old.env"
            config.write_text(
                "NEXUS_PASSWORD_HASH='fixture-hash'\nNEXUS_ENCRYPTION_KEY=fixture-key\n"
                "NEXUS_ENABLE_EXAMPLE=true\nNEXUS_SESSION_IDLE_TTL=1h\n"
            )
            binary = root / "old-nexus"
            binary.write_bytes(b"fixture executable")
            destination = root / "new"
            commands = []
            choices = []

            def run(args, **kwargs):
                commands.append(args)
                if args[:3] == ["docker", "context", "show"]:
                    text = "fixture"
                elif args[:3] == ["docker", "image", "inspect"]:
                    text = "sha256:" + "a" * 64
                else:
                    text = ""
                if "db-migrate" in args and fails:
                    raise subprocess.CalledProcessError(1, args, stderr="must not be printed")
                return subprocess.CompletedProcess(args, 0, stdout=text, stderr="")

            def ask(label, default=""):
                if label.startswith("Fresh"):
                    return "migrate"
                if label.startswith("Existing matching"):
                    return str(config)
                if label.startswith("Existing database"):
                    return str(old)
                if label.startswith("Old Nexus executable"):
                    return str(binary)
                if label.startswith("Stop the old"):
                    return "STOPPED"
                return default

            opener = MagicMock()

            def choose(label, default=False):
                choices.append(label)
                return default

            opener.open.return_value.__enter__.return_value.status = 200
            image_args = ["--build"] if source else ["--image", "fixture"]
            with (
                patch.object(
                    deploy.sys,
                    "argv",
                    ["deploy.py", "--directory", str(destination), *image_args],
                ),
                patch.object(deploy.sys.stdin, "isatty", return_value=True),
                patch.object(deploy, "ask", side_effect=ask),
                patch.object(deploy, "yes", side_effect=choose),
                patch.object(deploy.subprocess, "run", side_effect=run),
                patch.object(deploy.urllib.request, "build_opener", return_value=opener),
                patch.dict(os.environ, {"DOCKER_HOST": "unix:///fixture"}),
            ):
                old_umask = os.umask(0o077)
                try:
                    if fails:
                        with self.assertRaises(subprocess.CalledProcessError):
                            deploy.main()
                    else:
                        deploy.main()
                finally:
                    os.umask(old_umask)
            self.assertEqual(config.read_text(), (destination / "recovery" / ".env").read_text())
            self.assertIn("NEXUS_ENCRYPTION_KEY=fixture-key", (destination / ".env").read_text())
            self.assertEqual(
                (destination / ".env").read_text().count("NEXUS_SESSION_IDLE_TTL=1h"), 1
            )
            self.assertNotIn("NEXUS_ENABLE_", (destination / ".env").read_text())
            self.assertFalse(any("Enable " in question for question in choices))
            self.assertNotIn("setup", [part for command in commands for part in command])
            self.assertEqual(any("up" in command for command in commands), not fails)
            if source:
                probes = [command for command in commands if "runtime-health" in command]
                self.assertEqual(len(probes), 1)
                self.assertEqual(
                    probes[0][-5:], ["exec", "-T", "nexus", "/app/nexus", "runtime-health"]
                )
            for path in [
                old,
                destination / "recovery" / "nexus.db",
                destination / "data" / "nexus.db",
            ]:
                with closing(sqlite3.connect(path)) as database:
                    self.assertEqual(
                        database.execute("SELECT value FROM sample").fetchone()[0], "old database"
                    )
            self.assertTrue((destination / "recovery" / "nexus").exists())
            self.assertEqual((destination / ".env").stat().st_mode & 0o777, 0o600)

    def test_migration_keeps_original_key_and_source(self):
        self.migration()

    def test_failed_migration_never_starts_service(self):
        self.migration(fails=True)

    def test_source_install_probes_the_helper_through_the_nexus_binary(self):
        self.migration(source=True)


if __name__ == "__main__":
    unittest.main()
