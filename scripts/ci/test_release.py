#!/usr/bin/env python3
"""Check release identity and tag safety without credentials or network access."""

from io import BytesIO
from hashlib import sha256
import json
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import release

COMMIT = "a" * 40


def make_oci_archive(path, arch, version="0.1.0", component=None, companions=None):
    def add(name, data):
        item = tarfile.TarInfo(name)
        item.size = len(data)
        tar.addfile(item, BytesIO(data))

    def blob(media_type, value):
        data = json.dumps(value).encode()
        digest = release.digest(data)
        add("blobs/sha256/" + digest.split(":")[1], data)
        return {"mediaType": media_type, "size": len(data), "digest": digest}

    with tarfile.open(path, "w") as tar:
        labels = {
            release.PREFIX + "version": version,
            release.PREFIX + "revision": COMMIT,
        }
        if component:
            labels.update(
                {
                    "io.nexus.release.component": component,
                    "io.nexus.release.version": version,
                    "io.nexus.release.revision": COMMIT,
                }
            )
        if companions:
            labels[release.COMPANION_LABEL] = json.dumps(companions)
        config = blob(
            "application/vnd.oci.image.config.v1+json",
            {
                "os": "linux",
                "architecture": arch,
                "rootfs": {"type": "layers", "diff_ids": []},
                "config": {"Labels": labels},
            },
        )
        descriptor = blob(
            release.MANIFEST,
            {"schemaVersion": 2, "mediaType": release.MANIFEST, "config": config, "layers": []},
        )
        add("oci-layout", b'{"imageLayoutVersion":"1.0.0"}')
        add(
            "index.json",
            json.dumps({"schemaVersion": 2, "manifests": [descriptor]}).encode(),
        )


class ReleaseTests(unittest.TestCase):
    def test_architecture_and_version_are_checked(self):
        with TemporaryDirectory() as directory:
            archive = Path(directory) / "image.tar"
            make_oci_archive(archive, "amd64")
            descriptor = release.native_descriptor(archive, "amd64", "0.1.0", COMMIT)
            self.assertEqual(descriptor["platform"], {"os": "linux", "architecture": "amd64"})
            with self.assertRaises(ValueError):
                release.native_descriptor(archive, "arm64", "0.1.0", COMMIT)
            with self.assertRaises(ValueError):
                release.native_descriptor(archive, "amd64", "0.2.0", COMMIT)

    def test_same_release_requires_identical_digest(self):
        with patch.object(release, "remote_manifest", return_value=b"published bytes"):
            self.assertTrue(
                release.check_immutable_tag("local/test:1.0.0", release.digest(b"published bytes"))
            )
            with self.assertRaises(ValueError):
                release.check_immutable_tag("local/test:1.0.0", release.digest(b"new bytes"))

    def test_native_index_rejects_a_mismatched_companion(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            for arch in release.ARCHITECTURES:
                evidence = root / f"evidence-{arch}"
                evidence.mkdir()
                companions = {}
                for component in release.COMPONENTS:
                    archive = root / f"{component}-{arch}.tar"
                    make_oci_archive(archive, arch, component=component)
                    image, _ = release.native_image(archive, arch, "0.1.0", COMMIT, component)
                    release.write_json(
                        evidence / f"{component}.json",
                        {
                            "version": "0.1.0",
                            "commit": COMMIT,
                            "component": component,
                            "image": image,
                        },
                    )
                    companions[component] = image["digest"]
                app = root / f"app-{arch}.tar"
                make_oci_archive(app, arch, companions=companions)
                descriptor, labels = release.native_image(app, arch, "0.1.0", COMMIT)
                release.write_json(
                    evidence / "platform.json",
                    {
                        "version": "0.1.0",
                        "commit": COMMIT,
                        "image": descriptor,
                        "companions": release.bound_companions(labels),
                    },
                )
            self.assertEqual(len(release.release_index(root, "0.1.0", COMMIT)["manifests"]), 2)
            evidence = root / "evidence-arm64" / "vault.json"
            changed = json.loads(evidence.read_bytes())
            changed["image"]["digest"] = "sha256:" + "a" * 64
            release.write_json(evidence, changed)
            with self.assertRaisesRegex(ValueError, "different managed tools"):
                release.release_index(root, "0.1.0", COMMIT)

    def test_prereleases_leave_stable_aliases_alone(self):
        self.assertEqual(release.channel_tags("0.1.0-rc.1"), ())
        self.assertEqual(release.channel_tags("0.0.0-edge.2"), ("edge",))
        self.assertEqual(release.channel_tags("1.4.0"), ("latest", "1.4"))
        with self.assertRaises(ValueError):
            release.channel_tags("01.4.0")

    def test_older_build_does_not_move_a_channel(self):
        current = json.dumps({"annotations": {release.PREFIX + "version": "1.4.2"}}).encode()
        with (
            patch.object(release, "remote_manifest", return_value=current),
            patch.object(release, "put_index") as write,
        ):
            release.advance_channel("local/test:latest", b"older", "1.3.0")
            write.assert_not_called()


class InstallationAssetsTests(unittest.TestCase):
    def test_versioned_files_pin_image_and_checksums(self):
        import release_assets

        with TemporaryDirectory() as directory:
            output = Path(directory) / "assets"
            release_assets.assemble(output, "1.2.3-rc.1", "sha256:" + "a" * 64)
            compose = (output / "compose.yaml").read_text()
            self.assertIn("ghcr.io/xmahdi1/nexus@sha256:" + "a" * 64, compose)
            self.assertNotIn("build:", compose)
            self.assertIn('DEFAULT_RELEASE = "1.2.3-rc.1"', (output / "deploy.py").read_text())
            self.assertIn("127.0.0.1:8090:8080", compose)
            for line in (output / "SHA256SUMS").read_text().splitlines():
                checksum, name = line.split("  ")
                self.assertEqual(checksum, sha256((output / name).read_bytes()).hexdigest())
            (output / "api-catalog.json").write_text('{"routes":[]}')
            release_assets.checksums(output)
            names = []
            for line in (output / "SHA256SUMS").read_text().splitlines():
                checksum, name = line.split("  ")
                names.append(name)
                self.assertEqual(checksum, sha256((output / name).read_bytes()).hexdigest())
            self.assertIn("api-catalog.json", names)
            self.assertNotIn("SHA256SUMS", names)
            with self.assertRaises(FileExistsError):
                release_assets.assemble(output, "1.2.3", "sha256:" + "a" * 64)


if __name__ == "__main__":
    unittest.main()
