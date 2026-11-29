"""Check that publish only accepts files whose hashes their own build job reported."""

import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch


SCRIPTS = Path(__file__).resolve().parents[1]
ROOT = SCRIPTS.parents[1]
VERSION = "0.1.0"


def load_script(filename):
    spec = importlib.util.spec_from_file_location(filename, SCRIPTS / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


digests = load_script("release-digests.py")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


class RecordTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.output = self.root / "github-output"

    def record(self, *paths):
        with patch.dict(os.environ, {"GITHUB_OUTPUT": str(self.output)}), patch(
            "sys.argv", ["release-digests.py", "record", *map(str, paths)]
        ), contextlib.redirect_stdout(io.StringIO()):
            digests.main()
        key, value = self.output.read_text().strip().split("=", 1)
        self.assertEqual(key, "sha256")
        return json.loads(value)

    def test_records_hash_of_each_file_by_name(self):
        first = self.root / "lockbox-chrome-0.1.0.zip"
        second = self.root / "lockbox-firefox-0.1.0.zip"
        first.write_bytes(b"chrome")
        second.write_bytes(b"firefox")
        self.assertEqual(self.record(first, second), {first.name: sha256(b"chrome"), second.name: sha256(b"firefox")})

    def test_output_is_one_line(self):
        path = self.root / "asset.zip"
        path.write_bytes(b"asset")
        self.record(path)
        self.assertEqual(len(self.output.read_text().splitlines()), 1)

    def test_nothing_to_record_is_rejected(self):
        with self.assertRaisesRegex(SystemExit, "No release assets"):
            self.record()

    def test_directory_is_rejected(self):
        with self.assertRaisesRegex(SystemExit, "not a file"):
            self.record(self.root)

    def test_duplicate_names_are_rejected(self):
        for name in ["one", "two"]:
            path = self.root / name / "asset.zip"
            path.parent.mkdir()
            path.write_bytes(name.encode())
        with self.assertRaisesRegex(SystemExit, "Duplicate"):
            self.record(self.root / "one/asset.zip", self.root / "two/asset.zip")


class CollectTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.downloads = self.root / "downloads"
        self.output = self.root / "release-assets"
        self.reported = {}
        for source, names in digests.expected_sources(VERSION).items():
            self.reported[source] = {}
            for name in names:
                self.put(source, name, f"{source}:{name}".encode())
                self.reported[source][name] = sha256(f"{source}:{name}".encode())

    def put(self, source, name, data):
        path = self.downloads / digests.artifact_name(source) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def environment(self):
        native = {source: json.dumps(value) for source, value in self.reported.items() if source != "browser"}
        return {
            "NATIVE_DIGESTS": json.dumps(native),
            "BROWSER_DIGESTS": json.dumps(self.reported["browser"]),
        }

    def collect(self, environment=None):
        with patch.dict(os.environ, environment or self.environment()), patch(
            "sys.argv", ["release-digests.py", "collect", str(self.downloads), str(self.output), VERSION]
        ), contextlib.redirect_stdout(io.StringIO()):
            digests.main()

    def test_honest_artifacts_are_collected(self):
        self.collect()
        expected = {name for names in digests.expected_sources(VERSION).values() for name in names}
        self.assertEqual({path.name for path in self.output.iterdir()}, expected)
        self.assertEqual(len(expected), 7)
        linux = f"lockbox_{VERSION}_amd64.deb"
        self.assertEqual((self.output / linux).read_bytes(), f"x86_64-unknown-linux-gnu:{linux}".encode())

    def test_replaced_artifact_is_rejected(self):
        # Another job swapped the macOS archive after the macOS job hashed its own copy.
        self.put("aarch64-apple-darwin", f"lockbox-{VERSION}-aarch64-apple-darwin.zip", b"substitute")
        with self.assertRaisesRegex(SystemExit, "does not match"):
            self.collect()
        self.assertFalse(self.output.exists())

    def test_replaced_browser_archive_is_rejected(self):
        self.put("browser", f"lockbox-chrome-{VERSION}.zip", b"substitute")
        with self.assertRaisesRegex(SystemExit, "does not match"):
            self.collect()

    def test_file_for_another_platform_is_rejected(self):
        # The Linux artifact may only carry Linux files, even with a matching hash.
        name = f"lockbox-{VERSION}-x86_64-apple-darwin.zip"
        self.put("x86_64-unknown-linux-gnu", name, b"substitute")
        self.reported["x86_64-unknown-linux-gnu"][name] = sha256(b"substitute")
        with self.assertRaisesRegex(SystemExit, "x86_64-unknown-linux-gnu"):
            self.collect()

    def test_missing_file_is_rejected(self):
        (self.downloads / "release-browser" / f"lockbox-firefox-{VERSION}.zip").unlink()
        with self.assertRaisesRegex(SystemExit, "release-browser"):
            self.collect()

    def test_missing_job_report_is_rejected(self):
        environment = self.environment()
        native = json.loads(environment["NATIVE_DIGESTS"])
        native["x86_64-pc-windows-msvc"] = ""
        environment["NATIVE_DIGESTS"] = json.dumps(native)
        with self.assertRaisesRegex(SystemExit, "x86_64-pc-windows-msvc"):
            self.collect(environment)

    def test_report_naming_other_files_is_rejected(self):
        self.reported["x86_64-apple-darwin"]["extra.zip"] = sha256(b"extra")
        with self.assertRaisesRegex(SystemExit, "x86_64-apple-darwin"):
            self.collect()

    def test_browser_digests_cannot_come_from_native_outputs(self):
        environment = self.environment()
        native = json.loads(environment["NATIVE_DIGESTS"])
        native["browser"] = environment["BROWSER_DIGESTS"]
        environment["NATIVE_DIGESTS"] = json.dumps(native)
        with self.assertRaisesRegex(SystemExit, "Unexpected native outputs"):
            self.collect(environment)

    def test_malformed_hash_is_rejected(self):
        name = f"lockbox-{VERSION}-x86_64-pc-windows-msvc.zip"
        self.reported["x86_64-pc-windows-msvc"][name] = "not-a-hash"
        with self.assertRaisesRegex(SystemExit, "x86_64-pc-windows-msvc"):
            self.collect()

    def test_unrelated_artifacts_are_ignored(self):
        # An extra artifact uploaded by a build job never reaches the release.
        name = f"lockbox-{VERSION}-aarch64-apple-darwin.zip"
        (self.downloads / "release-zz").mkdir()
        (self.downloads / "release-zz" / name).write_bytes(b"substitute")
        self.collect()
        self.assertEqual((self.output / name).read_bytes(), f"aarch64-apple-darwin:{name}".encode())

    def test_existing_output_is_rejected(self):
        self.output.mkdir()
        with self.assertRaises(FileExistsError):
            self.collect()


class WorkflowTests(unittest.TestCase):
    """Keep release.yml wired to the per-job digests the script checks."""

    @classmethod
    def setUpClass(cls):
        cls.workflow = (ROOT / ".github/workflows/release.yml").read_text()

    def test_artifacts_are_not_merged_by_pattern(self):
        self.assertNotIn("merge-multiple", self.workflow)
        self.assertNotIn("pattern:", self.workflow)

    def test_matrix_matches_script_targets(self):
        targets = set(re.findall(r"^\s+target: (\S+)$", self.workflow, re.MULTILINE))
        self.assertEqual(targets, set(digests.NATIVE_TARGETS))

    def test_each_source_is_downloaded_by_exact_name(self):
        for source in digests.expected_sources(VERSION):
            name = digests.artifact_name(source)
            with self.subTest(source=source):
                self.assertIn(f"name: {name}\n          path: release-downloads/{name}\n", self.workflow)

    def test_each_native_output_comes_only_from_its_own_leg(self):
        for target in digests.NATIVE_TARGETS:
            with self.subTest(target=target):
                self.assertIn(
                    f"{target}: ${{{{ matrix.target == '{target}' && steps.digests.outputs.sha256 || '' }}}}",
                    self.workflow,
                )


if __name__ == "__main__":
    unittest.main()
