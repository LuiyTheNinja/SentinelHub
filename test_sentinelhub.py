# test_sentinelhub.py
"""
Tests for SentinelHub module.
"""

import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from providers import (
    ObjectInfo,
    ObjectNotFoundError,
    ProviderError,
    StorageProvider,
)
from sentinelhub import SentinelHub, _safe_local_path, main

HERE = os.path.dirname(os.path.abspath(__file__))


class MemoryProvider(StorageProvider):
    """In-memory provider so the copy logic can be tested without any SDK."""

    name = "memory"

    def __init__(self, objects=None):
        self.objects = dict(objects or {})  # {(container, key): bytes}

    def check_access(self):
        return {"provider": self.name}

    def list_objects(self, container, prefix=""):
        for (bucket, key), data in sorted(self.objects.items()):
            if bucket == container and key.startswith(prefix):
                yield ObjectInfo(key=key, size=len(data))

    def exists(self, container, key):
        return (container, key) in self.objects

    def upload_file(self, local_path, container, key):
        with open(local_path, "rb") as handle:
            self.objects[(container, key)] = handle.read()

    def download_file(self, container, key, local_path):
        if (container, key) not in self.objects:
            raise ObjectNotFoundError("%s/%s not found" % (container, key))
        with open(local_path, "wb") as handle:
            handle.write(self.objects[(container, key)])


class TestSentinelHub(unittest.TestCase):
    """Test cases for SentinelHub class."""

    def test_initialization(self):
        """Test class initialization."""
        instance = SentinelHub()
        self.assertIsInstance(instance, SentinelHub)

    def test_run_method(self):
        """Test the run method."""
        instance = SentinelHub()
        self.assertTrue(instance.run())

    def test_logging_handler_added_once(self):
        """Creating several instances must not duplicate log output."""
        first = SentinelHub()
        second = SentinelHub()
        self.assertIs(first.logger, second.logger)
        self.assertEqual(len(first.logger.handlers), 1)

    def test_run_reports_failure(self):
        """run() returns False instead of raising when something breaks."""
        instance = SentinelHub()
        with mock.patch.object(instance.logger, "info", side_effect=RuntimeError("boom")), \
                mock.patch.object(instance.logger, "error") as error:
            self.assertFalse(instance.run())
        error.assert_called_once()

    def test_providers_are_created_once_with_their_options(self):
        instance = SentinelHub(provider_options={"aws": {"region": "eu-west-1"}})
        with mock.patch("sentinelhub.get_provider") as factory:
            first = instance.provider("aws")
            second = instance.provider("aws")
            instance.provider("azure")
        self.assertIs(first, second)
        self.assertEqual(factory.call_args_list, [
            mock.call("aws", region="eu-west-1"), mock.call("azure"),
        ])


class TestSafeLocalPath(unittest.TestCase):
    """Downloaded keys must stay inside the destination directory."""

    def test_normal_key(self):
        base = os.path.abspath("downloads")
        self.assertEqual(
            _safe_local_path("downloads", "a/b.txt"), os.path.join(base, "a", "b.txt")
        )

    def test_rejects_traversal(self):
        for key in ("../evil.txt", "a/../../evil.txt", "..", "", "a/.."):
            with self.assertRaises(ProviderError):
                _safe_local_path("downloads", key)

    def test_rejects_other_drive(self):
        # os.path.commonpath raises ValueError for paths on different
        # Windows drives; that has to count as "outside" too.
        with mock.patch("os.path.commonpath", side_effect=ValueError("mixed drives")):
            with self.assertRaises(ProviderError):
                _safe_local_path("downloads", "a.txt")


class TestCopy(unittest.TestCase):
    """Copy planning, exercised with the in-memory provider."""

    def setUp(self):
        self.workdir = tempfile.mkdtemp(prefix="sentinelhub-test-")
        self.addCleanup(shutil.rmtree, self.workdir, ignore_errors=True)
        self.aws = MemoryProvider()
        self.azure = MemoryProvider()
        self.app = SentinelHub()
        self.app._providers = {"aws": self.aws, "azure": self.azure}

    def _write(self, relative, data=b"data"):
        path = os.path.join(self.workdir, *relative.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(data)
        return path

    def test_upload_single_file(self):
        path = self._write("report.csv", b"a,b\n")
        self.assertEqual(self.app.copy(path, "s3://bucket/in/report.csv"), 1)
        self.assertEqual(self.aws.objects[("bucket", "in/report.csv")], b"a,b\n")

    def test_upload_into_prefix_keeps_file_name(self):
        path = self._write("report.csv")
        self.app.copy(path, "s3://bucket/in/")
        self.app.copy(path, "s3://bucket")
        self.assertIn(("bucket", "in/report.csv"), self.aws.objects)
        self.assertIn(("bucket", "report.csv"), self.aws.objects)

    def test_download_single_file_into_directory(self):
        self.aws.objects[("bucket", "in/report.csv")] = b"x"
        self.app.copy("s3://bucket/in/report.csv", self.workdir)
        with open(os.path.join(self.workdir, "report.csv"), "rb") as handle:
            self.assertEqual(handle.read(), b"x")

    def test_recursive_upload(self):
        self._write("tree/a.txt", b"1")
        self._write("tree/sub/b.txt", b"2")
        count = self.app.copy(os.path.join(self.workdir, "tree"),
                              "s3://bucket/backup", recursive=True)
        self.assertEqual(count, 2)
        self.assertEqual(
            sorted(key for _, key in self.aws.objects),
            ["backup/a.txt", "backup/sub/b.txt"],
        )

    def test_recursive_download_treats_prefix_as_folder(self):
        self.aws.objects.update({
            ("bucket", "data/a.txt"): b"1",
            ("bucket", "data/sub/b.txt"): b"2",
            ("bucket", "data/sub/"): b"",       # console "folder" marker
            ("bucket", "database/c.txt"): b"3",  # must not match prefix "data"
        })
        target = os.path.join(self.workdir, "out")
        self.assertEqual(self.app.copy("s3://bucket/data", target, recursive=True), 2)
        self.assertTrue(os.path.isfile(os.path.join(target, "a.txt")))
        self.assertTrue(os.path.isfile(os.path.join(target, "sub", "b.txt")))
        self.assertFalse(os.path.exists(os.path.join(target, "base")))

    def test_recursive_download_rejects_traversal_keys(self):
        self.aws.objects[("bucket", "data/../../escape.txt")] = b"x"
        target = os.path.join(self.workdir, "out")
        with self.assertRaises(ProviderError):
            self.app.copy("s3://bucket/data", target, recursive=True)
        self.assertFalse(os.path.exists(os.path.join(self.workdir, "escape.txt")))

    def test_copy_between_providers(self):
        self.aws.objects[("bucket", "in/a.bin")] = b"payload"
        self.app.copy("s3://bucket/in/a.bin", "az://container/archive/")
        self.assertEqual(self.azure.objects[("container", "archive/a.bin")], b"payload")

    def test_same_provider_falls_back_without_server_side_copy(self):
        self.aws.objects[("bucket", "a.bin")] = b"payload"
        self.app.copy("s3://bucket/a.bin", "s3://other/b.bin")
        self.assertEqual(self.aws.objects[("other", "b.bin")], b"payload")

    def test_dry_run_copies_nothing(self):
        path = self._write("report.csv")
        self.assertEqual(self.app.copy(path, "s3://bucket/x.csv", dry_run=True), 1)
        self.assertEqual(self.aws.objects, {})

    def test_invalid_requests(self):
        path = self._write("report.csv")
        with self.assertRaises(ValueError):
            self.app.copy(path, os.path.join(self.workdir, "copy.csv"))
        with self.assertRaises(ValueError):
            self.app.copy(self.workdir, "s3://bucket/x")  # directory without -r
        with self.assertRaises(ValueError):
            self.app.copy("s3://bucket/prefix/", self.workdir)  # prefix without -r
        with self.assertRaises(ValueError):
            self.app.copy(os.path.join(self.workdir, "missing.csv"), "s3://bucket/x")
        with self.assertRaises(ValueError):
            self.app.copy(path, "s3://")
        with self.assertRaises(ValueError):
            self.app.copy(os.path.join(self.workdir, "missing-dir"),
                          "s3://bucket/x", recursive=True)

    def test_missing_source_object(self):
        with self.assertRaises(ObjectNotFoundError):
            self.app.copy("s3://bucket/missing.bin", "az://container/x.bin")
        self.assertEqual(self.azure.objects, {})

    def test_download_creates_missing_directories(self):
        self.aws.objects[("bucket", "a.txt")] = b"x"
        target = os.path.join(self.workdir, "new", "deeper", "a.txt")
        self.app.copy("s3://bucket/a.txt", target)
        self.assertTrue(os.path.isfile(target))

    def test_recursive_copy_of_empty_prefix_copies_nothing(self):
        self.assertEqual(
            self.app.copy("s3://bucket/empty", "az://container/x", recursive=True), 0)

    def test_list_objects(self):
        self.aws.objects.update({("bucket", "in/a"): b"1", ("bucket", "out/b"): b"22"})
        listed = list(self.app.list_objects("s3://bucket/in/"))
        self.assertEqual([(item.key, item.size) for item in listed], [("in/a", 1)])
        with self.assertRaises(ValueError):
            self.app.list_objects(self.workdir)
        with self.assertRaises(ValueError):
            self.app.list_objects("s3://")

    def test_presign_needs_an_object(self):
        for location in (self.workdir, "s3://", "s3://bucket", "s3://bucket/"):
            with self.assertRaises(ValueError):
                self.app.presign(location)
        with self.assertRaises(ProviderError):  # not offered by this provider
            self.app.presign("s3://bucket/key")

    def test_check_and_list_containers_are_delegated(self):
        self.assertEqual(self.app.check("aws"), {"provider": "memory"})
        with self.assertRaises(ProviderError):
            self.app.list_containers("aws")


class TestCommandLine(unittest.TestCase):
    """Exit codes of the command line entry point."""

    def test_no_command_keeps_old_behaviour(self):
        self.assertEqual(main([]), 0)

    def test_error_returns_one(self):
        self.assertEqual(main(["cp", "missing-a.txt", "missing-b.txt"]), 1)
        self.assertEqual(main(["ls", "gs://bucket"]), 1)

    def test_aws_options_reach_the_provider(self):
        with mock.patch("sentinelhub.get_provider") as factory, \
                contextlib.redirect_stdout(io.StringIO()) as output:
            factory.return_value.check_access.return_value = {"provider": "aws"}
            code = main(["--aws-profile", "analytics", "--aws-region", "eu-west-1",
                         "--kms-key-id", "alias/k", "--storage-class", "STANDARD_IA",
                         "check", "aws"])
        self.assertEqual(code, 0)
        self.assertIn("provider   aws", output.getvalue())
        factory.assert_called_once_with(
            "aws", profile="analytics", region="eu-west-1",
            kms_key_id="alias/k", storage_class="STANDARD_IA")

    def test_invalid_arguments_exit_with_usage_error(self):
        for arguments in (["cp", "only-one"], ["check", "gcp"], ["--sse", "none", "ls", "s3://b"]):
            with self.assertRaises(SystemExit) as caught, \
                    mock.patch("sys.stderr"):
                main(arguments)
            self.assertEqual(caught.exception.code, 2)

    def test_runs_as_a_script(self):
        script = os.path.join(HERE, "sentinelhub.py")
        plain = subprocess.run([sys.executable, script], capture_output=True, text=True)
        self.assertEqual(plain.returncode, 0, plain.stderr)
        self.assertIn("Starting SentinelHub processing", plain.stderr)

        usage = subprocess.run([sys.executable, script, "--help"],
                               capture_output=True, text=True)
        self.assertEqual(usage.returncode, 0, usage.stderr)
        for command in ("check", "ls", "cp", "presign"):
            self.assertIn(command, usage.stdout)

        failed = subprocess.run([sys.executable, script, "cp", "nope-a", "nope-b"],
                                capture_output=True, text=True)
        self.assertEqual(failed.returncode, 1)


if __name__ == "__main__":
    unittest.main()
