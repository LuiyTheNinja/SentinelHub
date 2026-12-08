# test_aws_provider.py
"""
Tests for the S3 provider and the command line on top of it.

Everything runs against moto's in-memory AWS, no account or network needed.
"""

import contextlib
import io
import mimetypes
import os
import shutil
import tempfile
import unittest
from unittest import mock
from urllib.parse import parse_qs, urlparse

try:
    import boto3
    from boto3.exceptions import S3UploadFailedError
    from botocore.exceptions import (
        ClientError,
        EndpointConnectionError,
        NoCredentialsError,
    )
    from moto import mock_aws
except ImportError:
    boto3 = None

from providers import (
    AccessDeniedError,
    AuthenticationError,
    MissingDependencyError,
    ObjectNotFoundError,
    ProviderError,
)
from sentinelhub import main

FAKE_ENVIRONMENT = {
    "AWS_ACCESS_KEY_ID": "testing",
    "AWS_SECRET_ACCESS_KEY": "testing",
    "AWS_SESSION_TOKEN": "testing",
    "AWS_DEFAULT_REGION": "us-east-1",
    "AWS_CONFIG_FILE": os.devnull,
    "AWS_SHARED_CREDENTIALS_FILE": os.devnull,
}


@unittest.skipIf(boto3 is None, "boto3 and moto are required (requirements-dev.txt)")
class AwsTestCase(unittest.TestCase):
    """Starts a mocked AWS with two buckets and a scratch directory."""

    def setUp(self):
        # Fake credentials and no profile, so a misconfigured test can never
        # reach a real account.
        environment = mock.patch.dict(os.environ, FAKE_ENVIRONMENT)
        environment.start()
        self.addCleanup(environment.stop)
        os.environ.pop("AWS_PROFILE", None)

        aws = mock_aws()
        aws.start()
        self.addCleanup(aws.stop)

        self.s3 = boto3.client("s3", region_name="us-east-1")
        self.s3.create_bucket(Bucket="source")
        self.s3.create_bucket(Bucket="archive")

        self.workdir = tempfile.mkdtemp(prefix="sentinelhub-test-")
        self.addCleanup(shutil.rmtree, self.workdir, ignore_errors=True)

    def provider(self, **options):
        from providers.aws import S3Provider
        return S3Provider(**options)

    def write(self, relative, data=b"data"):
        path = os.path.join(self.workdir, *relative.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(data)
        return path

    def read(self, bucket, key):
        return self.s3.get_object(Bucket=bucket, Key=key)["Body"].read()


class TestS3Provider(AwsTestCase):
    """Test cases for S3Provider."""

    def test_check_access_reports_identity(self):
        details = self.provider().check_access()
        self.assertEqual(details["provider"], "aws")
        self.assertEqual(len(details["account"]), 12)
        self.assertTrue(details["arn"].startswith("arn:aws:"))
        self.assertEqual(details["region"], "us-east-1")

    def test_upload_list_download_round_trip(self):
        provider = self.provider()
        path = self.write("report.csv", b"a,b\n1,2\n")
        provider.upload_file(path, "source", "in/report.csv")

        listed = list(provider.list_objects("source", "in/"))
        self.assertEqual([item.key for item in listed], ["in/report.csv"])
        self.assertEqual(listed[0].size, 8)
        self.assertIsNotNone(listed[0].last_modified)
        self.assertTrue(listed[0].etag)

        target = os.path.join(self.workdir, "copy.csv")
        provider.download_file("source", "in/report.csv", target)
        with open(target, "rb") as handle:
            self.assertEqual(handle.read(), b"a,b\n1,2\n")

    def test_large_file_uses_multipart_upload(self):
        provider = self.provider(multipart_threshold_mb=5)
        path = self.write("big.bin", os.urandom(9 * 1024 * 1024))
        provider.upload_file(path, "source", "big.bin")
        info = provider.head("source", "big.bin")
        self.assertEqual(info.size, 9 * 1024 * 1024)
        self.assertTrue(info.etag.endswith("-2"), info.etag)  # two parts

        target = os.path.join(self.workdir, "big.copy")
        provider.download_file("source", "big.bin", target)
        with open(path, "rb") as original, open(target, "rb") as copy:
            self.assertEqual(original.read(), copy.read())

    def test_upload_sets_content_type(self):
        path = self.write("page.json", b"{}")
        self.provider().upload_file(path, "source", "page.json")
        head = self.s3.head_object(Bucket="source", Key="page.json")
        # The type table differs between systems (Windows reads the
        # registry), so compare with what this machine says.
        expected, _ = mimetypes.guess_type(path)
        self.assertIsNotNone(expected)
        self.assertEqual(head["ContentType"], expected)

    def test_upload_without_known_content_type(self):
        path = self.write("blob.unknownext", b"x")
        provider = self.provider()
        self.assertEqual(provider._write_args(path), {})
        provider.upload_file(path, "source", "blob.unknownext")
        self.assertTrue(provider.exists("source", "blob.unknownext"))

    def test_listing_follows_pagination(self):
        for index in range(1005):
            self.s3.put_object(Bucket="source", Key="many/%04d" % index, Body=b"")
        self.assertEqual(len(list(self.provider().list_objects("source", "many/"))), 1005)

    def test_list_containers(self):
        self.assertEqual(sorted(self.provider().list_containers()), ["archive", "source"])

    def test_exists_and_head(self):
        provider = self.provider()
        self.s3.put_object(Bucket="source", Key="a.txt", Body=b"12345")
        self.assertTrue(provider.exists("source", "a.txt"))
        self.assertFalse(provider.exists("source", "missing.txt"))
        self.assertEqual(provider.head("source", "a.txt").size, 5)

    def test_missing_object_and_bucket(self):
        provider = self.provider()
        target = os.path.join(self.workdir, "x")
        with self.assertRaises(ObjectNotFoundError):
            provider.download_file("source", "missing.txt", target)
        with self.assertRaises(ObjectNotFoundError):
            list(provider.list_objects("no-such-bucket"))
        with self.assertRaises(ObjectNotFoundError):
            provider.upload_file(self.write("a.txt"), "no-such-bucket", "a.txt")

    def test_sse_s3_and_storage_class(self):
        provider = self.provider(sse="AES256", storage_class="STANDARD_IA")
        provider.upload_file(self.write("a.txt"), "source", "a.txt")
        head = self.s3.head_object(Bucket="source", Key="a.txt")
        self.assertEqual(head["ServerSideEncryption"], "AES256")
        self.assertEqual(head["StorageClass"], "STANDARD_IA")

    def test_kms_key_implies_kms_encryption(self):
        provider = self.provider(kms_key_id="alias/sentinelhub")
        self.assertEqual(provider.sse, "aws:kms")
        provider.upload_file(self.write("a.txt"), "source", "a.txt")
        head = self.s3.head_object(Bucket="source", Key="a.txt")
        self.assertEqual(head["ServerSideEncryption"], "aws:kms")
        self.assertIn("alias/sentinelhub", head["SSEKMSKeyId"])

    def test_invalid_encryption_settings(self):
        with self.assertRaises(ValueError):
            self.provider(sse="rot13")
        with self.assertRaises(ValueError):
            self.provider(sse="AES256", kms_key_id="alias/sentinelhub")

    def test_server_side_copy(self):
        provider = self.provider(storage_class="STANDARD_IA")
        self.s3.put_object(Bucket="source", Key="a.txt", Body=b"payload")
        provider.copy_object("source", "a.txt", "archive", "2026/a.txt")
        self.assertEqual(self.read("archive", "2026/a.txt"), b"payload")
        head = self.s3.head_object(Bucket="archive", Key="2026/a.txt")
        self.assertEqual(head["StorageClass"], "STANDARD_IA")

    def test_delete_object(self):
        provider = self.provider()
        self.s3.put_object(Bucket="source", Key="a.txt", Body=b"x")
        provider.delete_object("source", "a.txt")
        self.assertFalse(provider.exists("source", "a.txt"))

    def test_presigned_urls(self):
        provider = self.provider()
        url = urlparse(provider.presign_url("source", "in/a.txt", expires_in=900))
        query = parse_qs(url.query)
        self.assertIn("source", url.netloc + url.path)
        self.assertTrue(url.path.endswith("/in/a.txt"))
        self.assertEqual(query["X-Amz-Expires"], ["900"])
        self.assertEqual(query["X-Amz-Algorithm"], ["AWS4-HMAC-SHA256"])
        self.assertTrue(provider.presign_url("source", "up.bin", method="put"))

    def test_presign_validation(self):
        provider = self.provider()
        for seconds in (0, 7 * 24 * 3600 + 1):
            with self.assertRaises(ValueError):
                provider.presign_url("source", "a.txt", expires_in=seconds)
        with self.assertRaises(ValueError):
            provider.presign_url("source", "a.txt", method="DELETE")

    def test_assume_role(self):
        provider = self.provider(
            role_arn="arn:aws:iam::123456789012:role/sentinelhub-delivery",
            role_session_name="unit-test",
            external_id="abc123",
        )
        details = provider.check_access()
        self.assertIn("assumed-role/sentinelhub-delivery/unit-test", details["arn"])
        provider.upload_file(self.write("a.txt"), "source", "a.txt")
        self.assertTrue(provider.exists("source", "a.txt"))

    def test_custom_endpoint_skips_sts(self):
        provider = self.provider(endpoint_url="https://s3.us-east-1.amazonaws.com")
        details = provider.check_access()
        self.assertEqual(details["buckets"], "2")
        self.assertNotIn("arn", details)

    def test_missing_credentials_are_reported_clearly(self):
        provider = self.provider()
        with mock.patch.object(provider.client, "head_object",
                               side_effect=NoCredentialsError()):
            with self.assertRaises(AuthenticationError) as caught:
                provider.exists("source", "a.txt")
        self.assertIn("aws configure", str(caught.exception))

    def test_client_errors_are_translated(self):
        provider = self.provider()

        def failing(code, status=400):
            error = ClientError(
                {"Error": {"Code": code, "Message": "nope"},
                 "ResponseMetadata": {"HTTPStatusCode": status}}, "HeadObject")
            return mock.patch.object(provider.client, "head_object", side_effect=error)

        cases = [
            ("AccessDenied", AccessDeniedError),
            ("403", AccessDeniedError),
            ("ExpiredToken", AuthenticationError),
            ("InvalidAccessKeyId", AuthenticationError),
            ("SignatureDoesNotMatch", AuthenticationError),
            ("NoSuchBucket", ObjectNotFoundError),
            ("SlowDown", ProviderError),
        ]
        for code, expected in cases:
            with failing(code), self.assertRaises(expected) as caught:
                provider.head("source", "a.txt")
            self.assertIs(type(caught.exception), expected, code)
            self.assertIn(code, str(caught.exception))

    def test_forbidden_is_not_reported_as_missing(self):
        """Without s3:ListBucket a missing key answers 403; that is not "absent"."""
        provider = self.provider()
        error = ClientError({"Error": {"Code": "403", "Message": "Forbidden"}}, "HeadObject")
        with mock.patch.object(provider.client, "head_object", side_effect=error):
            with self.assertRaises(AccessDeniedError):
                provider.exists("source", "a.txt")

    def test_upload_failures_are_translated(self):
        provider = self.provider()
        path = self.write("a.txt")
        cases = [
            ("An error occurred (AccessDenied) when calling PutObject", AccessDeniedError),
            ("An error occurred (NoSuchBucket) when calling PutObject", ObjectNotFoundError),
            ("An error occurred (InternalError) when calling PutObject", ProviderError),
        ]
        for text, expected in cases:
            with mock.patch.object(provider.client, "upload_file",
                                   side_effect=S3UploadFailedError(text)):
                with self.assertRaises(expected) as caught:
                    provider.upload_file(path, "source", "a.txt")
            self.assertIs(type(caught.exception), expected, text)

    def test_network_errors_are_translated(self):
        provider = self.provider()
        error = EndpointConnectionError(endpoint_url="https://s3.amazonaws.com")
        with mock.patch.object(provider.client, "list_buckets", side_effect=error):
            with self.assertRaises(ProviderError):
                list(provider.list_containers())

    def test_existing_session_is_used(self):
        session = boto3.session.Session(region_name="eu-central-1")
        provider = self.provider(session=session)
        self.assertEqual(provider.client.meta.region_name, "eu-central-1")
        self.assertIs(provider.client, provider.client)  # created once

    def test_assume_role_without_external_id(self):
        provider = self.provider(role_arn="arn:aws:iam::123456789012:role/plain")
        self.assertIn("assumed-role/plain/sentinelhub", provider.check_access()["arn"])

    def test_copy_keeps_encryption_setting(self):
        provider = self.provider(sse="AES256")
        self.s3.put_object(Bucket="source", Key="a.txt", Body=b"payload")
        provider.copy_object("source", "a.txt", "archive", "a.txt")
        head = self.s3.head_object(Bucket="archive", Key="a.txt")
        self.assertEqual(head["ServerSideEncryption"], "AES256")

    def test_copy_of_missing_object(self):
        with self.assertRaises(ObjectNotFoundError):
            self.provider().copy_object("source", "missing.txt", "archive", "x.txt")

    def test_unknown_profile(self):
        with self.assertRaises(AuthenticationError):
            self.provider(profile="does-not-exist")

    def test_missing_boto3(self):
        with mock.patch("providers.aws.boto3", None):
            with self.assertRaises(MissingDependencyError):
                self.provider()


class TestAwsCommandLine(AwsTestCase):
    """End to end runs of the command line against the mocked S3."""

    def run_cli(self, *arguments):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main(list(arguments))
        return code, output.getvalue()

    def test_check(self):
        code, output = self.run_cli("check", "aws")
        self.assertEqual(code, 0)
        self.assertIn("account", output)

    def test_recursive_upload_list_and_download(self):
        self.write("tree/a.txt", b"1")
        self.write("tree/sub/b.txt", b"22")
        tree = os.path.join(self.workdir, "tree")

        code, _ = self.run_cli("--sse", "AES256", "cp", "-r", tree, "s3://source/backup")
        self.assertEqual(code, 0)
        self.assertEqual(self.read("source", "backup/sub/b.txt"), b"22")
        head = self.s3.head_object(Bucket="source", Key="backup/a.txt")
        self.assertEqual(head["ServerSideEncryption"], "AES256")

        code, output = self.run_cli("ls", "s3://source/backup/")
        self.assertEqual(code, 0)
        self.assertIn("backup/a.txt", output)
        self.assertIn("backup/sub/b.txt", output)

        restored = os.path.join(self.workdir, "restored")
        code, _ = self.run_cli("cp", "--recursive", "s3://source/backup", restored)
        self.assertEqual(code, 0)
        with open(os.path.join(restored, "sub", "b.txt"), "rb") as handle:
            self.assertEqual(handle.read(), b"22")

    def test_copy_between_buckets(self):
        self.s3.put_object(Bucket="source", Key="in/a.txt", Body=b"payload")
        code, _ = self.run_cli("cp", "s3://source/in/a.txt", "s3://archive/done/")
        self.assertEqual(code, 0)
        self.assertEqual(self.read("archive", "done/a.txt"), b"payload")

    def test_list_buckets(self):
        code, output = self.run_cli("ls", "s3://")
        self.assertEqual(code, 0)
        self.assertEqual(sorted(output.split()), ["archive", "source"])

    def test_presign(self):
        code, output = self.run_cli("presign", "s3://source/a.txt", "--expires-in", "60")
        self.assertEqual(code, 0)
        self.assertTrue(output.startswith("https://"))
        code, _ = self.run_cli("presign", "s3://source/a.txt", "--expires-in", "0")
        self.assertEqual(code, 1)

    def test_dry_run_copies_nothing(self):
        self.s3.put_object(Bucket="source", Key="in/a.txt", Body=b"payload")
        code, _ = self.run_cli("cp", "-r", "--dry-run", "s3://source/in", "s3://archive/out")
        self.assertEqual(code, 0)
        self.assertNotIn("Contents", self.s3.list_objects_v2(Bucket="archive"))

    def test_upload_options(self):
        path = self.write("a.txt")
        code, _ = self.run_cli("--kms-key-id", "alias/k", "--storage-class", "ONEZONE_IA",
                               "--aws-region", "us-east-1", "cp", path, "s3://source/")
        self.assertEqual(code, 0)
        head = self.s3.head_object(Bucket="source", Key="a.txt")
        self.assertEqual(head["ServerSideEncryption"], "aws:kms")
        self.assertEqual(head["StorageClass"], "ONEZONE_IA")

    def test_assume_role_option(self):
        self.s3.put_object(Bucket="source", Key="a.txt", Body=b"x")
        code, output = self.run_cli(
            "--aws-role-arn", "arn:aws:iam::123456789012:role/reader",
            "--aws-external-id", "abc", "ls", "s3://source/")
        self.assertEqual(code, 0)
        self.assertIn("a.txt", output)

    def test_missing_object_exits_with_error(self):
        target = os.path.join(self.workdir, "x.txt")
        code, _ = self.run_cli("cp", "s3://source/missing.txt", target)
        self.assertEqual(code, 1)
        self.assertFalse(os.path.exists(target))

    def test_traversal_key_is_not_written(self):
        self.s3.put_object(Bucket="source", Key="data/../../escape.txt", Body=b"x")
        target = os.path.join(self.workdir, "out", "deep")
        code, _ = self.run_cli("cp", "-r", "s3://source/data", target)
        self.assertEqual(code, 1)
        self.assertFalse(os.path.exists(os.path.join(self.workdir, "escape.txt")))


if __name__ == "__main__":
    unittest.main()
