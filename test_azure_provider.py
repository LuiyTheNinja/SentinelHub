# test_azure_provider.py
"""
Tests for the Azure Blob Storage provider.

The unit tests use a stand-in for the SDK client. The integration tests at
the bottom talk to a real endpoint and only run when
SENTINELHUB_TEST_AZURE_CONNECTION_STRING is set, for example to the Azurite
emulator's development connection string.
"""

import os
import shutil
import tempfile
import unittest
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest import mock

try:
    from azure.core.exceptions import (
        ClientAuthenticationError,
        HttpResponseError,
        ResourceNotFoundError,
        ServiceRequestError,
    )
    from azure.storage.blob import BlobServiceClient
except ImportError:
    BlobServiceClient = None

from providers import (
    AccessDeniedError,
    AuthenticationError,
    ObjectNotFoundError,
    ProviderError,
    UnsupportedOperationError,
)
from sentinelhub import SentinelHub

INTEGRATION_VARIABLE = "SENTINELHUB_TEST_AZURE_CONNECTION_STRING"


def http_error(status_code):
    """Build an HttpResponseError the way the SDK does for a failed call."""
    response = mock.Mock(status_code=status_code, reason="error")
    return HttpResponseError(message="request failed", response=response)


@unittest.skipIf(BlobServiceClient is None,
                 "azure-storage-blob is required (requirements-azure.txt)")
class AzureTestCase(unittest.TestCase):

    def setUp(self):
        self.workdir = tempfile.mkdtemp(prefix="sentinelhub-test-")
        self.addCleanup(shutil.rmtree, self.workdir, ignore_errors=True)

    def provider(self, **options):
        from providers.azure import AzureBlobProvider
        return AzureBlobProvider(**options)


class TestAzureBlobProvider(AzureTestCase):
    """Test cases for AzureBlobProvider with a stubbed service client."""

    def setUp(self):
        super().setUp()
        self.service = mock.Mock()
        self.service.account_name = "sentineldata"
        self.blob = self.service.get_blob_client.return_value
        self.container = self.service.get_container_client.return_value
        self.azure = self.provider(service_client=self.service)

    def test_check_access(self):
        self.service.list_containers.return_value = [
            SimpleNamespace(name="raw"), SimpleNamespace(name="curated"),
        ]
        self.assertEqual(self.azure.check_access(), {
            "provider": "azure", "account": "sentineldata", "containers": "2",
        })
        self.assertEqual(list(self.azure.list_containers()), ["raw", "curated"])

    def test_list_objects(self):
        modified = datetime(2026, 12, 1, tzinfo=timezone.utc)
        self.container.list_blobs.return_value = [
            SimpleNamespace(name="in/a.csv", size=12, last_modified=modified,
                            etag='"0x8DC"'),
        ]
        items = list(self.azure.list_objects("raw", "in/"))
        self.service.get_container_client.assert_called_once_with("raw")
        self.container.list_blobs.assert_called_once_with(name_starts_with="in/")
        self.assertEqual(
            (items[0].key, items[0].size, items[0].last_modified, items[0].etag),
            ("in/a.csv", 12, modified, "0x8DC"),
        )

    def test_exists(self):
        self.blob.exists.return_value = True
        self.assertTrue(self.azure.exists("raw", "in/a.csv"))
        self.service.get_blob_client.assert_called_once_with("raw", "in/a.csv")
        self.blob.exists.return_value = False
        self.assertFalse(self.azure.exists("raw", "in/missing.csv"))

    def test_list_without_prefix_and_without_etag(self):
        self.container.list_blobs.return_value = [
            SimpleNamespace(name="a", size=0, last_modified=None, etag=None),
        ]
        items = list(self.azure.list_objects("raw"))
        self.container.list_blobs.assert_called_once_with(name_starts_with=None)
        self.assertIsNone(items[0].etag)

    def test_errors_while_listing_are_translated(self):
        self.container.list_blobs.side_effect = ResourceNotFoundError("no container")
        with self.assertRaises(ObjectNotFoundError):
            list(self.azure.list_objects("missing"))
        self.service.list_containers.side_effect = http_error(403)
        with self.assertRaises(AccessDeniedError):
            self.azure.check_access()
        with self.assertRaises(AccessDeniedError):
            list(self.azure.list_containers())

    def test_upload_of_missing_local_file(self):
        with self.assertRaises(OSError):
            self.azure.upload_file(os.path.join(self.workdir, "nope"), "raw", "a")
        self.blob.upload_blob.assert_not_called()

    def test_upload_overwrites(self):
        path = os.path.join(self.workdir, "a.csv")
        with open(path, "wb") as handle:
            handle.write(b"payload")
        sent = []
        self.blob.upload_blob.side_effect = (
            lambda handle, overwrite: sent.append((handle.read(), overwrite))
        )
        self.azure.upload_file(path, "raw", "in/a.csv")
        self.assertEqual(sent, [(b"payload", True)])

    def test_download(self):
        stream = self.blob.download_blob.return_value
        stream.readinto.side_effect = lambda handle: handle.write(b"payload")
        target = os.path.join(self.workdir, "a.csv")
        self.azure.download_file("raw", "in/a.csv", target)
        with open(target, "rb") as handle:
            self.assertEqual(handle.read(), b"payload")
        self.assertEqual(os.listdir(self.workdir), ["a.csv"])

    def test_failed_download_leaves_no_file(self):
        self.blob.download_blob.side_effect = ResourceNotFoundError("gone")
        target = os.path.join(self.workdir, "a.csv")
        with self.assertRaises(ObjectNotFoundError):
            self.azure.download_file("raw", "missing.csv", target)
        self.assertEqual(os.listdir(self.workdir), [])

    def test_interrupted_download_keeps_existing_file(self):
        target = os.path.join(self.workdir, "a.csv")
        with open(target, "wb") as handle:
            handle.write(b"previous")
        stream = self.blob.download_blob.return_value
        stream.readinto.side_effect = ServiceRequestError("connection reset")
        with self.assertRaises(ProviderError):
            self.azure.download_file("raw", "a.csv", target)
        with open(target, "rb") as handle:
            self.assertEqual(handle.read(), b"previous")
        self.assertEqual(os.listdir(self.workdir), ["a.csv"])

    def test_error_translation(self):
        cases = [
            (ResourceNotFoundError("gone"), ObjectNotFoundError),
            (ClientAuthenticationError("bad token"), AuthenticationError),
            (http_error(401), AuthenticationError),
            (http_error(403), AccessDeniedError),
            (http_error(500), ProviderError),
            (ServiceRequestError("no route"), ProviderError),
        ]
        for raised, expected in cases:
            self.blob.exists.side_effect = raised
            with self.assertRaises(expected):
                self.azure.exists("raw", "a.csv")

    def test_operations_not_supported_yet(self):
        with self.assertRaises(UnsupportedOperationError):
            self.azure.delete_object("raw", "a.csv")
        with self.assertRaises(UnsupportedOperationError):
            self.azure.presign_url("raw", "a.csv")
        with self.assertRaises(UnsupportedOperationError):
            self.azure.copy_object("raw", "a.csv", "raw", "b.csv")


class TestAzureConfiguration(AzureTestCase):
    """How the provider decides which account and credentials to use."""

    AZURE_VARIABLES = (
        "AZURE_STORAGE_CONNECTION_STRING",
        "AZURE_STORAGE_ACCOUNT_URL",
        "AZURE_STORAGE_ACCOUNT",
    )

    def setUp(self):
        super().setUp()
        environment = mock.patch.dict(os.environ)
        environment.start()
        self.addCleanup(environment.stop)
        for name in self.AZURE_VARIABLES:
            os.environ.pop(name, None)

    def test_nothing_configured(self):
        with self.assertRaises(AuthenticationError) as caught:
            self.provider()
        self.assertIn("AZURE_STORAGE_CONNECTION_STRING", str(caught.exception))

    def test_connection_string_from_environment(self):
        os.environ["AZURE_STORAGE_CONNECTION_STRING"] = (
            "DefaultEndpointsProtocol=https;AccountName=sentineldata;"
            "AccountKey=c2VjcmV0;EndpointSuffix=core.windows.net"
        )
        provider = self.provider()
        self.assertEqual(provider._service.account_name, "sentineldata")

    def test_account_name_builds_url(self):
        os.environ["AZURE_STORAGE_ACCOUNT"] = "sentineldata"
        provider = self.provider(credential=mock.Mock())
        self.assertEqual(
            provider._service.url, "https://sentineldata.blob.core.windows.net/"
        )

    def test_signs_in_with_default_credential(self):
        os.environ["AZURE_STORAGE_ACCOUNT_URL"] = "https://sentineldata.blob.core.windows.net"
        with mock.patch("azure.identity.DefaultAzureCredential") as credential:
            provider = self.provider()
        credential.assert_called_once_with()
        self.assertEqual(provider._service.url, "https://sentineldata.blob.core.windows.net/")

    def test_connection_string_wins_over_account_url(self):
        os.environ["AZURE_STORAGE_ACCOUNT_URL"] = "https://ignored.blob.core.windows.net"
        provider = self.provider(connection_string=(
            "DefaultEndpointsProtocol=https;AccountName=fromstring;"
            "AccountKey=c2VjcmV0;EndpointSuffix=core.windows.net"))
        self.assertEqual(provider._service.account_name, "fromstring")

    def test_missing_identity_package(self):
        from providers import MissingDependencyError
        os.environ["AZURE_STORAGE_ACCOUNT"] = "sentineldata"
        with mock.patch.dict("sys.modules", {"azure.identity": None}):
            with self.assertRaises(MissingDependencyError) as caught:
                self.provider()
        self.assertIn("azure-identity", str(caught.exception))

    def test_missing_storage_package(self):
        from providers import MissingDependencyError
        with mock.patch("providers.azure.BlobServiceClient", None):
            with self.assertRaises(MissingDependencyError) as caught:
                self.provider(connection_string="UseDevelopmentStorage=true")
        self.assertIn("requirements-azure.txt", str(caught.exception))

    def test_account_url_argument_wins(self):
        os.environ["AZURE_STORAGE_ACCOUNT"] = "ignored"
        provider = self.provider(
            account_url="https://other.blob.core.windows.net", credential=mock.Mock()
        )
        self.assertEqual(provider._service.url, "https://other.blob.core.windows.net/")


@unittest.skipIf(BlobServiceClient is None,
                 "azure-storage-blob is required (requirements-azure.txt)")
@unittest.skipUnless(os.environ.get(INTEGRATION_VARIABLE),
                     "set %s to run against Azurite or a storage account"
                     % INTEGRATION_VARIABLE)
class TestAzureIntegration(AzureTestCase):
    """Round trips against a real Blob endpoint."""

    def setUp(self):
        super().setUp()
        self.connection_string = os.environ[INTEGRATION_VARIABLE]
        self.service = BlobServiceClient.from_connection_string(self.connection_string)
        self.container = "sentinelhub-test-" + uuid.uuid4().hex[:12]
        self.service.create_container(self.container)
        self.addCleanup(self.service.delete_container, self.container)
        self.azure = self.provider(connection_string=self.connection_string)

    def test_round_trip(self):
        self.assertEqual(self.azure.check_access()["provider"], "azure")
        self.assertIn(self.container, list(self.azure.list_containers()))

        path = os.path.join(self.workdir, "a.csv")
        with open(path, "wb") as handle:
            handle.write(b"a,b\n1,2\n")
        self.azure.upload_file(path, self.container, "in/a.csv")
        self.azure.upload_file(path, self.container, "in/a.csv")  # overwrite

        self.assertTrue(self.azure.exists(self.container, "in/a.csv"))
        self.assertFalse(self.azure.exists(self.container, "in/missing.csv"))
        listed = list(self.azure.list_objects(self.container, "in/"))
        self.assertEqual([(item.key, item.size) for item in listed], [("in/a.csv", 8)])

        target = os.path.join(self.workdir, "copy.csv")
        self.azure.download_file(self.container, "in/a.csv", target)
        with open(target, "rb") as handle:
            self.assertEqual(handle.read(), b"a,b\n1,2\n")

    def test_missing_blob_and_container(self):
        target = os.path.join(self.workdir, "x")
        with self.assertRaises(ObjectNotFoundError):
            self.azure.download_file(self.container, "missing.csv", target)
        with self.assertRaises(ObjectNotFoundError):
            list(self.azure.list_objects("no-such-container-" + uuid.uuid4().hex[:8]))

    def test_recursive_copy_through_sentinelhub(self):
        tree = os.path.join(self.workdir, "tree")
        os.makedirs(os.path.join(tree, "sub"))
        for relative, data in (("a.txt", b"1"), ("sub/b.txt", b"22")):
            with open(os.path.join(tree, *relative.split("/")), "wb") as handle:
                handle.write(data)

        app = SentinelHub(provider_options={
            "azure": {"connection_string": self.connection_string},
        })
        uri = "az://%s/backup" % self.container
        self.assertEqual(app.copy(tree, uri, recursive=True), 2)
        self.assertEqual(
            sorted(item.key for item in app.list_objects(uri)),
            ["backup/a.txt", "backup/sub/b.txt"],
        )

        restored = os.path.join(self.workdir, "restored")
        self.assertEqual(app.copy(uri, restored, recursive=True), 2)
        with open(os.path.join(restored, "sub", "b.txt"), "rb") as handle:
            self.assertEqual(handle.read(), b"22")

        # Azure has no server-side copy here, so this goes through a temp file.
        app.copy(uri + "/a.txt", "az://%s/moved/a.txt" % self.container)
        self.assertTrue(app.provider("azure").exists(self.container, "moved/a.txt"))


if __name__ == "__main__":
    unittest.main()
