"""Azure Blob Storage provider.

Support is intentionally small for now: listing, existence checks, upload and
download of block blobs. See the README for what is not covered yet.
"""

import logging
import os
from contextlib import contextmanager
from typing import Dict, Iterator, Optional

from .base import (
    AccessDeniedError,
    AuthenticationError,
    MissingDependencyError,
    ObjectInfo,
    ObjectNotFoundError,
    ProviderError,
    StorageProvider,
)

try:
    from azure.core.exceptions import (
        AzureError,
        ClientAuthenticationError,
        HttpResponseError,
        ResourceNotFoundError,
    )
    from azure.storage.blob import BlobServiceClient
except ImportError:  # pragma: no cover - exercised only without the SDK
    BlobServiceClient = None

logger = logging.getLogger(__name__)

ENV_CONNECTION_STRING = "AZURE_STORAGE_CONNECTION_STRING"
ENV_ACCOUNT_URL = "AZURE_STORAGE_ACCOUNT_URL"
ENV_ACCOUNT = "AZURE_STORAGE_ACCOUNT"


@contextmanager
def _azure_errors(action: str):
    """Translate Azure SDK exceptions into provider errors."""
    try:
        yield
    except ResourceNotFoundError as exc:
        raise ObjectNotFoundError("%s failed: not found" % action) from exc
    except ClientAuthenticationError as exc:
        raise AuthenticationError("%s failed: %s" % (action, exc.message)) from exc
    except HttpResponseError as exc:
        message = "%s failed: %s" % (action, exc.message)
        if exc.status_code == 401:
            raise AuthenticationError(message) from exc
        if exc.status_code == 403:
            raise AccessDeniedError(message) from exc
        raise ProviderError(message) from exc
    except AzureError as exc:
        raise ProviderError("%s failed: %s" % (action, exc)) from exc


class AzureBlobProvider(StorageProvider):
    """Storage provider backed by Azure Blob Storage.

    Authentication, first match wins:

    1. ``connection_string`` or the AZURE_STORAGE_CONNECTION_STRING variable.
    2. ``account_url`` (or AZURE_STORAGE_ACCOUNT_URL / AZURE_STORAGE_ACCOUNT)
       together with ``DefaultAzureCredential``, which picks up ``az login``,
       environment service principals and managed identities.

    :param service_client: an existing ``BlobServiceClient`` to use as is.
    """

    name = "azure"

    def __init__(
        self,
        connection_string: Optional[str] = None,
        account_url: Optional[str] = None,
        credential=None,
        service_client=None,
    ):
        if service_client is not None:
            self._service = service_client
            return
        if BlobServiceClient is None:
            raise MissingDependencyError(
                "azure-storage-blob is required for Azure support: "
                "pip install -r requirements-azure.txt"
            )

        connection_string = connection_string or os.environ.get(ENV_CONNECTION_STRING)
        if connection_string:
            with _azure_errors("creating blob service client"):
                self._service = BlobServiceClient.from_connection_string(
                    connection_string
                )
            return

        account_url = account_url or os.environ.get(ENV_ACCOUNT_URL)
        if not account_url and os.environ.get(ENV_ACCOUNT):
            account_url = "https://%s.blob.core.windows.net" % os.environ[ENV_ACCOUNT]
        if not account_url:
            raise AuthenticationError(
                "No Azure storage account configured. Set %s, or set %s "
                "(or %s) and sign in with `az login`."
                % (ENV_CONNECTION_STRING, ENV_ACCOUNT_URL, ENV_ACCOUNT)
            )

        if credential is None:
            try:
                from azure.identity import DefaultAzureCredential
            except ImportError as exc:
                raise MissingDependencyError(
                    "azure-identity is required to sign in without a connection "
                    "string: pip install -r requirements-azure.txt"
                ) from exc
            credential = DefaultAzureCredential()
        with _azure_errors("creating blob service client"):
            self._service = BlobServiceClient(account_url, credential=credential)

    def check_access(self) -> Dict[str, str]:
        with _azure_errors("listing containers"):
            containers = list(self._service.list_containers())
        return {
            "provider": self.name,
            "account": str(self._service.account_name),
            "containers": str(len(containers)),
        }

    def list_containers(self) -> Iterator[str]:
        with _azure_errors("listing containers"):
            for container in self._service.list_containers():
                yield container.name

    def list_objects(self, container: str, prefix: str = "") -> Iterator[ObjectInfo]:
        with _azure_errors("listing az://%s/%s" % (container, prefix)):
            client = self._service.get_container_client(container)
            for blob in client.list_blobs(name_starts_with=prefix or None):
                yield ObjectInfo(
                    key=blob.name,
                    size=blob.size,
                    last_modified=blob.last_modified,
                    etag=(blob.etag or "").strip('"') or None,
                )

    def exists(self, container: str, key: str) -> bool:
        with _azure_errors("checking az://%s/%s" % (container, key)):
            return bool(self._service.get_blob_client(container, key).exists())

    def upload_file(self, local_path: str, container: str, key: str) -> None:
        with _azure_errors("uploading to az://%s/%s" % (container, key)):
            blob = self._service.get_blob_client(container, key)
            with open(local_path, "rb") as handle:
                blob.upload_blob(handle, overwrite=True)

    def download_file(self, container: str, key: str, local_path: str) -> None:
        # Download next to the target and rename at the end so a failed
        # transfer never leaves a truncated file under the real name.
        partial_path = local_path + ".part"
        try:
            with _azure_errors("downloading az://%s/%s" % (container, key)):
                blob = self._service.get_blob_client(container, key)
                stream = blob.download_blob()
                with open(partial_path, "wb") as handle:
                    stream.readinto(handle)
            os.replace(partial_path, local_path)
        finally:
            if os.path.exists(partial_path):
                os.remove(partial_path)
