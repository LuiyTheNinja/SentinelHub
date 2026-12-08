"""Interface and shared types for the storage providers."""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime
from typing import Dict, Iterator, Optional


class ProviderError(Exception):
    """Base class for anything that goes wrong inside a provider."""


class MissingDependencyError(ProviderError):
    """The SDK a provider needs is not installed."""


class AuthenticationError(ProviderError):
    """Credentials are missing, expired or were rejected."""


class AccessDeniedError(ProviderError):
    """Credentials are valid but not allowed to perform the operation."""


class ObjectNotFoundError(ProviderError):
    """The bucket/container or the object does not exist."""


class UnsupportedOperationError(ProviderError):
    """The provider does not implement the requested operation."""


@dataclass(frozen=True)
class ObjectInfo:
    """Metadata for one stored object."""

    key: str
    size: int
    last_modified: Optional[datetime] = None
    etag: Optional[str] = None


class StorageProvider(ABC):
    """What every storage backend has to implement.

    ``container`` is the top level namespace of the service: a bucket on S3,
    a container on Azure Blob Storage.
    """

    name = "base"

    @abstractmethod
    def check_access(self) -> Dict[str, str]:
        """Verify the credentials work and return details about the identity."""

    @abstractmethod
    def list_objects(self, container: str, prefix: str = "") -> Iterator[ObjectInfo]:
        """Yield every object in ``container`` whose key starts with ``prefix``."""

    @abstractmethod
    def exists(self, container: str, key: str) -> bool:
        """Return True if the object exists."""

    @abstractmethod
    def upload_file(self, local_path: str, container: str, key: str) -> None:
        """Upload a local file, replacing the object if it is already there."""

    @abstractmethod
    def download_file(self, container: str, key: str, local_path: str) -> None:
        """Download an object to ``local_path``."""

    # The operations below are optional. Providers that do not support them
    # inherit these defaults so callers get a clear error instead of an
    # AttributeError.

    def list_containers(self) -> Iterator[str]:
        raise UnsupportedOperationError(
            "%s does not support listing containers" % self.name
        )

    def copy_object(self, src_container: str, src_key: str,
                    dst_container: str, dst_key: str) -> None:
        raise UnsupportedOperationError(
            "%s does not support server-side copy" % self.name
        )

    def delete_object(self, container: str, key: str) -> None:
        raise UnsupportedOperationError(
            "%s does not support deleting objects" % self.name
        )

    def presign_url(self, container: str, key: str, expires_in: int = 3600,
                    method: str = "GET") -> str:
        raise UnsupportedOperationError(
            "%s does not support pre-signed URLs" % self.name
        )
