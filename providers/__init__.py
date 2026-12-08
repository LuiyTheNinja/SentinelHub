"""Storage providers for SentinelHub.

A location is either a local path or a URI:

    s3://bucket/key        Amazon S3
    az://container/blob    Azure Blob Storage (``azure://`` also works)
"""

from dataclasses import dataclass
from typing import Optional

from .base import (
    AccessDeniedError,
    AuthenticationError,
    MissingDependencyError,
    ObjectInfo,
    ObjectNotFoundError,
    ProviderError,
    StorageProvider,
    UnsupportedOperationError,
)

__all__ = [
    "AccessDeniedError",
    "AuthenticationError",
    "Location",
    "MissingDependencyError",
    "ObjectInfo",
    "ObjectNotFoundError",
    "PROVIDERS",
    "ProviderError",
    "StorageProvider",
    "UnsupportedOperationError",
    "get_provider",
    "parse_location",
]

SCHEMES = {"s3": "aws", "az": "azure", "azure": "azure"}
PROVIDERS = ("aws", "azure")


@dataclass(frozen=True)
class Location:
    """A parsed source or destination.

    For local paths ``provider`` is None, ``container`` is empty and ``key``
    holds the filesystem path.
    """

    provider: Optional[str]
    container: str
    key: str

    @property
    def is_local(self) -> bool:
        return self.provider is None

    def __str__(self) -> str:
        if self.is_local:
            return self.key
        scheme = "s3" if self.provider == "aws" else "az"
        return "%s://%s/%s" % (scheme, self.container, self.key)


def parse_location(value: str) -> Location:
    """Turn a path or URI into a :class:`Location`.

    urlparse is not used on purpose: object keys may contain ``?`` and ``#``,
    and a Windows path such as ``C:\\data`` would be read as scheme ``c``.
    """
    if not value:
        raise ValueError("empty location")
    if "://" not in value:
        return Location(None, "", value)

    scheme, rest = value.split("://", 1)
    provider = SCHEMES.get(scheme.lower())
    if provider is None:
        raise ValueError(
            "unsupported scheme '%s://' (expected one of: %s)"
            % (scheme, ", ".join("%s://" % s for s in sorted(SCHEMES)))
        )
    container, _, key = rest.partition("/")
    return Location(provider, container, key)


def get_provider(name: str, **options) -> StorageProvider:
    """Create a provider by name ("aws" or "azure").

    The SDK imports happen here so that using S3 does not require the Azure
    packages to be installed, and the other way round.
    """
    if name == "aws":
        from .aws import S3Provider
        return S3Provider(**options)
    if name == "azure":
        from .azure import AzureBlobProvider
        return AzureBlobProvider(**options)
    raise ValueError(
        "unknown provider '%s' (expected one of: %s)" % (name, ", ".join(PROVIDERS))
    )
