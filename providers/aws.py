"""Amazon S3 storage provider."""

import logging
import mimetypes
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
    import boto3
    from boto3.exceptions import S3UploadFailedError
    from boto3.s3.transfer import TransferConfig
    from botocore.config import Config
    from botocore.exceptions import (
        BotoCoreError,
        ClientError,
        NoCredentialsError,
        PartialCredentialsError,
        ProfileNotFound,
    )
except ImportError:  # pragma: no cover - exercised only without boto3
    boto3 = None

logger = logging.getLogger(__name__)

# SigV4 pre-signed URLs cannot be valid for more than seven days.
MAX_PRESIGN_SECONDS = 7 * 24 * 60 * 60

SSE_MODES = ("AES256", "aws:kms")

_NOT_FOUND_CODES = {"404", "NoSuchKey", "NoSuchBucket", "NotFound"}
_DENIED_CODES = {"403", "AccessDenied", "AllAccessDisabled", "Forbidden"}
_AUTH_CODES = {
    "ExpiredToken",
    "ExpiredTokenException",
    "InvalidAccessKeyId",
    "InvalidClientTokenId",
    "InvalidToken",
    "SignatureDoesNotMatch",
    "UnrecognizedClientException",
}

_NO_CREDENTIALS_HINT = (
    "No usable AWS credentials found. Run `aws configure`, set AWS_PROFILE, "
    "or export AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY."
)


@contextmanager
def aws_errors(action: str):
    """Translate boto3/botocore exceptions into provider errors."""
    try:
        yield
    except (NoCredentialsError, PartialCredentialsError) as exc:
        raise AuthenticationError(_NO_CREDENTIALS_HINT) from exc
    except ProfileNotFound as exc:
        raise AuthenticationError(str(exc)) from exc
    except ClientError as exc:
        error = exc.response.get("Error", {})
        code = str(error.get("Code", ""))
        message = "%s failed: %s (%s)" % (action, error.get("Message", exc), code)
        if code in _NOT_FOUND_CODES:
            raise ObjectNotFoundError(message) from exc
        if code in _DENIED_CODES:
            raise AccessDeniedError(message) from exc
        if code in _AUTH_CODES:
            raise AuthenticationError(message) from exc
        raise ProviderError(message) from exc
    except S3UploadFailedError as exc:
        # The transfer manager wraps the original ClientError in a plain
        # string, so the error code has to be picked out of the message.
        text = str(exc)
        message = "%s failed: %s" % (action, text)
        if "NoSuchBucket" in text:
            raise ObjectNotFoundError(message) from exc
        if "AccessDenied" in text:
            raise AccessDeniedError(message) from exc
        raise ProviderError(message) from exc
    except BotoCoreError as exc:
        raise ProviderError("%s failed: %s" % (action, exc)) from exc


class S3Provider(StorageProvider):
    """Storage provider backed by Amazon S3 (or an S3 compatible endpoint).

    Credentials are resolved by boto3 in the usual order: explicit profile,
    environment variables, shared config/credentials files, then the instance
    or task role. Nothing secret is passed to this class directly.

    :param profile: named profile from ``~/.aws/config``.
    :param region: region for the clients; falls back to the profile/env.
    :param endpoint_url: custom endpoint, e.g. LocalStack or MinIO.
    :param role_arn: role to assume through STS before talking to S3.
    :param role_session_name: session name recorded in CloudTrail.
    :param external_id: external id, if the role's trust policy requires one.
    :param sse: server-side encryption for uploads, ``AES256`` or ``aws:kms``.
    :param kms_key_id: KMS key id/ARN/alias; implies ``sse="aws:kms"``.
    :param storage_class: storage class for uploads, e.g. ``STANDARD_IA``.
    :param multipart_threshold_mb: files above this size use multipart upload.
    :param max_concurrency: threads used for multipart transfers.
    :param max_attempts: total attempts per API call, including the first.
    :param session: an existing ``boto3.Session`` to use instead of building one.
    """

    name = "aws"

    def __init__(
        self,
        profile: Optional[str] = None,
        region: Optional[str] = None,
        endpoint_url: Optional[str] = None,
        role_arn: Optional[str] = None,
        role_session_name: str = "sentinelhub",
        external_id: Optional[str] = None,
        sse: Optional[str] = None,
        kms_key_id: Optional[str] = None,
        storage_class: Optional[str] = None,
        multipart_threshold_mb: int = 64,
        max_concurrency: int = 8,
        max_attempts: int = 5,
        session=None,
    ):
        if boto3 is None:
            raise MissingDependencyError(
                "boto3 is required for AWS support: pip install -r requirements.txt"
            )
        if kms_key_id and sse is None:
            sse = "aws:kms"
        if sse is not None and sse not in SSE_MODES:
            raise ValueError("sse must be one of: %s" % ", ".join(SSE_MODES))
        if kms_key_id and sse != "aws:kms":
            raise ValueError("kms_key_id can only be used with sse='aws:kms'")

        self.endpoint_url = endpoint_url
        self.sse = sse
        self.kms_key_id = kms_key_id
        self.storage_class = storage_class

        self._client_config = Config(
            retries={"max_attempts": max_attempts, "mode": "standard"},
            user_agent_extra="sentinelhub",
        )
        self._transfer_config = TransferConfig(
            multipart_threshold=multipart_threshold_mb * 1024 * 1024,
            max_concurrency=max_concurrency,
        )

        with aws_errors("creating AWS session"):
            if session is None:
                session = boto3.session.Session(
                    profile_name=profile, region_name=region
                )
            if role_arn:
                session = self._assume_role(
                    session, role_arn, role_session_name, external_id
                )
        self._session = session
        self._s3 = None

    def _assume_role(self, session, role_arn, session_name, external_id):
        """Swap the session for one that uses temporary role credentials.

        The credentials are fetched once and are not refreshed, so they stop
        working when the role session ends (one hour unless the role says
        otherwise). For long running jobs configure ``role_arn`` in a profile
        instead and let botocore refresh them.
        """
        params = {"RoleArn": role_arn, "RoleSessionName": session_name}
        if external_id:
            params["ExternalId"] = external_id
        sts = session.client(
            "sts", config=self._client_config, endpoint_url=self.endpoint_url
        )
        credentials = sts.assume_role(**params)["Credentials"]
        logger.debug("assumed role %s until %s", role_arn, credentials["Expiration"])
        return boto3.session.Session(
            aws_access_key_id=credentials["AccessKeyId"],
            aws_secret_access_key=credentials["SecretAccessKey"],
            aws_session_token=credentials["SessionToken"],
            region_name=session.region_name,
        )

    @property
    def client(self):
        """S3 client, created on first use."""
        if self._s3 is None:
            # botocore still signs pre-signed S3 URLs with SigV2 in some
            # setups; those are rejected for KMS encrypted objects and in
            # newer regions, so always ask for SigV4.
            config = self._client_config.merge(Config(signature_version="s3v4"))
            with aws_errors("creating S3 client"):
                self._s3 = self._session.client(
                    "s3", config=config, endpoint_url=self.endpoint_url
                )
        return self._s3

    def _write_args(self, local_path: Optional[str] = None) -> Dict[str, str]:
        """ExtraArgs for calls that create an object."""
        args = {}
        if self.sse:
            args["ServerSideEncryption"] = self.sse
        if self.kms_key_id:
            args["SSEKMSKeyId"] = self.kms_key_id
        if self.storage_class:
            args["StorageClass"] = self.storage_class
        if local_path:
            content_type, _ = mimetypes.guess_type(local_path)
            if content_type:
                args["ContentType"] = content_type
        return args

    def check_access(self) -> Dict[str, str]:
        details = {"provider": self.name}
        if self.endpoint_url:
            # S3 compatible services usually have no STS, so just prove the
            # credentials are accepted by listing buckets.
            with aws_errors("listing buckets"):
                buckets = self.client.list_buckets().get("Buckets", [])
            details["endpoint"] = self.endpoint_url
            details["buckets"] = str(len(buckets))
            return details

        with aws_errors("checking identity"):
            sts = self._session.client("sts", config=self._client_config)
            identity = sts.get_caller_identity()
        details["account"] = identity["Account"]
        details["arn"] = identity["Arn"]
        details["region"] = self._session.region_name or "(not set)"
        return details

    def list_containers(self) -> Iterator[str]:
        with aws_errors("listing buckets"):
            response = self.client.list_buckets()
        for bucket in response.get("Buckets", []):
            yield bucket["Name"]

    def list_objects(self, container: str, prefix: str = "") -> Iterator[ObjectInfo]:
        with aws_errors("listing s3://%s/%s" % (container, prefix)):
            paginator = self.client.get_paginator("list_objects_v2")
            for page in paginator.paginate(Bucket=container, Prefix=prefix):
                for item in page.get("Contents", []):
                    yield ObjectInfo(
                        key=item["Key"],
                        size=item["Size"],
                        last_modified=item.get("LastModified"),
                        etag=item.get("ETag", "").strip('"') or None,
                    )

    def head(self, container: str, key: str) -> ObjectInfo:
        """Return the metadata of a single object."""
        with aws_errors("reading s3://%s/%s" % (container, key)):
            response = self.client.head_object(Bucket=container, Key=key)
        return ObjectInfo(
            key=key,
            size=response["ContentLength"],
            last_modified=response.get("LastModified"),
            etag=response.get("ETag", "").strip('"') or None,
        )

    def exists(self, container: str, key: str) -> bool:
        # Without s3:ListBucket on the bucket S3 answers 403 instead of 404
        # for a missing key, which surfaces here as AccessDeniedError.
        try:
            self.head(container, key)
        except ObjectNotFoundError:
            return False
        return True

    def upload_file(self, local_path: str, container: str, key: str) -> None:
        with aws_errors("uploading to s3://%s/%s" % (container, key)):
            self.client.upload_file(
                local_path,
                container,
                key,
                ExtraArgs=self._write_args(local_path),
                Config=self._transfer_config,
            )

    def download_file(self, container: str, key: str, local_path: str) -> None:
        with aws_errors("downloading s3://%s/%s" % (container, key)):
            self.client.download_file(
                container, key, local_path, Config=self._transfer_config
            )

    def copy_object(self, src_container: str, src_key: str,
                    dst_container: str, dst_key: str) -> None:
        """Copy inside S3 without the data passing through this machine."""
        action = "copying s3://%s/%s to s3://%s/%s" % (
            src_container, src_key, dst_container, dst_key
        )
        with aws_errors(action):
            # The managed copy switches to multipart for objects over 5 GB,
            # which a plain CopyObject call rejects.
            self.client.copy(
                {"Bucket": src_container, "Key": src_key},
                dst_container,
                dst_key,
                ExtraArgs=self._write_args(),
                Config=self._transfer_config,
            )

    def delete_object(self, container: str, key: str) -> None:
        with aws_errors("deleting s3://%s/%s" % (container, key)):
            self.client.delete_object(Bucket=container, Key=key)

    def presign_url(self, container: str, key: str, expires_in: int = 3600,
                    method: str = "GET") -> str:
        """Create a pre-signed URL for downloading (GET) or uploading (PUT).

        A URL signed with temporary credentials stops working when those
        credentials expire, even if ``expires_in`` is longer. The signature
        includes the region, so the client region has to match the bucket.
        """
        operations = {"GET": "get_object", "PUT": "put_object"}
        operation = operations.get(method.upper())
        if operation is None:
            raise ValueError("method must be GET or PUT")
        if not 1 <= expires_in <= MAX_PRESIGN_SECONDS:
            raise ValueError(
                "expires_in must be between 1 and %d seconds" % MAX_PRESIGN_SECONDS
            )
        with aws_errors("pre-signing s3://%s/%s" % (container, key)):
            return self.client.generate_presigned_url(
                operation,
                Params={"Bucket": container, "Key": key},
                ExpiresIn=expires_in,
            )
