# sentinelhub.py
"""
Main module for SentinelHub application.

Moves data between the local filesystem, Amazon S3 and Azure Blob Storage,
and responds to Wazuh alerts (see the wazuh_response package).
Run ``python sentinelhub.py --help`` for the command line usage.
"""

import argparse
import logging
import os
import sys
import tempfile
from typing import Dict, Iterator, List, Optional, Tuple

from providers import (
    PROVIDERS,
    Location,
    ObjectInfo,
    ProviderError,
    StorageProvider,
    UnsupportedOperationError,
    get_provider,
    parse_location,
)


def _join_key(prefix: str, name: str) -> str:
    """Join an object key prefix and a relative name with a single slash."""
    if not prefix:
        return name
    return prefix.rstrip("/") + "/" + name


def _looks_like_directory(location: Location) -> bool:
    """True if a copy destination should be treated as a folder."""
    if location.is_local:
        return os.path.isdir(location.key) or location.key.endswith(("/", os.sep))
    return location.key == "" or location.key.endswith("/")


def _safe_local_path(base: str, relative_key: str) -> str:
    """Map an object key to a path below ``base``.

    Object keys are arbitrary strings, so a key such as ``../../.bashrc``
    must not be allowed to write outside the download directory.
    """
    base = os.path.abspath(base)
    target = os.path.abspath(os.path.join(base, *relative_key.split("/")))
    try:
        inside = os.path.commonpath([base, target]) == base
    except ValueError:  # different drives on Windows
        inside = False
    if not inside or target == base:
        raise ProviderError(
            "refusing to write object '%s' outside of %s" % (relative_key, base)
        )
    return target


class SentinelHub:
    """Main class for SentinelHub functionality."""

    def __init__(self, verbose: bool = False,
                 provider_options: Optional[Dict[str, dict]] = None):
        """Initialize with verbosity setting.

        ``provider_options`` maps a provider name ("aws", "azure") to the
        keyword arguments its provider class is created with.
        """
        self.verbose = verbose
        self.provider_options = provider_options or {}
        self._providers: Dict[str, StorageProvider] = {}
        self.logger = self._setup_logging()

    def _setup_logging(self) -> logging.Logger:
        """Configure logging based on verbosity."""
        logger = logging.getLogger(__name__)
        level = logging.DEBUG if self.verbose else logging.INFO
        logger.setLevel(level)
        # The logger is shared between instances, so only attach one handler.
        if not logger.handlers:
            handler = logging.StreamHandler()
            handler.setFormatter(logging.Formatter(
                '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
            ))
            logger.addHandler(handler)
        return logger

    def provider(self, name: str) -> StorageProvider:
        """Return the provider for ``name``, creating it on first use."""
        if name not in self._providers:
            options = self.provider_options.get(name, {})
            self._providers[name] = get_provider(name, **options)
        return self._providers[name]

    def run(self) -> bool:
        """Main execution method."""
        try:
            self.logger.info("Starting SentinelHub processing")
            self.logger.info("No command given, see --help for what is available")
            self.logger.info("Processing completed successfully")
            return True
        except Exception as e:
            self.logger.error("Processing failed: %s", str(e), exc_info=self.verbose)
            return False

    def check(self, provider_name: str) -> Dict[str, str]:
        """Verify the credentials of a provider and describe the identity."""
        return self.provider(provider_name).check_access()

    def list_objects(self, uri: str) -> Iterator[ObjectInfo]:
        """List the objects below a cloud location."""
        location = parse_location(uri)
        if location.is_local:
            raise ValueError("ls needs a cloud location such as s3://bucket/prefix")
        if not location.container:
            raise ValueError("no bucket/container given, use list_containers()")
        return self.provider(location.provider).list_objects(
            location.container, location.key
        )

    def list_containers(self, provider_name: str) -> Iterator[str]:
        """List the buckets/containers of a provider."""
        return self.provider(provider_name).list_containers()

    def presign(self, uri: str, expires_in: int = 3600, method: str = "GET") -> str:
        """Create a pre-signed URL for an object."""
        location = parse_location(uri)
        if location.is_local or not location.container or not location.key:
            raise ValueError("presign needs an object such as s3://bucket/key")
        return self.provider(location.provider).presign_url(
            location.container, location.key, expires_in=expires_in, method=method
        )

    def copy(self, source: str, destination: str, recursive: bool = False,
             dry_run: bool = False) -> int:
        """Copy one object, or everything below a prefix with ``recursive``.

        Either side can be a local path or a cloud location, but not both
        local. Returns the number of objects copied (or that would be copied
        when ``dry_run`` is set).
        """
        src = parse_location(source)
        dst = parse_location(destination)
        if src.is_local and dst.is_local:
            raise ValueError("at least one of source and destination must be a cloud location")
        for location in (src, dst):
            if not location.is_local and not location.container:
                raise ValueError("missing bucket/container in '%s'" % location)

        if recursive:
            pairs = self._plan_recursive(src, dst)
        else:
            pairs = [self._plan_single(src, dst)]

        count = 0
        for item_src, item_dst in pairs:
            if dry_run:
                self.logger.info("(dry run) copy %s -> %s", item_src, item_dst)
            else:
                self.logger.debug("copy %s -> %s", item_src, item_dst)
                self._copy_one(item_src, item_dst)
            count += 1
        return count

    def _plan_single(self, src: Location, dst: Location) -> Tuple[Location, Location]:
        if src.is_local and not os.path.isfile(src.key):
            if os.path.isdir(src.key):
                raise ValueError("'%s' is a directory, use --recursive" % src.key)
            raise ValueError("local file '%s' does not exist" % src.key)
        if not src.is_local and (not src.key or src.key.endswith("/")):
            raise ValueError("'%s' is a prefix, use --recursive" % src)

        if _looks_like_directory(dst):
            name = os.path.basename(src.key) if src.is_local else src.key.rsplit("/", 1)[-1]
            if dst.is_local:
                dst = Location(None, "", os.path.join(dst.key, name))
            else:
                dst = Location(dst.provider, dst.container, _join_key(dst.key, name))
        return src, dst

    def _plan_recursive(self, src: Location, dst: Location) -> List[Tuple[Location, Location]]:
        pairs = []
        if src.is_local:
            if not os.path.isdir(src.key):
                raise ValueError("local directory '%s' does not exist" % src.key)
            for root, dirs, files in os.walk(src.key):
                dirs.sort()
                for filename in sorted(files):
                    path = os.path.join(root, filename)
                    relative = os.path.relpath(path, src.key).replace(os.sep, "/")
                    pairs.append((
                        Location(None, "", path),
                        Location(dst.provider, dst.container, _join_key(dst.key, relative)),
                    ))
            return pairs

        # Treat the source key as a folder: "data" must not match "database/".
        prefix = src.key
        if prefix and not prefix.endswith("/"):
            prefix += "/"
        for item in self.provider(src.provider).list_objects(src.container, prefix):
            relative = item.key[len(prefix):]
            if not relative or relative.endswith("/"):
                continue  # zero byte "folder" markers created by the consoles
            item_src = Location(src.provider, src.container, item.key)
            if dst.is_local:
                item_dst = Location(None, "", _safe_local_path(dst.key, relative))
            else:
                item_dst = Location(dst.provider, dst.container, _join_key(dst.key, relative))
            pairs.append((item_src, item_dst))
        return pairs

    def _copy_one(self, src: Location, dst: Location) -> None:
        if src.is_local:
            self.provider(dst.provider).upload_file(src.key, dst.container, dst.key)
            return

        source = self.provider(src.provider)
        if dst.is_local:
            parent = os.path.dirname(os.path.abspath(dst.key))
            os.makedirs(parent, exist_ok=True)
            source.download_file(src.container, src.key, dst.key)
            return

        target = self.provider(dst.provider)
        if src.provider == dst.provider:
            try:
                source.copy_object(src.container, src.key, dst.container, dst.key)
                return
            except UnsupportedOperationError:
                pass  # fall back to download + upload below

        with tempfile.TemporaryDirectory(prefix="sentinelhub-") as workdir:
            staging = os.path.join(workdir, "object")
            source.download_file(src.container, src.key, staging)
            target.upload_file(staging, dst.container, dst.key)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="SentinelHub - move data between local disk, Amazon S3 "
                    "and Azure Blob Storage",
        epilog="Locations are local paths, s3://bucket/key or az://container/blob.",
    )
    parser.add_argument('-v', '--verbose', action='store_true', help='Enable verbose logging')

    aws = parser.add_argument_group(
        "AWS options", "Credentials come from the usual boto3 chain "
        "(AWS_PROFILE, environment variables, ~/.aws, instance role)."
    )
    aws.add_argument('--aws-profile', metavar='NAME', help='Named profile to use')
    aws.add_argument('--aws-region', metavar='REGION', help='Region, e.g. us-east-1')
    aws.add_argument('--aws-endpoint-url', metavar='URL',
                     help='Custom endpoint (LocalStack, MinIO, ...)')
    aws.add_argument('--aws-role-arn', metavar='ARN', help='Role to assume through STS')
    aws.add_argument('--aws-external-id', metavar='ID',
                     help='External id for --aws-role-arn')
    aws.add_argument('--sse', choices=['AES256', 'aws:kms'],
                     help='Server-side encryption for uploaded objects')
    aws.add_argument('--kms-key-id', metavar='KEY',
                     help='KMS key for uploads (implies --sse aws:kms)')
    aws.add_argument('--storage-class', metavar='CLASS',
                     help='Storage class for uploads, e.g. STANDARD_IA')

    commands = parser.add_subparsers(dest='command', metavar='COMMAND')

    check = commands.add_parser('check', help='Verify the credentials of a provider')
    check.add_argument('provider', choices=PROVIDERS)

    ls = commands.add_parser('ls', help='List objects (or buckets with a bare s3://)')
    ls.add_argument('location')

    cp = commands.add_parser('cp', help='Copy between local paths and cloud locations')
    cp.add_argument('source')
    cp.add_argument('destination')
    cp.add_argument('-r', '--recursive', action='store_true',
                    help='Copy everything below the source directory/prefix')
    cp.add_argument('--dry-run', action='store_true',
                    help='Show what would be copied without copying')

    presign = commands.add_parser('presign', help='Create a pre-signed URL (S3 only)')
    presign.add_argument('location')
    presign.add_argument('--expires-in', type=int, default=3600, metavar='SECONDS',
                         help='Validity in seconds (default 3600, max 604800)')
    presign.add_argument('--method', choices=['GET', 'PUT'], default='GET')

    from wazuh_response import cli as wazuh_cli
    wazuh_cli.add_parser(commands)
    return parser


def _aws_options(args: argparse.Namespace) -> dict:
    options = {
        'profile': args.aws_profile,
        'region': args.aws_region,
        'endpoint_url': args.aws_endpoint_url,
        'role_arn': args.aws_role_arn,
        'external_id': args.aws_external_id,
        'sse': args.sse,
        'kms_key_id': args.kms_key_id,
        'storage_class': args.storage_class,
    }
    return {key: value for key, value in options.items() if value is not None}


def _run_command(app: SentinelHub, args: argparse.Namespace) -> int:
    if args.command == 'wazuh':
        from wazuh_response import cli as wazuh_cli
        return wazuh_cli.run(args)
    if args.command == 'check':
        for key, value in app.check(args.provider).items():
            print("%-10s %s" % (key, value))
    elif args.command == 'ls':
        location = parse_location(args.location)
        if not location.is_local and not location.container:
            for name in app.list_containers(location.provider):
                print(name)
            return 0
        for item in app.list_objects(args.location):
            modified = item.last_modified.strftime('%Y-%m-%d %H:%M:%S') if item.last_modified else '-'
            print("%-19s %12d  %s" % (modified, item.size, item.key))
    elif args.command == 'cp':
        count = app.copy(args.source, args.destination,
                         recursive=args.recursive, dry_run=args.dry_run)
        app.logger.info("%s %d object(s)", "Would copy" if args.dry_run else "Copied", count)
    elif args.command == 'presign':
        print(app.presign(args.location, expires_in=args.expires_in, method=args.method))
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    """Command line entry point."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    app = SentinelHub(verbose=args.verbose, provider_options={'aws': _aws_options(args)})
    if args.command is None:
        return 0 if app.run() else 1

    try:
        return _run_command(app, args)
    except (ProviderError, ValueError, OSError) as exc:
        app.logger.error("%s", exc, exc_info=args.verbose)
        return 1


if __name__ == "__main__":
    sys.exit(main())
