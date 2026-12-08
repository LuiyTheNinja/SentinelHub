# test_providers.py
"""
Tests for the providers package: location parsing, provider lookup and the
defaults every provider inherits. No cloud SDK is needed.
"""

import unittest

from providers import (
    PROVIDERS,
    SCHEMES,
    AccessDeniedError,
    AuthenticationError,
    Location,
    MissingDependencyError,
    ObjectInfo,
    ObjectNotFoundError,
    ProviderError,
    StorageProvider,
    UnsupportedOperationError,
    get_provider,
    parse_location,
)


class TestLocations(unittest.TestCase):
    """Parsing of paths and URIs."""

    def test_s3_uri(self):
        location = parse_location("s3://my-bucket/path/to/file.csv")
        self.assertEqual(
            (location.provider, location.container, location.key),
            ("aws", "my-bucket", "path/to/file.csv"),
        )
        self.assertFalse(location.is_local)

    def test_azure_uri_and_alias(self):
        for uri in ("az://data/raw/a.json", "azure://data/raw/a.json"):
            location = parse_location(uri)
            self.assertEqual(
                (location.provider, location.container, location.key),
                ("azure", "data", "raw/a.json"),
            )

    def test_bucket_only(self):
        location = parse_location("s3://my-bucket")
        self.assertEqual((location.container, location.key), ("my-bucket", ""))

    def test_key_with_url_characters(self):
        location = parse_location("s3://b/reports/q1?final#2.csv")
        self.assertEqual(location.key, "reports/q1?final#2.csv")

    def test_local_paths(self):
        for path in ("data/file.csv", "/tmp/file.csv", "C:\\data\\file.csv"):
            location = parse_location(path)
            self.assertTrue(location.is_local)
            self.assertEqual(location.key, path)

    def test_rejects_unknown_scheme_and_empty(self):
        with self.assertRaises(ValueError):
            parse_location("gs://bucket/key")
        with self.assertRaises(ValueError):
            parse_location("")

    def test_round_trip_to_string(self):
        self.assertEqual(str(parse_location("s3://b/k.txt")), "s3://b/k.txt")
        self.assertEqual(str(parse_location("azure://c/k.txt")), "az://c/k.txt")


class TestLocationObject(unittest.TestCase):
    """The Location value itself."""

    def test_local_location(self):
        location = Location(None, "", "data/file.csv")
        self.assertTrue(location.is_local)
        self.assertEqual(str(location), "data/file.csv")

    def test_locations_compare_by_value(self):
        self.assertEqual(parse_location("s3://b/k"), Location("aws", "b", "k"))
        self.assertNotEqual(parse_location("s3://b/k"), parse_location("az://b/k"))

    def test_scheme_is_case_insensitive(self):
        self.assertEqual(parse_location("S3://Bucket/Key").provider, "aws")
        self.assertEqual(parse_location("S3://Bucket/Key").container, "Bucket")

    def test_every_scheme_maps_to_a_known_provider(self):
        self.assertEqual(set(SCHEMES.values()), set(PROVIDERS))


class TestProviderLookup(unittest.TestCase):
    """get_provider()."""

    def test_unknown_provider_name(self):
        with self.assertRaises(ValueError) as caught:
            get_provider("gcp")
        self.assertIn("aws", str(caught.exception))

    def test_known_names_resolve_to_their_classes(self):
        for name in PROVIDERS:
            try:
                provider = get_provider(name)
            except ProviderError:
                continue  # SDK or credentials missing on this machine
            self.assertEqual(provider.name, name)
            self.assertIsInstance(provider, StorageProvider)


class MinimalProvider(StorageProvider):
    """Implements only what the interface requires."""

    name = "minimal"

    def check_access(self):
        return {"provider": self.name}

    def list_objects(self, container, prefix=""):
        return iter(())

    def exists(self, container, key):
        return False

    def upload_file(self, local_path, container, key):
        pass

    def download_file(self, container, key, local_path):
        pass


class TestProviderInterface(unittest.TestCase):
    """What providers get from the base class."""

    def test_interface_cannot_be_instantiated(self):
        with self.assertRaises(TypeError):
            StorageProvider()

        class Incomplete(StorageProvider):
            def check_access(self):
                return {}

        with self.assertRaises(TypeError):
            Incomplete()

    def test_optional_operations_report_unsupported(self):
        provider = MinimalProvider()
        calls = [
            lambda: provider.list_containers(),
            lambda: provider.copy_object("a", "k", "b", "k"),
            lambda: provider.delete_object("a", "k"),
            lambda: provider.presign_url("a", "k"),
        ]
        for call in calls:
            with self.assertRaises(UnsupportedOperationError) as caught:
                call()
            self.assertIn("minimal", str(caught.exception))

    def test_all_errors_share_one_base_class(self):
        for error in (AccessDeniedError, AuthenticationError, MissingDependencyError,
                      ObjectNotFoundError, UnsupportedOperationError):
            self.assertTrue(issubclass(error, ProviderError))
        self.assertTrue(issubclass(ProviderError, Exception))

    def test_object_info(self):
        info = ObjectInfo(key="a.txt", size=3)
        self.assertIsNone(info.last_modified)
        self.assertIsNone(info.etag)
        self.assertEqual(info, ObjectInfo("a.txt", 3))
        with self.assertRaises(AttributeError):
            info.size = 4  # frozen


if __name__ == "__main__":
    unittest.main()
