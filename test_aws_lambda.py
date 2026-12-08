# test_aws_lambda.py
"""
Tests for the Lambda handler in aws_lambda.py, against moto's in-memory S3.
"""

import os
import unittest
from unittest import mock

from providers import ProviderError
from sentinelhub import SentinelHub
from test_aws_provider import AwsTestCase


class TestLambdaHandler(AwsTestCase):
    """Test cases for the S3 event handler."""

    @staticmethod
    def event(*records):
        return {"Records": [
            {
                "eventSource": "aws:s3",
                "eventName": name,
                "s3": {"bucket": {"name": bucket}, "object": {"key": key}},
            }
            for name, bucket, key in records
        ]}

    def invoke(self, destination, event):
        import aws_lambda
        with mock.patch.dict(os.environ, {aws_lambda.ENV_DESTINATION: destination}):
            return aws_lambda.handler(event, None)

    def test_delivers_created_objects(self):
        self.s3.put_object(Bucket="source", Key="in/my file.csv", Body=b"payload")
        event = self.event(
            ("ObjectCreated:Put", "source", "in/my+file.csv"),
            ("ObjectRemoved:Delete", "source", "in/old.csv"),
        )
        result = self.invoke("s3://archive/incoming/", event)
        self.assertEqual(result, {"delivered": 1, "skipped": 1})
        self.assertEqual(self.read("archive", "incoming/in/my file.csv"), b"payload")

    def test_does_not_feed_itself(self):
        self.s3.put_object(Bucket="source", Key="delivered/a.csv", Body=b"x")
        event = self.event(("ObjectCreated:Copy", "source", "delivered/a.csv"))
        result = self.invoke("s3://source/delivered/", event)
        self.assertEqual(result, {"delivered": 0, "skipped": 1})
        self.assertFalse(SentinelHub().provider("aws").exists(
            "source", "delivered/delivered/a.csv"))

    def test_missing_object_raises_so_lambda_retries(self):
        event = self.event(("ObjectCreated:Put", "source", "gone.csv"))
        with self.assertRaises(ProviderError):
            self.invoke("s3://archive/incoming/", event)

    def test_requires_destination(self):
        import aws_lambda
        with mock.patch.dict(os.environ):
            os.environ.pop(aws_lambda.ENV_DESTINATION, None)
            with self.assertRaises(RuntimeError):
                aws_lambda.handler(self.event(), None)

    def test_destination_must_be_a_cloud_location(self):
        with self.assertRaises(RuntimeError):
            self.invoke("/tmp/somewhere", self.event())
        with self.assertRaises(ValueError):
            self.invoke("gs://bucket/prefix", self.event())

    def test_destination_without_trailing_slash_or_prefix(self):
        self.s3.put_object(Bucket="source", Key="a.csv", Body=b"1")
        event = self.event(("ObjectCreated:Put", "source", "a.csv"))
        self.invoke("s3://archive/incoming", event)
        self.invoke("s3://archive", event)
        self.assertEqual(self.read("archive", "incoming/a.csv"), b"1")
        self.assertEqual(self.read("archive", "a.csv"), b"1")

    def test_same_bucket_other_prefix_is_delivered(self):
        self.s3.put_object(Bucket="source", Key="in/a.csv", Body=b"1")
        event = self.event(("ObjectCreated:Put", "source", "in/a.csv"))
        result = self.invoke("s3://source/delivered/", event)
        self.assertEqual(result, {"delivered": 1, "skipped": 0})
        self.assertEqual(self.read("source", "delivered/in/a.csv"), b"1")

    def test_loop_guard_compares_whole_folder_names(self):
        self.s3.put_object(Bucket="source", Key="done-old/a.csv", Body=b"1")
        self.s3.put_object(Bucket="source", Key="done/b.csv", Body=b"2")
        event = self.event(("ObjectCreated:Put", "source", "done-old/a.csv"),
                           ("ObjectCreated:Put", "source", "done/b.csv"))
        result = self.invoke("s3://source/done", event)
        self.assertEqual(result, {"delivered": 1, "skipped": 1})
        self.assertEqual(self.read("source", "done/done-old/a.csv"), b"1")

    def test_ignores_events_from_other_services_and_empty_events(self):
        event = {"Records": [{"eventSource": "aws:sqs", "body": "hello"}]}
        self.assertEqual(self.invoke("s3://archive/in/", event),
                         {"delivered": 0, "skipped": 1})
        self.assertEqual(self.invoke("s3://archive/in/", {}),
                         {"delivered": 0, "skipped": 0})

    def test_several_records_and_encoded_keys(self):
        keys = ["a b/c+d.csv", "caf\u00e9/data (1).csv"]
        for key in keys:
            self.s3.put_object(Bucket="source", Key=key, Body=key.encode())
        from urllib.parse import quote_plus
        event = self.event(*[("ObjectCreated:Put", "source", quote_plus(key)) for key in keys])
        self.assertEqual(self.invoke("s3://archive/x/", event),
                         {"delivered": 2, "skipped": 0})
        for key in keys:
            self.assertEqual(self.read("archive", "x/" + key), key.encode())


if __name__ == "__main__":
    unittest.main()
