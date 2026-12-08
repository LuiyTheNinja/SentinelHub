"""AWS Lambda entry point for SentinelHub.

Delivers objects to another location as soon as they land in a bucket.

Setup:

* Handler: ``aws_lambda.handler``
* Trigger: S3 event notification for ``s3:ObjectCreated:*``
* Environment: ``SENTINELHUB_DESTINATION`` set to where the objects should
  go, for example ``s3://archive-bucket/incoming/``. The object key is
  appended to it.

The function role needs s3:GetObject on the source and s3:PutObject on the
destination (plus kms:Decrypt / kms:GenerateDataKey if the buckets use KMS).
"""

import logging
import os
from urllib.parse import unquote_plus

from providers import parse_location
from sentinelhub import SentinelHub

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

ENV_DESTINATION = "SENTINELHUB_DESTINATION"


def handler(event, context):
    """Copy every object named in an S3 event to the configured destination."""
    destination = os.environ.get(ENV_DESTINATION)
    if not destination:
        raise RuntimeError("%s is not set" % ENV_DESTINATION)
    target = parse_location(destination)
    if target.is_local:
        raise RuntimeError("%s must be a cloud location" % ENV_DESTINATION)

    # Destination prefix as a folder, so "done" does not also match "done-old/".
    target_prefix = target.key.rstrip("/") + "/" if target.key else ""

    app = SentinelHub()
    delivered = 0
    skipped = 0
    for record in event.get("Records", []):
        if (record.get("eventSource") != "aws:s3"
                or not record.get("eventName", "").startswith("ObjectCreated")):
            skipped += 1
            continue

        bucket = record["s3"]["bucket"]["name"]
        # Keys arrive URL encoded in event notifications ("my file.csv" is
        # sent as "my+file.csv").
        key = unquote_plus(record["s3"]["object"]["key"])

        # Writing back into the prefix that triggers the function would make
        # it invoke itself forever.
        if (target.provider == "aws" and target.container == bucket
                and key.startswith(target_prefix)):
            logger.warning("skipping s3://%s/%s: already inside the destination", bucket, key)
            skipped += 1
            continue

        source = "s3://%s/%s" % (bucket, key)
        app.copy(source, destination.rstrip("/") + "/" + key)
        logger.info("delivered %s", source)
        delivered += 1

    return {"delivered": delivered, "skipped": skipped}
