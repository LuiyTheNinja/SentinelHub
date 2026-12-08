<!-- SentinelHub_20260628002917_5247 -->

# SentinelHub: Ultra-Precise Orbit-Optimized Data Pipeline

> "Empowering data-driven decision making through seamless, real-time data delivery."

SentinelHub is a small Python tool for delivering data between the local
filesystem and cloud object storage. It can be used from the command line,
imported as a library, or deployed as an AWS Lambda function that forwards
objects as soon as they arrive in a bucket.

## Provider support

| Capability                         | Amazon S3 | Azure Blob Storage |
| ---------------------------------- | :-------: | :----------------: |
| Credential check                   |    yes    |        yes         |
| List buckets / containers          |    yes    |        yes         |
| List objects                       |    yes    |        yes         |
| Upload and download                |    yes    |        yes         |
| Recursive copy                     |    yes    |        yes         |
| Multipart transfers for big files  |    yes    |   handled by SDK   |
| Server-side copy                   |    yes    |         no         |
| Encryption and storage class/tier  |    yes    |         no         |
| Pre-signed URLs / SAS              |    yes    |         no         |
| Assume role / profiles             |    yes    |        n/a         |
| Custom endpoint (LocalStack, MinIO)|    yes    |   Azurite only     |
| Event-driven delivery              |  Lambda   |         no         |
| Delete (library only)              |    yes    |         no         |

AWS is the main target. Azure support is limited on purpose and should be
treated as experimental, see [Azure Blob Storage](#azure-blob-storage).

## Requirements

* Python 3.9+
* `boto3` for AWS
* `azure-storage-blob` and `azure-identity` for Azure (optional)

The SDKs are imported only when a provider is used, so an S3-only setup does
not need the Azure packages and the other way round.

## Installation

```bash
git clone https://github.com/nancodero/SentinelHub.git
cd SentinelHub

python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

pip install -r requirements.txt          # AWS
pip install -r requirements-azure.txt    # optional, Azure
```

## Quick start

```bash
# Are my credentials picked up, and who am I?
python sentinelhub.py check aws

# Upload a file, then a whole directory
python sentinelhub.py cp report.csv s3://my-bucket/reports/
python sentinelhub.py cp -r ./exports s3://my-bucket/exports/

# See what is there
python sentinelhub.py ls s3://my-bucket/exports/

# Bring it back
python sentinelhub.py cp -r s3://my-bucket/exports ./restored
```

## Usage

```
python sentinelhub.py [-v] [AWS options] COMMAND ...
```

| Command                        | What it does                                             |
| ------------------------------ | -------------------------------------------------------- |
| `check {aws,azure}`            | Verify credentials and print the identity/account        |
| `ls LOCATION`                  | List objects below a prefix; `ls s3://` lists buckets    |
| `cp [-r] [--dry-run] SRC DST`  | Copy a file/object, or a whole directory/prefix with `-r`|
| `presign LOCATION`             | Print a pre-signed URL (S3 only)                         |

A location is a local path or one of:

| Form                    | Service                                       |
| ----------------------- | --------------------------------------------- |
| `s3://bucket/key`       | Amazon S3                                     |
| `az://container/blob`   | Azure Blob Storage (`azure://` is an alias)   |

Notes on `cp`:

* At least one side has to be a cloud location.
* A destination that ends with `/` (or is an existing local directory) keeps
  the source file name, like `cp` and `aws s3 cp` do.
* With `-r` the source is treated as a folder: `s3://bucket/data` copies what
  is under `data/` and does not match `database/`.
* S3 to S3 copies happen inside AWS. Anything else that goes cloud to cloud
  (for example S3 to Azure) is downloaded to a temporary file first.
* Existing objects and files are overwritten.
* `--dry-run` prints what would be copied and changes nothing.
* Object keys that would end up outside the destination directory
  (`../../something`) are refused.

The exit code is 0 on success and 1 when something failed. Add `-v` for
debug logging and tracebacks.

## AWS

### Credentials and region

Nothing AWS specific is stored by SentinelHub. Credentials are resolved by
boto3 in its normal order: `--aws-profile` / `AWS_PROFILE`, the
`AWS_ACCESS_KEY_ID` family of environment variables, `~/.aws/credentials` and
`~/.aws/config`, and finally the role attached to the EC2 instance, ECS task
or Lambda function.

```bash
python sentinelhub.py --aws-profile analytics --aws-region eu-west-1 check aws
```

```
provider   aws
account    123456789012
arn        arn:aws:iam::123456789012:user/data-delivery
region     eu-west-1
```

| Option                   | Purpose                                              |
| ------------------------ | ---------------------------------------------------- |
| `--aws-profile NAME`     | Named profile from `~/.aws/config`                   |
| `--aws-region REGION`    | Region for the clients                               |
| `--aws-endpoint-url URL` | S3 compatible endpoint (LocalStack, MinIO)           |
| `--aws-role-arn ARN`     | Assume this role before doing anything               |
| `--aws-external-id ID`   | External id for the role, if its trust policy has one|
| `--sse {AES256,aws:kms}` | Server-side encryption for uploaded objects          |
| `--kms-key-id KEY`       | KMS key id, ARN or alias; implies `--sse aws:kms`    |
| `--storage-class CLASS`  | Storage class for uploaded objects                   |

The options go before the command.

### Assuming a role

```bash
python sentinelhub.py \
    --aws-role-arn arn:aws:iam::210987654321:role/partner-delivery \
    --aws-external-id 7f3c \
    cp -r ./exports s3://partner-bucket/incoming/
```

The role credentials are requested once and are not renewed, so they stop
working when the role session ends (one hour by default). For anything that
runs longer, put `role_arn` and `source_profile` in a profile in
`~/.aws/config` and use `--aws-profile`; botocore then renews them itself.

### Encryption and storage class

```bash
# SSE-S3
python sentinelhub.py --sse AES256 cp backup.tar s3://my-bucket/backups/

# SSE-KMS with a customer managed key, straight into infrequent access
python sentinelhub.py --kms-key-id alias/data-delivery --storage-class STANDARD_IA \
    cp -r ./archive s3://my-bucket/archive/
```

These settings apply to uploads and to S3 to S3 copies. With SSE-KMS the
caller also needs `kms:GenerateDataKey` on the key (and `kms:Decrypt` to read
the objects back).

### Pre-signed URLs

```bash
python sentinelhub.py presign s3://my-bucket/reports/q4.pdf --expires-in 900
python sentinelhub.py presign s3://my-bucket/uploads/in.zip --method PUT
```

URLs are signed with SigV4 and can be valid for up to seven days (604800
seconds). Two things to keep in mind:

* The region is part of the signature. If the bucket is not in your default
  region, pass `--aws-region`.
* A URL signed with temporary credentials (assumed role, SSO, instance role)
  dies with those credentials, whatever `--expires-in` says.

### Large files

Files above 64 MB are uploaded and downloaded in parallel parts by the boto3
transfer manager. Failed API calls get up to five attempts. Both can be
changed when using the provider from Python (`multipart_threshold_mb`,
`max_concurrency`, `max_attempts`).

### S3 compatible endpoints

```bash
python sentinelhub.py --aws-endpoint-url http://localhost:4566 ls s3://
```

`check aws` normally calls STS. With a custom endpoint it lists the buckets
instead, because most S3 compatible services have no STS.

### IAM permissions

A policy that covers everything the command line does on one bucket:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "s3:ListBucket",
      "Resource": "arn:aws:s3:::my-bucket"
    },
    {
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject", "s3:AbortMultipartUpload"],
      "Resource": "arn:aws:s3:::my-bucket/*"
    }
  ]
}
```

`ls s3://` additionally needs `s3:ListAllMyBuckets`. Read-only use can drop
`s3:PutObject` and `s3:AbortMultipartUpload`.

### Event-driven delivery with Lambda

`aws_lambda.py` forwards every object that is created in a bucket to another
location.

1. Package `sentinelhub.py`, `aws_lambda.py` and the `providers/` directory
   (boto3 is already part of the Python Lambda runtime).
2. Set the handler to `aws_lambda.handler`.
3. Set the environment variable `SENTINELHUB_DESTINATION`, for example
   `s3://archive-bucket/incoming/`. The object key is appended to it.
4. Add an S3 trigger for `s3:ObjectCreated:*` on the source bucket.
5. Give the function role `s3:GetObject` on the source and `s3:PutObject` on
   the destination.

Records that are not object-created events are ignored. If the destination
is inside the bucket and prefix that triggers the function, the handler
skips those objects so it cannot invoke itself in a loop. Errors are raised
so that Lambda retries the event.

## Azure Blob Storage

**Status: limited.** The provider covers listing, existence checks, upload
and download of block blobs. It has been tested against the
[Azurite](https://github.com/Azure/Azurite) emulator with a connection
string; signing in through `DefaultAzureCredential` is wired up but has not
been run against a live storage account yet.

### Authentication

The first one that is configured is used:

1. `AZURE_STORAGE_CONNECTION_STRING`
2. `AZURE_STORAGE_ACCOUNT_URL` (for example
   `https://myaccount.blob.core.windows.net`) or just `AZURE_STORAGE_ACCOUNT`
   with the account name. In this case the identity comes from
   `DefaultAzureCredential`: `az login`, a service principal in the
   environment, or a managed identity. The identity needs the *Storage Blob
   Data Contributor* role (or *Storage Blob Data Reader* for read-only use).

```bash
export AZURE_STORAGE_ACCOUNT=myaccount     # PowerShell: $env:AZURE_STORAGE_ACCOUNT = "myaccount"
az login

python sentinelhub.py check azure
python sentinelhub.py cp -r ./exports az://landing/exports/
python sentinelhub.py ls az://landing/exports/
python sentinelhub.py cp az://landing/exports/a.csv ./a.csv
```

### Not supported yet

* SAS tokens and pre-signed style URLs
* Server-side copy between containers or accounts
* Access tiers, customer managed encryption scopes, blob metadata and tags
* Deleting blobs
* Data Lake Storage Gen2 (`abfs://`) and append/page blobs
* Command line options for Azure; configuration is by environment variable
  only

Copies between S3 and Azure work, but go through a temporary file on the
machine that runs the command.

## Using it from Python

```python
from sentinelhub import SentinelHub

app = SentinelHub(provider_options={
    "aws": {"profile": "analytics", "region": "eu-west-1", "sse": "AES256"},
})

app.copy("exports", "s3://my-bucket/exports/", recursive=True)

for item in app.list_objects("s3://my-bucket/exports/"):
    print(item.key, item.size, item.last_modified)

url = app.presign("s3://my-bucket/exports/a.csv", expires_in=600)
```

The providers can also be used on their own:

```python
from providers import get_provider

s3 = get_provider("aws", storage_class="STANDARD_IA")
s3.upload_file("a.csv", "my-bucket", "in/a.csv")
s3.copy_object("my-bucket", "in/a.csv", "archive-bucket", "2026/a.csv")
```

Provider failures are raised as subclasses of `providers.ProviderError`:
`AuthenticationError`, `AccessDeniedError`, `ObjectNotFoundError`,
`UnsupportedOperationError` and `MissingDependencyError`.

## Project layout

```
sentinelhub.py           command line entry point and the SentinelHub class
aws_lambda.py            Lambda handler for S3 event notifications
providers/
    __init__.py          location parsing and provider lookup
    base.py              provider interface, shared types and errors
    aws.py               Amazon S3
    azure.py             Azure Blob Storage
test_sentinelhub.py      core and copy logic (no SDK needed)
test_aws_provider.py     S3 provider, command line and Lambda handler (moto)
test_azure_provider.py   Azure provider (stubbed client + optional Azurite)
```

## Testing

```bash
pip install -r requirements-dev.txt
python -m unittest
```

No cloud account is needed. The AWS tests run against
[moto](https://github.com/getmoto/moto), which emulates S3 and STS in
memory, and they set fake credentials so a real account is never touched.
Tests for a provider are skipped when its SDK is not installed.

The Azure integration tests are skipped unless a connection string is
provided. To run them against Azurite:

```bash
npm install -g azurite
azurite-blob --inMemoryPersistence --skipApiVersionCheck &

export SENTINELHUB_TEST_AZURE_CONNECTION_STRING="UseDevelopmentStorage=true"
python -m unittest test_azure_provider
```

`--skipApiVersionCheck` is needed when the installed Azure SDK is newer than
the API version Azurite knows about. Each run creates its own container and
removes it afterwards.

## Troubleshooting

| Message                                   | Usual cause                                                                 |
| ----------------------------------------- | --------------------------------------------------------------------------- |
| `No usable AWS credentials found`         | No profile, environment variables or role. Try `aws sts get-caller-identity`. |
| `... failed: Forbidden (403)` on a key that should exist | Missing `s3:ListBucket`: S3 answers 403 instead of 404 for a missing key when the caller cannot list the bucket. |
| `... (ExpiredToken)`                      | Temporary credentials ran out. Sign in again (`aws sso login`) or see [Assuming a role](#assuming-a-role). |
| `... (NoSuchBucket)`                      | Typo in the bucket name, or the profile points at a different account.      |
| Pre-signed URL returns `SignatureDoesNotMatch` or a redirect | The URL was signed for the wrong region, pass `--aws-region`. |
| `No Azure storage account configured`     | None of the `AZURE_STORAGE_*` variables is set.                             |
| `boto3 is required` / `azure-storage-blob is required` | Install the matching requirements file.                        |

## Contributing

Contributions to SentinelHub are welcome and encouraged. To contribute, please:

* Fork the repository
* Create a new branch for your changes
* Make your changes and commit them
* Run `python -m unittest` and add tests for new behaviour
* Submit a pull request for review

A new storage backend is a subclass of `providers.base.StorageProvider`
plus an entry in `providers.get_provider` and `providers.SCHEMES`.

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.
