# 🛡️ SentinelHub

![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white)
![AWS S3](https://img.shields.io/badge/AWS-S3-569A31?logo=amazons3&logoColor=white)
![AWS Lambda](https://img.shields.io/badge/AWS-Lambda-FF9900?logo=awslambda&logoColor=white)
![Amazon EC2](https://img.shields.io/badge/Amazon-EC2-FF9900?logo=amazonec2&logoColor=white)
![AWS SNS](https://img.shields.io/badge/AWS-SNS-FF4F8B?logo=amazonaws&logoColor=white)
![AWS KMS](https://img.shields.io/badge/AWS-KMS-DD344C?logo=amazonaws&logoColor=white)
![Azure Blob Storage](https://img.shields.io/badge/Azure-Blob%20Storage-0078D4?logo=microsoftazure&logoColor=white)
![Wazuh](https://img.shields.io/badge/Wazuh-4.x-00A9E0?logo=wazuh&logoColor=white)
![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)

**SentinelHub** is a small Python tool for delivering data between the local filesystem and cloud object storage. It can be used from the command line, imported as a library, or deployed as an AWS Lambda function that forwards objects as soon as they arrive in a bucket.

It can also respond to [Wazuh](https://wazuh.com/) alerts: send a notification, keep a copy of the alert, and isolate or stop the affected EC2 instance when a finding crosses a threshold you choose. See [Wazuh alert response](#-wazuh-alert-response).

---

## 📋 Table of Contents

- [📌 Project status](#-project-status)
- [🧩 Provider support](#-provider-support)
- [📦 Requirements](#-requirements)
- [⚙️ Installation](#️-installation)
- [🚀 Quick start](#-quick-start)
- [💻 Usage](#-usage)
- [☁️ AWS](#️-aws)
- [🟦 Azure Blob Storage](#-azure-blob-storage)
- [🛡️ Wazuh alert response](#️-wazuh-alert-response)
- [🐍 Using it from Python](#-using-it-from-python)
- [🗂️ Project layout](#️-project-layout)
- [🧪 Testing](#-testing)
- [🛠️ Troubleshooting](#️-troubleshooting)
- [🤝 Contributing](#-contributing)
- [📄 License](#-license)

---

## 📌 Project status

This repository began as a fork of `nancodero/SentinelHub`. The original repository and its owner's GitHub account are no longer available (as of December 2026), so this copy is now maintained independently by [LuiyTheNinja](https://github.com/LuiyTheNinja).

- 🏗️ The original project was an empty skeleton. The storage providers, the command line, the Lambda handler and the Wazuh alert response were added in the initial fork, I assumably now own the project. 
- 🌱 Development continues here. Issues and pull requests are welcome in this repository.
- ♻️ Parts of the code, in particular the storage providers and the Wazuh response engine, will be reused in upcoming projects.
- 📄 The original MIT license and copyright notice are kept, see [LICENSE](LICENSE).

---

## 🧩 Provider support

| Capability | ☁️ Amazon S3 | 🟦 Azure Blob Storage |
| --- | :---: | :---: |
| Credential check | ✅ yes | ✅ yes |
| List buckets / containers | ✅ yes | ✅ yes |
| List objects | ✅ yes | ✅ yes |
| Upload and download | ✅ yes | ✅ yes |
| Recursive copy | ✅ yes | ✅ yes |
| Multipart transfers for big files | ✅ yes | ⚙️ handled by SDK |
| Server-side copy | ✅ yes | ❌ no |
| Encryption and storage class/tier | ✅ yes | ❌ no |
| Pre-signed URLs / SAS | ✅ yes | ❌ no |
| Assume role / profiles | ✅ yes | ➖ n/a |
| Custom endpoint (LocalStack, MinIO) | ✅ yes | 🧪 Azurite only |
| Event-driven delivery | ⚡ Lambda | ❌ no |
| Delete (library only) | ✅ yes | ❌ no |
| Wazuh: archive alerts | ✅ yes | ✅ yes |
| Wazuh: notify, isolate, stop | ✅ yes | ❌ no |

AWS is the main target. Azure support is limited on purpose and should be treated as experimental, see [Azure Blob Storage](#-azure-blob-storage).

---

## 📦 Requirements

- 🐍 Python 3.9+ (3.10 or newer recommended, current `boto3` releases no longer support 3.9)
- ☁️ `boto3` for AWS
- 🟦 `azure-storage-blob` and `azure-identity` for Azure (optional)

The SDKs are imported only when a provider is used, so an S3-only setup does not need the Azure packages and the other way round.

---

## ⚙️ Installation

```bash
git clone [https://github.com/LuiyTheNinja/SentinelHub.git](https://github.com/LuiyTheNinja/SentinelHub.git)
cd SentinelHub

python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

pip install -r requirements.txt          # AWS
pip install -r requirements-azure.txt    # optional, Azure
```

---

## 🚀 Quick start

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

---

## 💻 Usage

```text
python sentinelhub.py [-v] [AWS options] COMMAND ...
```

| Command | What it does |
| --- | --- |
| `check {aws,azure}` | Verify credentials and print the identity/account |
| `ls LOCATION` | List objects below a prefix; `ls s3://` lists buckets |
| `cp [-r] [--dry-run] SRC DST` | Copy a file/object, or a whole directory/prefix with `-r` |
| `presign LOCATION` | Print a pre-signed URL (S3 only) |
| `wazuh {evaluate,process,restore}` | Respond to Wazuh alerts, see [below](#️-wazuh-alert-response) |

A location is a local path or one of:

| Form | Service |
| --- | --- |
| `s3://bucket/key` | ☁️ Amazon S3 |
| `az://container/blob` | 🟦 Azure Blob Storage (`azure://` is an alias) |

### 📝 Notes on `cp`

- ☁️ At least one side has to be a cloud location.
- 📁 A destination that ends with `/` (or is an existing local directory) keeps the source file name, like `cp` and `aws s3 cp` do.
- 📂 With `-r` the source is treated as a folder: `s3://bucket/data` copies what is under `data/` and does not match `database/`.
- 🔄 S3 to S3 copies happen inside AWS. Anything else that goes cloud to cloud (for example S3 to Azure) is downloaded to a temporary file first.
- ✍️ Existing objects and files are overwritten.
- 🧪 `--dry-run` prints what would be copied and changes nothing.
- 🛑 Object keys that would end up outside the destination directory (`../../something`) are refused.

The exit code is 0 on success and 1 when something failed. Add `-v` for debug logging and tracebacks.

---

## ☁️ AWS

### 🔑 Credentials and region

Nothing AWS specific is stored by SentinelHub. Credentials are resolved by boto3 in its normal order: `--aws-profile` / `AWS_PROFILE`, the `AWS_ACCESS_KEY_ID` family of environment variables, `~/.aws/credentials` and `~/.aws/config`, and finally the role attached to the EC2 instance, ECS task or Lambda function.

```bash
python sentinelhub.py --aws-profile analytics --aws-region eu-west-1 check aws
```

```text
provider   aws
account    123456789012
arn        arn:aws:iam::123456789012:user/data-delivery
region     eu-west-1
```

| Option | Purpose |
| --- | --- |
| `--aws-profile NAME` | Named profile from `~/.aws/config` |
| `--aws-region REGION` | Region for the clients |
| `--aws-endpoint-url URL` | S3 compatible endpoint (LocalStack, MinIO) |
| `--aws-role-arn ARN` | Assume this role before doing anything |
| `--aws-external-id ID` | External id for the role, if its trust policy has one |
| `--sse {AES256,aws:kms}` | Server-side encryption for uploaded objects |
| `--kms-key-id KEY` | KMS key id, ARN or alias; implies `--sse aws:kms` |
| `--storage-class CLASS` | Storage class for uploaded objects |

The options go before the command.

### 🎭 Assuming a role

```bash
python sentinelhub.py \
    --aws-role-arn arn:aws:iam::210987654321:role/partner-delivery \
    --aws-external-id 7f3c \
    cp -r ./exports s3://partner-bucket/incoming/
```

The role credentials are requested once and are not renewed, so they stop working when the role session ends (one hour by default). For anything that runs longer, put `role_arn` and `source_profile` in a profile in `~/.aws/config` and use `--aws-profile`; botocore then renews them itself.

### 🔐 Encryption and storage class

```bash
# SSE-S3
python sentinelhub.py --sse AES256 cp backup.tar s3://my-bucket/backups/

# SSE-KMS with a customer managed key, straight into infrequent access
python sentinelhub.py --kms-key-id alias/data-delivery --storage-class STANDARD_IA \
    cp -r ./archive s3://my-bucket/archive/
```

These settings apply to uploads and to S3 to S3 copies. With SSE-KMS the caller also needs `kms:GenerateDataKey` on the key (and `kms:Decrypt` to read the objects back).

### 🔗 Pre-signed URLs

```bash
python sentinelhub.py presign s3://my-bucket/reports/q4.pdf --expires-in 900
python sentinelhub.py presign s3://my-bucket/uploads/in.zip --method PUT
```

URLs are signed with SigV4 and can be valid for up to seven days (604800 seconds). Two things to keep in mind:

- 🌍 The region is part of the signature. If the bucket is not in your default region, pass `--aws-region`.
- ⏳ A URL signed with temporary credentials (assumed role, SSO, instance role) dies with those credentials, whatever `--expires-in` says.

### 📦 Large files

Files above 64 MB are uploaded and downloaded in parallel parts by the boto3 transfer manager. Failed API calls get up to five attempts. Both can be changed when using the provider from Python (`multipart_threshold_mb`, `max_concurrency`, `max_attempts`).

### 🧪 S3 compatible endpoints

```bash
python sentinelhub.py --aws-endpoint-url http://localhost:4566 ls s3://
```

`check aws` normally calls STS. With a custom endpoint it lists the buckets instead, because most S3 compatible services have no STS.

### 🛡️ IAM permissions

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

`ls s3://` additionally needs `s3:ListAllMyBuckets`. Read-only use can drop `s3:PutObject` and `s3:AbortMultipartUpload`.

### ⚡ Event-driven delivery with Lambda

`aws_lambda.py` forwards every object that is created in a bucket to another location.

1. Package `sentinelhub.py`, `aws_lambda.py` and the `providers/` directory (boto3 is already part of the Python Lambda runtime).
2. Set the handler to `aws_lambda.handler`.
3. Set the environment variable `SENTINELHUB_DESTINATION`, for example `s3://archive-bucket/incoming/`. The object key is appended to it.
4. Add an S3 trigger for `s3:ObjectCreated:*` on the source bucket.
5. Give the function role `s3:GetObject` on the source and `s3:PutObject` on the destination.

Records that are not object-created events are ignored. If the destination is inside the bucket and prefix that triggers the function, the handler skips those objects so it cannot invoke itself in a loop. Errors are raised so that Lambda retries the event.

---

## 🟦 Azure Blob Storage

**Status: limited.** The provider covers listing, existence checks, upload and download of block blobs. It has been tested against the [Azurite](https://github.com/Azure/Azurite) emulator with a connection string; signing in through `DefaultAzureCredential` is wired up but has not been run against a live storage account yet.

### 🔐 Authentication

The first one that is configured is used:

1. `AZURE_STORAGE_CONNECTION_STRING`
2. `AZURE_STORAGE_ACCOUNT_URL` (for example `https://myaccount.blob.core.windows.net`) or just `AZURE_STORAGE_ACCOUNT` with the account name. In this case the identity comes from `DefaultAzureCredential`: `az login`, a service principal in the environment, or a managed identity. The identity needs the *Storage Blob Data Contributor* role (or *Storage Blob Data Reader* for read-only use).

```bash
export AZURE_STORAGE_ACCOUNT=myaccount     # PowerShell: $env:AZURE_STORAGE_ACCOUNT = "myaccount"
az login

python sentinelhub.py check azure
python sentinelhub.py cp -r ./exports az://landing/exports/
python sentinelhub.py ls az://landing/exports/
python sentinelhub.py cp az://landing/exports/a.csv ./a.csv
```

### 🚧 Not supported yet

- SAS tokens and pre-signed style URLs
- Server-side copy between containers or accounts
- Access tiers, customer managed encryption scopes, blob metadata and tags
- Deleting blobs
- Data Lake Storage Gen2 (`abfs://`) and append/page blobs
- Command line options for Azure; configuration is by environment variable only

Copies between S3 and Azure work, but go through a temporary file on the machine that runs the command.

---

## 🛡️ Wazuh alert response

SentinelHub can sit behind a [Wazuh](https://wazuh.com/) manager and act on its alerts. Wazuh does the detection, including matching installed packages against known CVEs; SentinelHub decides what an alert is worth and carries out the response in the cloud:

```text
Wazuh manager --alert--> custom-sentinelhub --> policy --> notify   (📡 SNS)
                                                           archive  (☁️ S3 / 🟦 Azure Blob)
                                                           isolate  (🖥️ EC2 security groups)
                                                           stop     (🖥️ EC2)
```

How severe an alert is comes from two numbers:

- 🎯 the **CVSS base score** (0 to 10) for vulnerability alerts. It is read from `data.vulnerability.score.base` (Wazuh 4.8 and later) or `data.vulnerability.cvss` (older versions).
- 📊 the **Wazuh rule level** (0 to 15) for every alert.

### 📄 Policy file

Thresholds and actions live in a JSON file. Start from [`wazuh-policy.example.json`](wazuh-policy.example.json):

```json
{
  "dry_run": true,
  "aws": {
    "region": "us-east-1",
    "sns_topic_arn": "arn:aws:sns:us-east-1:123456789012:security-alerts"
  },
  "archive": ["s3://my-security-bucket/wazuh-alerts/"],
  "rules": [
    {"name": "record-high-cves",       "min_cvss": 7.0,  "actions": ["archive"]},
    {"name": "alert-on-critical-cves", "min_cvss": 9.0,  "actions": ["archive", "notify"]},
    {"name": "contain-cvss-10",        "min_cvss": 10.0, "actions": ["archive", "notify", "isolate"]},
    {"name": "alert-on-severe-events", "min_level": 12,  "actions": ["archive", "notify"]}
  ]
}
```

A rule matches when all of its conditions hold. The actions of every matching rule are combined, so with the file above a CVSS 9.8 finding is archived and announced, and a CVSS 10 finding is also isolated.

| Rule setting | Meaning |
| --- | --- |
| `name` | Shown in reports and notifications |
| `min_cvss` | Matches vulnerability alerts with this CVSS score or higher |
| `min_level` | Matches alerts with this Wazuh rule level or higher |
| `groups` | Matches alerts whose rule is in at least one of these Wazuh groups |
| `actions` | Any of `notify`, `archive`, `isolate`, `stop` |

| Action | What happens |
| --- | --- |
| `notify` | A JSON summary is published to the SNS topic |
| `archive` | The full alert is written to every `archive` location (`s3://` or `az://`) |
| `isolate` | All security groups of the instance are replaced by an empty quarantine group, which blocks traffic in both directions |
| `stop` | The instance is stopped (not terminated) |

Remediation runs first (`isolate`, then `stop`), followed by `archive` and `notify`, so the notification says how the remediation went. A failed action does not hold up the others.

| Top level setting | Default | Meaning |
| --- | --- | --- |
| `dry_run` | `true` | Report `isolate`/`stop` instead of doing them |
| `archive` | none | Location or list of locations for alert copies |
| `aws.region`, `aws.profile` | boto3 defaults | Where the instances are, and which credentials |
| `aws.sns_topic_arn` | none | Topic for `notify` |
| `aws.quarantine_security_group` | `sentinelhub-quarantine` | Group id, or a name that is created per VPC |
| `aws.instance_id_label` | `aws.instance-id` | Agent label that holds the instance id |
| `aws.resolve_by_private_ip` | `false` | Fall back to looking up the agent IP in EC2 |
| `aws.protected_tag` | `sentinelhub:protected` | Instances with this tag are never touched |

The file is checked strictly. Unknown settings, unknown actions and rules without a condition are rejected rather than ignored, because a typo in a threshold should not silently turn into "isolate everything".

### 🧯 Safety nets

Stopping or cutting off a server is a drastic response, so:

- 🧪 **Dry run is the default.** Until `"dry_run": false` is set, `isolate` and `stop` are only reported. The instance is still looked up, so a dry run shows the same skips and lookup failures the real run would. Notifications are sent as usual, marked `[dry run]`, which makes it possible to watch what a threshold would have done before trusting it.
- 🔒 **Protected instances.** Anything tagged `sentinelhub:protected` is left alone, whatever the score.
- ✅ **Resolved findings are ignored.** Wazuh also raises an alert when a vulnerability disappears (status `Solved`); those never match a `min_cvss` rule.
- 🎯 **No guessing.** If the instance behind an agent cannot be identified, the remediation is reported as failed and nothing is changed.
- ♻️ **Isolation is reversible.** The original security groups are stored in a tag on each network interface and a person puts them back with one command once the problem is dealt with:

  ```bash
  python sentinelhub.py wazuh restore i-0123456789abcdef0 --policy policy.json
  ```

  An isolated instance carries the tag `sentinelhub:quarantined` with the time and the CVE or rule that caused it. Later alerts for the same instance leave it as it is. `restore` only puts the security groups back; an instance that was stopped has to be started by hand.

Two things isolation does not do:

- 🔌 Security groups are stateful. A connection that was already open and is being tracked can keep flowing for a while after the swap (see [connection tracking](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/security-group-connection-tracking.html) in the EC2 documentation). Combine `isolate` with `stop` when that is not acceptable, or block the subnet with a network ACL.
- 🔁 An Auto Scaling group will see a stopped instance as unhealthy and replace it. Put such instances in standby or mark them protected if that is not what you want.

### 🧭 Matching agents to instances

SentinelHub needs to know which EC2 instance a Wazuh agent runs on. In order of preference:

1. An agent label. Add it to the agent's `ossec.conf`:

   ```xml
   <labels>
     <label key="aws.instance-id">i-0123456789abcdef0</label>
   </labels>
   ```

2. An agent that is named after its instance id.
3. The agent's private IP address, only with `"resolve_by_private_ip": true` and only if exactly one instance in the region has that address. This is off by default because private ranges repeat across VPCs.

### 🧪 Trying it out

```bash
# What would the policy do with this alert? Touches nothing.
python sentinelhub.py wazuh evaluate alert.json --policy policy.json

# Apply the policy. Prints a JSON report, exit code 1 if an action failed.
python sentinelhub.py wazuh process alert.json --policy policy.json
```

`alert.json` is one alert as Wazuh writes it to `/var/ossec/logs/alerts/alerts.json` (one JSON object per line). The policy path can also come from the `SENTINELHUB_WAZUH_POLICY` variable.

### 🔗 Connecting it to the Wazuh manager

On the Wazuh manager:

1. Put SentinelHub in `/opt/sentinelhub` and install `requirements.txt` for the `python3` that the `wazuh` user runs.
2. Copy your policy to `/var/ossec/etc/sentinelhub-policy.json`.
3. Install the integration script:

   ```bash
   cp integrations/custom-sentinelhub /var/ossec/integrations/
   chmod 750 /var/ossec/integrations/custom-sentinelhub
   chown root:wazuh /var/ossec/integrations/custom-sentinelhub
   ```

4. Add this to `/var/ossec/etc/ossec.conf` inside `<ossec_config>` and restart the manager. `<level>` keeps low level noise away from the script; the policy decides what happens with the rest.

   ```xml
   <integration>
     <name>custom-sentinelhub</name>
     <level>7</level>
     <alert_format>json</alert_format>
   </integration>
   ```

The script runs as the `wazuh` user, which therefore needs AWS credentials. On EC2 an instance role is the simplest way. Other paths than the two above can be set at the top of the script. Problems show up in `/var/ossec/logs/ossec.log` (search for `wazuh-integratord`).

### 🛡️ IAM permissions for the response

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "sns:Publish",
      "Resource": "arn:aws:sns:us-east-1:123456789012:security-alerts"
    },
    {
      "Effect": "Allow",
      "Action": "s3:PutObject",
      "Resource": "arn:aws:s3:::my-security-bucket/wazuh-alerts/*"
    },
    {
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeInstances",
        "ec2:DescribeNetworkInterfaces",
        "ec2:DescribeSecurityGroups",
        "ec2:CreateSecurityGroup",
        "ec2:RevokeSecurityGroupEgress",
        "ec2:ModifyNetworkInterfaceAttribute",
        "ec2:CreateTags",
        "ec2:DeleteTags",
        "ec2:StopInstances"
      ],
      "Resource": "*"
    }
  ]
}
```

Leave out what the policy file does not use: without `isolate` and `stop` none of the EC2 statement is needed, and a dry run only needs `ec2:DescribeInstances` from it. `ec2:CreateSecurityGroup` and `ec2:RevokeSecurityGroupEgress` are only used to create the quarantine group the first time; create it yourself (no inbound and no outbound rules) and pass its id to drop them.

### 🧭 Status

- 🧪 Written against the alert format of Wazuh 4.x. The tests use sample alerts and moto's emulation of EC2, SNS and S3. It has not been run under a live Wazuh manager or against a real AWS account yet, so keep `dry_run` on until you have watched it handle your own alerts.
- ☁️ Remediation is AWS only. For Azure the only supported piece is `archive` to an `az://` location.
- 🔢 One alert is handled per invocation. There is no de-duplication of notifications; use `<level>` in the integration block and the policy thresholds to control the volume.

---

## 🐍 Using it from Python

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

Provider failures are raised as subclasses of `providers.ProviderError`: `AuthenticationError`, `AccessDeniedError`, `ObjectNotFoundError`, `UnsupportedOperationError` and `MissingDependencyError`.

---

## 🗂️ Project layout

```text
sentinelhub.py           command line entry point and the SentinelHub class
aws_lambda.py            Lambda handler for S3 event notifications
providers/
    __init__.py          location parsing and provider lookup
    base.py              provider interface, shared types and errors
    aws.py               Amazon S3
    azure.py             Azure Blob Storage
wazuh_response/
    alert.py             parsing of Wazuh alerts
    policy.py            policy file: validation and rule matching
    aws.py               SNS notifications, EC2 isolate/stop/restore
    engine.py            applies a policy to an alert
    cli.py               the "wazuh" commands
integrations/
    custom-sentinelhub   script the Wazuh manager calls for each alert
wazuh-policy.example.json
test_*.py                one test file per module, see Testing
```

---

## 🧪 Testing

```bash
pip install -r requirements-dev.txt
python -m unittest
```

No cloud account is needed. The AWS tests run against [moto](https://github.com/getmoto/moto), which emulates S3, STS, EC2 and SNS in memory, and they set fake credentials so a real account is never touched. Tests for a provider are skipped when its SDK is not installed.

| Test file | Covers |
| --- | --- |
| `test_sentinelhub.py` | `sentinelhub.py`: copy logic and the command line (no SDK needed) |
| `test_providers.py` | `providers/__init__.py`, `providers/base.py` (no SDK needed) |
| `test_aws_provider.py` | `providers/aws.py` and the S3 commands |
| `test_aws_lambda.py` | `aws_lambda.py` |
| `test_azure_provider.py` | `providers/azure.py` |
| `test_wazuh_response.py` | `wazuh_response/` and `wazuh-policy.example.json` |
| `test_wazuh_integration.py` | `integrations/custom-sentinelhub` |

A single file can be run on its own, for example `python -m unittest test_aws_provider`.

The Azure integration tests are skipped unless a connection string is provided. To run them against Azurite:

```bash
npm install -g azurite
azurite-blob --inMemoryPersistence --skipApiVersionCheck &

export SENTINELHUB_TEST_AZURE_CONNECTION_STRING="UseDevelopmentStorage=true"
python -m unittest test_azure_provider
```

`--skipApiVersionCheck` is needed when the installed Azure SDK is newer than the API version Azurite knows about. Each run creates its own container and removes it afterwards.

---

## 🛠️ Troubleshooting

| Message | Usual cause |
| --- | --- |
| `No usable AWS credentials found` | No profile, environment variables or role. Try `aws sts get-caller-identity`. |
| `... failed: Forbidden (403)` on a key that should exist | Missing `s3:ListBucket`: S3 answers 403 instead of 404 for a missing key when the caller cannot list the bucket. |
| `... (ExpiredToken)` | Temporary credentials ran out. Sign in again (`aws sso login`) or see [Assuming a role](#-assuming-a-role). |
| `... (NoSuchBucket)` | Typo in the bucket name, or the profile points at a different account. |
| Pre-signed URL returns `SignatureDoesNotMatch` or a redirect | The URL was signed for the wrong region, pass `--aws-region`. |
| `No Azure storage account configured` | None of the `AZURE_STORAGE_*` variables is set. |
| `could not tell which EC2 instance agent ... runs on` | The agent has no `aws.instance-id` label, see [Matching agents to instances](#-matching-agents-to-instances). |
| `security group ... has rules, refusing to use it for isolation` | The quarantine group must have no inbound and no outbound rules. |
| `boto3 is required` / `azure-storage-blob is required` | Install the matching requirements file. |

---

## 🤝 Contributing

Contributions to SentinelHub are welcome and encouraged. To contribute, please:

- 🍴 Fork the repository
- 🌿 Create a new branch for your changes
- 💻 Make your changes and commit them
- 🧪 Run `python -m unittest` and add tests for new behaviour
- 📬 Submit a pull request for review

A new storage backend is a subclass of `providers.base.StorageProvider` plus an entry in `providers.get_provider` and `providers.SCHEMES`.

---

## 👥 Contributors & Maintainers

This section recognizes the primary maintainer and individuals who have made **significant contributions** to the architecture, core features, and ongoing maintenance of this project.

| Contributor | Role | Focus Areas |
| :--- | :--- | :--- |
| **[James Cooper](https://github.com/LuiyTheNinja)** (`@LuiyTheNinja`) | ![Primary Owner](https://img.shields.io/badge/Primary_Repo_Owner-1f425f?style=flat-square) | Architecture, Core Development, Maintenance |

| *Open Slot* | ![Main Contributor](https://img.shields.io/badge/Main_Contributor-2ea44f?style=flat-square) | *Reserved for major feature & architectural contributors* |

| *Open Slot* | ![Main Contributor](https://img.shields.io/badge/Main_Contributor-2ea44f?style=flat-square) | *Reserved for major feature & architectural contributors* |

---

### 📜 Project Lineage
This project was originally initialized by `nancodero` as an early scaffold. While I was developing substantial additions to contribute upstream, the original repository and creator's GitHub profile were deleted. This fork now serves as the primary, actively maintained repository where the core architecture and features were built out.

### 🤝 Contributing
Only significant contributions (major features, core refactoring, security patches, or substantial documentation) are listed above. If you would like to contribute, please open an issue or submit a pull request for review. This project will remain completely opensource, while I pursue other primary avenues and projects. 

## 📄 License
This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.
