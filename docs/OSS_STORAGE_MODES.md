# Community OSS storage modes

Local storage is the default and requires no cloud account. Keep the database
and `ARTIFACT_STORAGE_DIR` on persistent volumes. Back up both at the same
consistent point; a database backup alone does not contain uploaded evidence.
Restore the files and database together before starting API and worker processes.

S3-compatible storage is optional. It uses the existing Artifact Storage boundary
for requirement uploads, exploratory images and other Service-owned artifacts.
It does not add any Community upload type, API permission or managed Replay
Repository route. Project/environment checks remain in the owning Services.

Install the optional hash-locked dependency set with the application's Python:

```text
python -m pip install --require-hashes -r backend/requirements-s3.lock
```

Configure API and worker processes consistently through deployment environment:

```dotenv
ARTIFACT_STORAGE_ADAPTER=s3
S3_BUCKET=your-private-bucket
S3_PREFIX=truthward
S3_REGION=us-east-1
# Leave empty for AWS; set an HTTPS origin for another compatible provider.
S3_ENDPOINT_URL=
S3_ACCESS_KEY_REF=env://S3_ACCESS_KEY_ID
S3_SECRET_KEY_REF=env://S3_SECRET_ACCESS_KEY
# Optional temporary credential token:
S3_SESSION_TOKEN_REF=
```

Put credential values in the deployment secret environment, never in model or
Connector records, source control, evidence or this document. An optional token
can use `S3_SESSION_TOKEN_REF=env://S3_SESSION_TOKEN`. No implicit instance-role or
local AWS credential-file fallback is used. Missing configuration fails closed.
Use a pre-created private bucket and credentials restricted to GetObject,
PutObject and DeleteObject under the configured prefix. Bucket creation, public
ACLs and public download URLs are not implemented. Provider IAM operation mapping
is documented in the [AWS permission reference](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-with-s3-policy-actions.html).

Objects use content-addressed keys. Reads verify size and SHA-256; references to
another bucket/prefix or unsafe paths fail before network access. Provider errors
are replaced by stable codes. SDK connect/read timeouts are bounded and automatic
SDK retries are disabled. HTTPS is required except for loopback protocol tests
under `APP_ENV=test`.

Changing the mode controls new writes. Existing local references remain readable
in cloud mode. Existing S3 references remain readable in local mode while their
original S3 bucket, prefix and credentials remain configured. This does not copy
or migrate files. Keep the old directory/bucket and configuration until all
references are migrated; do not delete them merely because the write mode changes.
Back up cloud objects, their keys and the database together. Vendor versioning,
retention and recovery permissions require a separate deployment check.

`ObjectReplayStorageAdapter` / `REPLAY_REPOSITORY_STORAGE_ADAPTER=object` is a
legacy local-directory profile. It is not a real cloud adapter and does not
establish real-provider acceptance. Community does not compose the managed Replay
Repository. Local unit and loopback SDK results must be reported separately from
real vendor results; no real cloud bucket was supplied for this acceptance.
