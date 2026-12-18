# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import hashlib
import importlib
import re
from typing import Protocol, runtime_checkable
from urllib.parse import urlsplit

from agentic_qa.infra.artifact_storage import (
    ArtifactStorageAdapter,
    ArtifactWriteResult,
    _safe_component,
    _safe_filename,
)
from agentic_qa.infra.credentials import CredentialResolver
from agentic_qa.infra.settings import Settings, get_settings


class StorageUnavailableError(RuntimeError):
    """A provider failure with no credentials, endpoint or raw response attached."""


class S3Client(Protocol):
    def put_object(self, *, Bucket: str, Key: str, Body: bytes, ContentType: str) -> object: ...
    def get_object(self, *, Bucket: str, Key: str) -> dict[str, object]: ...
    def delete_object(self, *, Bucket: str, Key: str) -> object: ...


@runtime_checkable
class ObjectBody(Protocol):
    def read(self, amount: int = ...) -> bytes: ...
    def close(self) -> None: ...


class S3ArtifactStorageAdapter(ArtifactStorageAdapter):
    """Private, content-addressed S3 objects; Service still owns authorization."""

    adapter_name = "s3"

    def __init__(self, settings: Settings | None = None, *, client: S3Client | None = None) -> None:
        self.settings = settings or get_settings()
        self.bucket = self.settings.s3_bucket
        self.prefix = self.settings.s3_prefix
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", self.bucket):
            raise ValueError("S3_BUCKET must be a configured bucket name")
        if not self.prefix or any(not re.fullmatch(r"[A-Za-z0-9_-]+", part) for part in self.prefix.split("/")):
            raise ValueError("S3_PREFIX must contain safe nonempty path components")
        self.key_prefix = f"{self.prefix}/artifacts/"
        self.scheme = f"s3://{self.bucket}/{self.key_prefix}"
        self._client = client

    def _provider(self) -> S3Client:
        if self._client is not None:
            return self._client
        endpoint = self.settings.s3_endpoint_url
        if endpoint:
            parsed = urlsplit(endpoint)
            local_test = self.settings.app_env == "test" and parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "localhost", "::1"}
            if (
                (parsed.scheme != "https" and not local_test) or not parsed.hostname
                or parsed.username or parsed.password or parsed.query or parsed.fragment
                or parsed.path not in {"", "/"}
            ):
                raise ValueError("S3_ENDPOINT_URL requires a credential-free HTTPS origin")
        resolver = CredentialResolver()

        def resolve(ref: str) -> str:
            validated = resolver.validate_reference(ref, field_name="S3 credential")
            if validated.scheme != "env":
                raise ValueError("S3 credentials require runtime env references")
            credentials = resolver.runtime_credentials_for_binding({"credentialRef": ref}, prefer_credential=True)
            if not credentials.get("token"):
                raise StorageUnavailableError("S3_CREDENTIAL_UNAVAILABLE")
            return str(credentials["token"])

        access_key = resolve(self.settings.s3_access_key_ref)
        secret_key = resolve(self.settings.s3_secret_key_ref)
        session_token = resolve(self.settings.s3_session_token_ref) if self.settings.s3_session_token_ref else None
        try:
            boto3 = importlib.import_module("boto3")
            config = importlib.import_module("botocore.config").Config(
                signature_version="s3v4", connect_timeout=5, read_timeout=15,
                retries={"total_max_attempts": 1}, s3={"addressing_style": "path"},
            )
            self._client = boto3.client(
                "s3", endpoint_url=endpoint or None, region_name=self.settings.s3_region,
                aws_access_key_id=access_key, aws_secret_access_key=secret_key,
                aws_session_token=session_token, config=config,
            )
        except ImportError:
            raise StorageUnavailableError("S3_OPTIONAL_DEPENDENCY_UNAVAILABLE") from None
        except Exception:
            raise StorageUnavailableError("S3_CLIENT_UNAVAILABLE") from None
        return self._client

    def write_artifact(self, *, namespace: str, artifact_id: str, filename: str, payload: bytes) -> ArtifactWriteResult:
        if len(payload) > self.settings.s3_max_object_bytes:
            raise ValueError("S3_OBJECT_SIZE_LIMIT")
        digest = hashlib.sha256(payload).hexdigest()
        key = f"{self.key_prefix}{_safe_component(namespace)}/{_safe_component(artifact_id)}/{digest}.{_safe_filename(filename)}"
        provider = self._provider()
        try:
            provider.put_object(Bucket=self.bucket, Key=key, Body=payload, ContentType="application/octet-stream")
        except Exception:
            raise StorageUnavailableError("S3_WRITE_UNAVAILABLE") from None
        return {"storageRef": f"s3://{self.bucket}/{key}", "contentHash": "sha256:" + digest,
                "byteSize": len(payload), "adapter": self.adapter_name}

    def _key(self, storage_ref: str) -> tuple[str, str]:
        if not storage_ref.startswith(self.scheme):
            raise ValueError("S3_STORAGE_REF_OUTSIDE_CONFIGURED_SCOPE")
        relative = storage_ref[len(self.scheme):]
        parts = relative.split("/")
        if len(parts) != 3 or any(not re.fullmatch(r"[\w.-]+", part) or part in {".", ".."} for part in parts):
            raise ValueError("S3_STORAGE_REF_INVALID")
        digest = parts[-1].split(".", 1)[0]
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("S3_STORAGE_REF_HASH_REQUIRED")
        return self.key_prefix + relative, digest

    def read_artifact(self, storage_ref: str) -> bytes:
        key, digest = self._key(storage_ref)
        provider = self._provider()
        body = None
        try:
            response = provider.get_object(Bucket=self.bucket, Key=key)
            body = response.get("Body")
            if not isinstance(body, ObjectBody):
                raise StorageUnavailableError("S3_BODY_UNAVAILABLE")
            size = response.get("ContentLength")
            if not isinstance(size, int) or size < 0 or size > self.settings.s3_max_object_bytes:
                raise StorageUnavailableError("S3_OBJECT_SIZE_LIMIT")
            payload = body.read(self.settings.s3_max_object_bytes + 1)
            if len(payload) != size or hashlib.sha256(payload).hexdigest() != digest:
                raise StorageUnavailableError("S3_OBJECT_INTEGRITY_FAILED")
            return payload
        except StorageUnavailableError:
            raise
        except Exception:
            raise StorageUnavailableError("S3_READ_UNAVAILABLE") from None
        finally:
            if isinstance(body, ObjectBody):
                try:
                    body.close()
                except Exception:
                    pass

    def delete_artifact(self, storage_ref: str) -> None:
        key, _ = self._key(storage_ref)
        provider = self._provider()
        try:
            provider.delete_object(Bucket=self.bucket, Key=key)
        except Exception:
            raise StorageUnavailableError("S3_DELETE_UNAVAILABLE") from None
