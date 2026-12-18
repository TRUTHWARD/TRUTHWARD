# SPDX-License-Identifier: Apache-2.0
from io import BytesIO
from unittest.mock import patch

import pytest
from agentic_qa.infra.artifact_storage import (
    ConfiguredArtifactStorageAdapter,
    LocalArtifactStorageAdapter,
)
from agentic_qa.infra.s3_artifact_storage import (
    S3ArtifactStorageAdapter,
    StorageUnavailableError,
)
from agentic_qa.infra.settings import Settings


class BucketClient:
    def __init__(self):
        self.objects = {}
        self.calls = []
        self.fail = False

    def put_object(self, **kwargs):
        self.calls.append(("put", kwargs["Bucket"], kwargs["Key"]))
        if self.fail:
            raise RuntimeError("private provider response must never escape")
        self.objects[kwargs["Key"]] = kwargs["Body"]

    def get_object(self, **kwargs):
        self.calls.append(("get", kwargs["Bucket"], kwargs["Key"]))
        payload = self.objects[kwargs["Key"]]
        return {"Body": BytesIO(payload), "ContentLength": len(payload)}

    def delete_object(self, **kwargs):
        self.calls.append(("delete", kwargs["Bucket"], kwargs["Key"]))
        self.objects.pop(kwargs["Key"], None)


def storage(**settings):
    client = BucketClient()
    adapter = S3ArtifactStorageAdapter(Settings(_env_file=None, S3_BUCKET="qa-private", **settings), client=client)
    return adapter, client


def test_roundtrip_delete_and_content_addressed_reference():
    adapter, client = storage()
    result = adapter.write_artifact(namespace="evidence", artifact_id="case-1", filename="image.png", payload=b"safe payload")
    assert result["adapter"] == "s3" and result["byteSize"] == 12
    assert result["storageRef"].startswith("s3://qa-private/truthward/artifacts/evidence/case-1/")
    assert adapter.read_artifact(result["storageRef"]) == b"safe payload"
    adapter.delete_artifact(result["storageRef"])
    assert not client.objects
    assert [item[0] for item in client.calls] == ["put", "get", "delete"]


@pytest.mark.parametrize("reference", [
    "s3://other-bucket/truthward/artifacts/a/b/" + "a" * 64 + ".txt",
    "s3://qa-private/other-prefix/artifacts/a/b/" + "a" * 64 + ".txt",
    "s3://qa-private/truthward/artifacts/../b/" + "a" * 64 + ".txt",
    "s3://qa-private/truthward/artifacts/%2e%2e/b/" + "a" * 64 + ".txt",
    "s3://qa-private/truthward/artifacts/a/b/invalid.txt",
    "s3://qa-private/truthward/artifacts/a/b/" + "a" * 64 + ".txt?token=fixture",
])
def test_unsafe_reference_is_rejected_before_provider_call(reference):
    adapter, client = storage()
    with pytest.raises(ValueError):
        adapter.read_artifact(reference)
    with pytest.raises(ValueError):
        adapter.delete_artifact(reference)
    assert not client.calls


def test_corrupt_content_fails_closed():
    adapter, client = storage()
    ref = adapter.write_artifact(namespace="a", artifact_id="b", filename="data.txt", payload=b"original")["storageRef"]
    key = client.calls[0][2]
    client.objects[key] = b"tampered"
    with pytest.raises(StorageUnavailableError, match="S3_OBJECT_INTEGRITY_FAILED"):
        adapter.read_artifact(ref)


def test_size_limits_apply_before_upload_and_while_reading():
    adapter, client = storage(S3_MAX_OBJECT_BYTES=3)
    with pytest.raises(ValueError, match="S3_OBJECT_SIZE_LIMIT"):
        adapter.write_artifact(namespace="a", artifact_id="b", filename="x", payload=b"long")
    assert not client.calls
    ref = adapter.write_artifact(namespace="a", artifact_id="b", filename="x", payload=b"abc")["storageRef"]
    client.objects[client.calls[0][2]] = b"long"
    with pytest.raises(StorageUnavailableError, match="S3_OBJECT_SIZE_LIMIT"):
        adapter.read_artifact(ref)


def test_provider_errors_do_not_expose_response():
    adapter, client = storage()
    client.fail = True
    with pytest.raises(StorageUnavailableError) as error:
        adapter.write_artifact(namespace="a", artifact_id="b", filename="x", payload=b"abc")
    assert str(error.value) == "S3_WRITE_UNAVAILABLE"
    assert error.value.__suppress_context__


@pytest.mark.parametrize("endpoint", ["http://cloud.example", "https://user:password@cloud.example", "https://cloud.example/?token=fixture"])
def test_insecure_endpoint_is_rejected_without_credentials_or_network(endpoint):
    adapter = S3ArtifactStorageAdapter(Settings(_env_file=None, S3_BUCKET="qa-private", S3_ENDPOINT_URL=endpoint))
    with pytest.raises(ValueError, match="HTTPS origin"):
        adapter.write_artifact(namespace="a", artifact_id="b", filename="x", payload=b"abc")


def test_local_default_and_old_local_references_work_when_cloud_writes_selected(tmp_path):
    settings = Settings(_env_file=None, ARTIFACT_STORAGE_DIR=str(tmp_path), ARTIFACT_STORAGE_ADAPTER="s3")
    local = LocalArtifactStorageAdapter(tmp_path)
    ref = local.write_artifact(namespace="a", artifact_id="b", filename="x", payload=b"local")["storageRef"]
    with patch("agentic_qa.infra.artifact_storage.get_settings", return_value=settings):
        configured = ConfiguredArtifactStorageAdapter()
        assert configured.adapter_name == "s3"
        assert configured.read_artifact(ref) == b"local"
        configured.delete_artifact(ref)
    assert not list(tmp_path.rglob("*.x"))


def test_local_default_needs_no_cloud_configuration_or_optional_sdk(tmp_path):
    settings = Settings(_env_file=None, ARTIFACT_STORAGE_DIR=str(tmp_path))
    with patch("agentic_qa.infra.artifact_storage.get_settings", return_value=settings), patch(
        "agentic_qa.infra.s3_artifact_storage.importlib.import_module", side_effect=AssertionError("unexpected SDK import")
    ):
        configured = ConfiguredArtifactStorageAdapter()
        assert configured.adapter_name == "local"
        result = configured.write_artifact(namespace="a", artifact_id="b", filename="x", payload=b"local")
        assert configured.read_artifact(result["storageRef"]) == b"local"
        configured.delete_artifact(result["storageRef"])
