# SPDX-License-Identifier: Apache-2.0
from types import MappingProxyType

import pytest
from agentic_qa.services.common import require_json_array, require_json_object


def test_frozen_json_containers_are_copied_without_mutation() -> None:
    original = MappingProxyType({"id": "evidence-1"})
    projected = require_json_object(original)
    projected["id"] = "evidence-2"
    assert original["id"] == "evidence-1"
    assert require_json_array(("evidence-1",)) == ["evidence-1"]


@pytest.mark.parametrize("value", ["abc", [("id", "evidence-1")], {1: "invalid-key"}, None])
def test_non_object_payload_cannot_be_reinterpreted_as_policy(value: object) -> None:
    with pytest.raises(ValueError, match="expected a JSON object"):
        require_json_object(value)


@pytest.mark.parametrize("value", ["abc", {"id": "evidence-1"}, {"evidence-1"}, None])
def test_non_array_payload_cannot_be_reinterpreted_as_evidence(value: object) -> None:
    with pytest.raises(ValueError, match="expected a JSON array"):
        require_json_array(value)
