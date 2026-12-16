"""
This test examines the classification buckets and their access tiers. It
does not call Azure.

Start the test from the root of the repository:

    python -m tests.test_taxonomy_weights

v0.3.0 (CR-17 X1) removes the weights. The file name stays, so that the
history of the old weight tests is easy to find. The tests now check the
tier of each bucket (CR-17 A1): change_access for privilege_escalation,
full_control for resource_control_broad, and other for each other bucket.
"""

from __future__ import annotations

import json
from pathlib import Path

from arri import risk_model
from arri.risk_model import CAPABILITY_BUCKETS, DEFAULT_BUCKET

_TIERS = {"privilege_escalation": "change_access", "resource_control_broad": "full_control"}


def test_every_classification_has_a_tier() -> None:
    for bucket in CAPABILITY_BUCKETS:
        want = _TIERS.get(bucket, "other")
        got = risk_model.access_tier(bucket)
        assert got == want, f"A1: the tier of {bucket} is {got!r}, expected {want!r}"


def test_unknown_is_tier_other() -> None:
    assert risk_model.access_tier(DEFAULT_BUCKET) == "other"


def test_data_buckets_are_split() -> None:
    # The old data_access classification is now data_read and data_write.
    assert "data_access" not in CAPABILITY_BUCKETS
    assert "data_read" in CAPABILITY_BUCKETS and "data_write" in CAPABILITY_BUCKETS


def test_security_visibility_is_removed() -> None:
    root = Path(__file__).resolve().parent.parent
    assert "security_visibility" not in CAPABILITY_BUCKETS
    taxonomy = json.loads((root / "src" / "arri" / "config" / "role_taxonomy.json").read_text(encoding="utf-8"))
    assert "security_visibility" not in json.dumps(taxonomy), "config/role_taxonomy.json still names security_visibility"


if __name__ == "__main__":
    test_every_classification_has_a_tier()
    test_unknown_is_tier_other()
    test_data_buckets_are_split()
    test_security_visibility_is_removed()
    print("ok - taxonomy tier assertions passed")
