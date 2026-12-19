import hashlib

import pytest

from keep.ingestion.native import ENVIRONMENTS, identity, validate_native
from keep.ingestion.schemas import native_schema
from keep.shared.errors import AppError

OPERATOR = "00000000-0000-4000-8000-000000000001"


def v2(**extra):
    return {
        "application": "pay",
        "component": "api",
        "message": "Problem",
        "severity": "critical",
        "status": "firing",
        "site": "dc1",
        "impact": "Checkout fails",
        "runbook_url": "https://example.org/runbook",
        **extra,
    }


# Keys computed with identity() on keep-contracts 8a8dd14, before REV-85 changed it.
# A production alert, sent or left out, must keep exactly these keys.
GOLDEN = {
    "unnamed": ({}, "a06579116d2ce672af6bf0fbc482e521d7b7a5bd9ab207f9baee08cbe9fdb8e5"),
    "named": (
        {"name": "Checkout errors"},
        "a829f09e79de6ccf25c7bd40c99e356a4a0c562e6b476069f058a4cdd37bfb2c",
    ),
    "node_named": (
        {"node_name": "web-1", "name": "Checkout errors"},
        "c9dc58c58303100be8b4d216abeea58b5678730b075578c49efe7ae139b72cb3",
    ),
    "node_unnamed": (
        {"node_name": "web-1"},
        "a1175c6f7738d62b3a2430aee5b5a6761dee02894268e269d37a9863e24def88",
    ),
}


@pytest.mark.parametrize("case", sorted(GOLDEN))
def test_identity_keys_before_environment_are_unchanged(case):
    """Requirements: alert operations 5 (REV-54, REV-85)."""
    extra, key = GOLDEN[case]
    assert identity(v2(**extra), "v2", OPERATOR)[0] == key


@pytest.mark.parametrize("case", sorted(GOLDEN))
def test_production_sent_or_left_out_keeps_the_same_key(case):
    """Requirements: alert operations 5 (REV-85)."""
    extra, key = GOLDEN[case]
    sent = identity(v2(**extra, environment="production"), "v2", OPERATOR)
    assert sent[0] == key
    assert sent == identity(v2(**extra), "v2", OPERATOR)


def test_other_environments_use_format_3_and_make_separate_alerts():
    """Requirements: alert operations 5 (REV-85)."""
    key, digest, material = identity(v2(environment="stage"), "v2", OPERATOR)
    expected = (
        b"alerts:v2:identity:3\n"
        b'[2,"00000000-0000-4000-8000-000000000001","pay","api",null,"critical","dc1",'
        b'"Checkout fails","https://example.org/runbook",null,"stage"]'
    )
    assert material == expected
    assert key == hashlib.sha256(expected).hexdigest()
    assert digest == hashlib.sha256(key.encode()).digest()

    _, _, named = identity(v2(name="Checkout errors", environment="test"), "v2", OPERATOR)
    assert named.endswith(b',"Checkout errors","test"]')
    keys = {identity(v2(environment=value), "v2", OPERATOR)[0] for value in ENVIRONMENTS}
    keys |= {
        identity(v2(name="Checkout errors", environment=v), "v2", OPERATOR)[0] for v in ENVIRONMENTS
    }
    assert len(keys) == 2 * len(ENVIRONMENTS)
    # A name equal to an environment can't be mistaken for one.
    assert identity(v2(name="stage"), "v2", OPERATOR)[0] != key


def test_v2_environment_is_optional_and_v1_rejects_it():
    """Requirements: alert operations field inventory, 1 (REV-85)."""
    for value in ENVIRONMENTS:
        assert validate_native(v2(environment=value), "v2", b"{}")["environment"] == value
    assert "environment" not in validate_native(v2(), "v2", b"{}")
    v1 = {
        "application": "a",
        "object": "b",
        "node_name": "c",
        "message": "m",
        "operator": "o",
        "time_created": "01-01-2026 00:00:00",
        "severity": "error",
    }
    with pytest.raises(AppError) as failure:
        validate_native({**v1, "environment": "stage"}, "v1", b"{}")
    assert failure.value.code == "invalid_fields"


@pytest.mark.parametrize(
    ("value", "code"),
    [
        ("prod", "invalid_enum"),
        ("Stage", "invalid_enum"),
        ("staging", "invalid_enum"),
        (" stage", "invalid_enum"),
        ("", "invalid_string"),
        ("   ", "invalid_string"),
        (None, "invalid_string"),
        (7, "invalid_string"),
    ],
)
def test_v2_environment_outside_the_five_is_refused(value, code):
    """Requirements: alert operations 1 (REV-85)."""
    with pytest.raises(AppError) as failure:
        validate_native(v2(environment=value), "v2", b"{}")
    assert failure.value.code == code
    assert failure.value.fields == [{"path": "environment"}]


def test_native_schema_lists_the_environments():
    """Requirements: alert operations 1 (REV-85)."""
    v2_schema = native_schema("v2")
    assert v2_schema["properties"]["environment"]["enum"] == list(ENVIRONMENTS)
    assert "environment" not in v2_schema["required"]
    assert "environment" not in native_schema("v1")["properties"]
