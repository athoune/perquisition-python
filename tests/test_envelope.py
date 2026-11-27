"""The envelope gate: what this library refuses to interpret.

The shape is not described here — it is described by the vendored schema, and
these tests are about the *refusals*, not about restating the schema in Python.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from perquisition.envelope import (
    EnvelopeError,
    load_envelope,
    parse_envelope,
    supported_major,
    validate_envelope,
)

FIXTURE = Path(__file__).parent / "fixtures" / "audit-offline.json"


@pytest.fixture
def envelope() -> dict:
    return load_envelope(FIXTURE)


def test_fixture_is_a_valid_envelope(envelope: dict) -> None:
    assert envelope["schema_version"].startswith("1.")
    assert envelope["audit"]["mode"] == "offline"
    assert len(envelope["results"]) >= 13


def test_fixture_has_degraded_collectors(envelope: dict) -> None:
    # A fixture exercising only `ok` would let every degradation path rot.
    assert {r["status"] for r in envelope["results"].values()} >= {
        "ok",
        "partial",
        "skipped",
    }


def test_vendored_schema_and_fixture_agree_on_the_major() -> None:
    # The half-refresh alarm: tools/refresh-upstream writes both files, and a
    # manual edit of one of them must not pass silently.
    fixture = json.loads(FIXTURE.read_text())
    assert fixture["schema_version"].split(".")[0] == str(supported_major())


def test_unknown_error_code_is_recorded_not_rejected() -> None:
    # The probe's closed code list grows additively: this library records what
    # the probe said instead of guessing it away.
    env = json.loads(FIXTURE.read_text())
    env["results"]["openrc"]["error"] = {
        "code": "some_new_code",
        "message": "from a newer probe",
    }
    validate_envelope(env)


def test_wrong_major_version_is_refused() -> None:
    env = json.loads(FIXTURE.read_text())
    env["schema_version"] = "2.0.0"
    with pytest.raises(EnvelopeError, match="major"):
        validate_envelope(env)


def test_non_semver_version_is_refused() -> None:
    env = json.loads(FIXTURE.read_text())
    env["schema_version"] = "1.0"
    with pytest.raises(EnvelopeError, match="semver"):
        validate_envelope(env)


def test_missing_schema_version_is_refused() -> None:
    env = json.loads(FIXTURE.read_text())
    del env["schema_version"]
    with pytest.raises(EnvelopeError, match="schema_version"):
        validate_envelope(env)


def test_missing_top_level_key_is_refused() -> None:
    env = json.loads(FIXTURE.read_text())
    del env["results"]
    with pytest.raises(EnvelopeError, match="results"):
        validate_envelope(env)


def test_unknown_status_is_refused() -> None:
    env = json.loads(FIXTURE.read_text())
    env["results"]["cpu"]["status"] = "degraded"
    with pytest.raises(EnvelopeError) as caught:
        validate_envelope(env)
    assert caught.value.path == "$.results.cpu.status"


def test_ok_with_error_is_refused() -> None:
    # Result.Validate() guarantees this probe-side; the schema repeats it so a
    # hand-edited envelope cannot load as something a rule would branch on.
    env = json.loads(FIXTURE.read_text())
    env["results"]["cpu"]["status"] = "ok"
    env["results"]["cpu"]["error"] = {"code": "offline_mode", "message": "x"}
    with pytest.raises(EnvelopeError) as caught:
        validate_envelope(env)
    assert caught.value.path == "$.results.cpu.error"


def test_skipped_without_error_or_note_is_refused() -> None:
    env = json.loads(FIXTURE.read_text())
    result = env["results"]["cpu"]
    assert result["status"] == "skipped"
    result["error"] = None
    result["notes"] = []
    with pytest.raises(EnvelopeError) as caught:
        validate_envelope(env)
    assert caught.value.path.startswith("$.results.cpu")


def test_bad_audit_mode_is_refused() -> None:
    env = json.loads(FIXTURE.read_text())
    env["audit"]["mode"] = "live-ish"
    with pytest.raises(EnvelopeError) as caught:
        validate_envelope(env)
    assert caught.value.path == "$.audit.mode"


def test_undeclared_field_is_refused() -> None:
    # The schema is closed. A field the probe emits without declaring it is a
    # contract bug, and it must surface here rather than in a report that reads
    # a key nobody documented.
    env = json.loads(FIXTURE.read_text())
    env["audit"]["surprise"] = True
    with pytest.raises(EnvelopeError, match="undeclared|Additional properties"):
        validate_envelope(env)


def test_not_json_is_refused() -> None:
    with pytest.raises(EnvelopeError, match="not JSON"):
        parse_envelope("perquisition audit output would go here")


def test_validation_does_not_mutate_the_envelope(envelope: dict) -> None:
    before = copy.deepcopy(envelope)
    validate_envelope(envelope)
    assert envelope == before
