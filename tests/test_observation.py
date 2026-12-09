"""The observation record: the one contract this package authors (SPECS.md §2.2).

Records here are **constructed documents, not captures**: there is no producer
yet, and this repository forbids a hand-written artifact standing in for a real
one. The day an `observe --archive` run exists, its sanitised output becomes the
fixture; until then a builder in the test keeps the shape honest and says so,
which is the same choice the consumer's envelope builders make.

The subject of these tests is the reader: what a validation refuses, what a
cause names, and why a digest is taken over bytes.
"""

from __future__ import annotations

import copy
import hashlib
import json
from importlib import resources
from typing import Any

import pytest

from perquisition.observation import (
    STATUSES,
    ObservationError,
    ObservationView,
    parse_observation,
    sha256_of,
    supported_observation_major,
    validate_observation,
)
from perquisition.view import NotEvaluable

#: The shape of a record, built from the consumer's spec §7.1 with its
#: corrections (a declared code list, `notes`, a closed check vocabulary). Not a
#: claim about a real run: the numbers are nobody's.
RECORD: dict[str, Any] = {
    "schema_version": "1.0.0",
    "observer": {
        "name": "fixture-observer",
        "version": "0.1.0",
        "methods": ["nmap 7.99", "dig 9.18"],
    },
    "subject": {"hostname": "fixture", "addresses": ["203.0.113.10"]},
    "vantage": {"address": "203.0.113.9", "asn": 64500, "note": "office line"},
    "started_at": "2026-12-09T09:50:00Z",
    "finished_at": "2026-12-09T09:53:20Z",
    "results": {
        "dns": {"status": "ok", "error": None, "data": {"a": ["203.0.113.10"]}},
        "ports": {
            "status": "partial",
            "error": {
                "code": "permission_denied",
                "message": "SYN scan needs CAP_NET_RAW; fell back to -sT",
            },
            "data": {"rows": [{"port": 22, "state": "open"}]},
        },
        "tls": {
            "status": "skipped",
            "error": {
                "code": "not_applicable",
                "message": "nothing reachable on 443 from this vantage",
            },
            "data": None,
        },
    },
}


def record() -> dict[str, Any]:
    """A fresh copy, so a test's edit cannot leak into the next one."""
    return copy.deepcopy(RECORD)


@pytest.fixture
def view() -> ObservationView:
    return parse_observation(json.dumps(RECORD))


# -- the document is closed, and its vocabulary is the point -----------------


def test_a_record_carrying_one_check_validates() -> None:
    # The minimal shape: a scan that asked for ports and nothing else is a
    # record, not a defect.
    document = record()
    document["results"] = {
        "ports": {"status": "ok", "error": None, "data": {"rows": []}}
    }
    validate_observation(document)
    assert ObservationView(document).checks() == ("ports",)


def test_a_record_without_results_is_refused() -> None:
    document = record()
    document.pop("results")
    with pytest.raises(ObservationError) as caught:
        validate_observation(document)
    assert caught.value.path == "$"


def test_an_unknown_top_level_field_is_refused() -> None:
    document = record()
    document["comment"] = "extra"
    with pytest.raises(ObservationError) as caught:
        validate_observation(document)
    assert "closed" in str(caught.value), (
        "the refusal must say why: an undeclared field is a contract bug, not a "
        "feature a producer may add"
    )


def test_an_unknown_check_name_is_refused() -> None:
    # The envelope leaves collector names open because the probe binary is the
    # authority. Here nothing is: a misspelt check is a record no rule reads.
    document = record()
    document["results"]["portz"] = {"status": "ok", "error": None, "data": {}}
    with pytest.raises(ObservationError) as caught:
        validate_observation(document)
    assert caught.value.path == "$.results"


def test_ok_must_not_carry_an_error() -> None:
    document = record()
    document["results"]["dns"]["error"] = {"code": "timeout", "message": "slow"}
    with pytest.raises(ObservationError):
        validate_observation(document)


def test_a_skip_must_say_why_with_a_code() -> None:
    # The probe accepts a note alone here; this record does not, deliberately: a
    # note is human context, and a consumer that has to branch needs a code.
    document = record()
    document["results"]["tls"]["error"] = None
    document["results"]["tls"]["notes"] = [{"message": "nothing on 443"}]
    with pytest.raises(ObservationError) as caught:
        validate_observation(document)
    assert caught.value.path.startswith("$.results.tls")


def test_an_error_status_must_carry_its_error() -> None:
    document = record()
    document["results"]["dns"] = {"status": "error", "error": None, "data": None}
    with pytest.raises(ObservationError):
        validate_observation(document)


def test_an_unknown_error_code_is_refused() -> None:
    # Unlike the probe's list, which grows on its own clock, this producer is a
    # tool this package can version: a code it does not know is a bug, not an
    # addition to absorb silently.
    document = record()
    document["results"]["ports"]["error"]["code"] = "not_a_code"
    with pytest.raises(ObservationError):
        validate_observation(document)


# -- majors are refused by the schema's own number ---------------------------


def test_a_foreign_major_is_refused_before_anything_else() -> None:
    document = record()
    document["schema_version"] = "2.0.0"
    document["comment"] = "an unknown field a schema would also refuse"
    with pytest.raises(ObservationError) as caught:
        validate_observation(document)
    message = str(caught.value)
    assert "major 1" in message
    assert "comment" not in message, (
        "the major is checked first: without it we do not know which other "
        "fields exist, so complaining about one of them is guessing"
    )
    assert caught.value.path == "$.schema_version"


def test_the_supported_major_is_read_from_the_schema() -> None:
    # One truth, not two: a constant beside the schema is a second number that
    # drifts the day the schema moves.
    text = (
        resources.files("perquisition")
        .joinpath("schema/observation.schema.json")
        .read_text(encoding="utf-8")
    )
    assert supported_observation_major() == json.loads(text)["x-observation-major"]


def test_the_four_statuses_are_one_list() -> None:
    # The findings document imports this tuple for `observations[].status`; a
    # second copy of the four words would be a second vocabulary.
    assert STATUSES == ("ok", "partial", "error", "skipped")


# -- the accessor rule, inside a check ---------------------------------------


def test_a_check_reads_its_data_by_pointer(view: ObservationView) -> None:
    assert view.check("ports").field("/rows/0/state") == "open"


def test_a_missing_path_is_an_observation_cause_not_a_field_one(
    view: ObservationView,
) -> None:
    with pytest.raises(NotEvaluable) as caught:
        view.check("ports").field("/rows/0/verdict")
    cause = caught.value.to_cause()
    assert cause["kind"] == "observation", (
        "a `field` cause points into the envelope, and the record is not part of "
        "the document a report ships: that pointer would resolve nowhere"
    )
    assert cause["name"] == "ports"
    assert "/rows/0/verdict" in cause["reason"]


def test_maybe_conflates_absent_and_null_on_purpose(view: ObservationView) -> None:
    # `tls` produced nothing, so its whole data object is null; a pointer into a
    # null is a missing path, and `maybe` is the visible way to accept that.
    assert view.check("tls").field("") is None
    assert view.check("tls").maybe("/anything") is None
    assert view.check("ports").maybe("/rows/9/state") is None


def test_a_check_the_record_does_not_carry_names_what_it_has(
    view: ObservationView,
) -> None:
    # "the record says nothing about http" and "the producer misspelt http" must
    # not look the same in a report: the reason lists what was measured.
    with pytest.raises(NotEvaluable) as caught:
        view.check("http")
    cause = caught.value.to_cause()
    assert cause == {
        "kind": "observation",
        "name": "http",
        "reason": "the record carries dns, ports, tls",
    }


def test_a_checks_cause_carries_the_producers_code(view: ObservationView) -> None:
    # The cause kind has no code field (§3.2), so the code is folded into the
    # reason; dropping it would lose the only machine-readable part.
    cause = view.check("ports").cause()
    assert cause["kind"] == "observation"
    assert cause["reason"].startswith("permission_denied: ")


def test_usable_is_the_collectors_rule(view: ObservationView) -> None:
    assert view.check("ports").usable
    assert not view.check("tls").usable


# -- the digest is over archived bytes --------------------------------------


def test_the_digest_is_over_bytes_as_archived() -> None:
    archived = json.dumps(RECORD, indent=2).encode("utf-8")
    assert sha256_of(archived) == hashlib.sha256(archived).hexdigest()

    # The same document serialized another way is another digest: a record is
    # cited by the bytes on disk, and re-serializing before hashing moves the
    # citation off the artifact.
    reserialized = json.dumps(RECORD, separators=(",", ":")).encode("utf-8")
    assert sha256_of(reserialized) != sha256_of(archived)


def test_the_digest_refuses_text() -> None:
    with pytest.raises(TypeError) as caught:
        sha256_of("{}")  # type: ignore[arg-type]
    assert "bytes" in str(caught.value)


# -- timestamps are instants -------------------------------------------------


def test_a_date_without_a_time_is_refused() -> None:
    document = record()
    document["started_at"] = "2026-12-09"
    with pytest.raises(ObservationError) as caught:
        validate_observation(document)
    assert caught.value.path == "$.started_at"


def test_a_run_that_ends_before_it_starts_is_refused() -> None:
    document = record()
    document["finished_at"] = "2026-12-09T09:49:00Z"
    with pytest.raises(ObservationError) as caught:
        validate_observation(document)
    assert "precedes" in str(caught.value)


def test_a_naive_and_an_aware_timestamp_are_refused() -> None:
    # Comparing them raises in Python; the loader refuses with a path instead of
    # guessing the zone and inventing the hour the run happened.
    document = record()
    document["started_at"] = "2026-12-09T09:50:00"
    with pytest.raises(ObservationError) as caught:
        validate_observation(document)
    assert caught.value.path == "$.finished_at"


# -- parsing ----------------------------------------------------------------


def test_malformed_text_is_a_refusal_with_a_message() -> None:
    with pytest.raises(ObservationError, match="not JSON"):
        parse_observation("{nope")


def test_a_non_object_is_refused_not_a_crash() -> None:
    with pytest.raises(ObservationError, match="JSON object"):
        parse_observation("[1, 2]")
