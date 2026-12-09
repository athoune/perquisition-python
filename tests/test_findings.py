"""The findings document and its validator (SPECS.md §3, normative).

Two halves, and both matter equally: the shape a rule *builds*, and the shape
the validator *refuses*. A validator tested only on good documents greenlights
everything, which is why every refusal in §3.4 — plus the cross-checks this
module adds — has its own case here.

The envelope is the real fixture, so every evidence pointer in these tests
resolves against something a probe actually emitted.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from perquisition.envelope import load_envelope
from perquisition.findings import (
    Coverage,
    Finding,
    FindingsDocument,
    FindingsError,
    validate_document,
)
from perquisition.view import AuditView, NotEvaluable

FIXTURE = Path(__file__).parent / "fixtures" / "audit-ip.json"
AUDIT_ID = "00000000-0000-4000-8000-000000000002"
ADDRESS = "/results/ip/data/addresses/0/address"
DISTRO = "/results/distribution/data/version_id"
SHA = "a" * 64


def base_document() -> dict:
    """A document with one violation, one unevaluable rule, and their coverage."""
    return {
        "contract": 1,
        "audit_id": AUDIT_ID,
        "analyser": {"id": "test/audit", "version": "1.0.0"},
        "envelope": {"schema_version": "1.0.0", "probe_version": "0.3.0"},
        "snapshots": [{"name": "eol", "as_of": "2026-10-01", "sha256": SHA}],
        "findings": [
            {
                "rule": "sudo/nopasswd-all",
                "outcome": "violation",
                "severity": "high",
                "confidence": "exact",
                "subject": "user:deploy",
                "message": "deploy may run anything without a password",
                "evidence": [ADDRESS],
            },
            {
                "rule": "distro/eol",
                "outcome": "not_evaluated",
                "subject": "distro:debian:12",
                "message": "no EOL row for this release",
                "evidence": [DISTRO],
                "cause": {
                    "kind": "snapshot",
                    "name": "eol",
                    "reason": "no row for debian:12",
                },
            },
        ],
        "coverage": [
            {
                "rule": "sudo/nopasswd-all",
                "evaluated": 2,
                "satisfied": 1,
                "violations": 1,
                "not_evaluated": 0,
            },
            {
                "rule": "distro/eol",
                "evaluated": 0,
                "satisfied": 0,
                "violations": 0,
                "not_evaluated": 1,
                "causes": [
                    {
                        "kind": "snapshot",
                        "name": "eol",
                        "reason": "no row for debian:12",
                    }
                ],
            },
        ],
    }


@pytest.fixture
def envelope() -> dict:
    return load_envelope(FIXTURE)


# -- the happy path ---------------------------------------------------------


def test_a_well_formed_document_validates_into_typed_objects(envelope: dict) -> None:
    document = validate_document(base_document(), envelope)
    assert isinstance(document, FindingsDocument)
    assert document.audit_id == AUDIT_ID
    assert document.analyser_id == "test/audit"
    assert [f.rule for f in document.findings] == ["distro/eol", "sudo/nopasswd-all"]
    assert isinstance(document.findings[0], Finding)
    assert isinstance(document.coverage[0], Coverage)


def test_validation_without_the_envelope_skips_only_the_checks_that_need_it() -> None:
    document = validate_document(base_document())
    assert document.contract == 1


def test_a_document_validates_from_json_text(envelope: dict) -> None:
    document = validate_document(json.dumps(base_document()), envelope)
    assert document.audit_id == AUDIT_ID


def test_byte_identical_output_for_the_same_input(envelope: dict) -> None:
    first = validate_document(base_document(), envelope).to_json()
    second = validate_document(copy.deepcopy(base_document()), envelope).to_json()
    assert first == second
    assert first.endswith("\n")
    assert json.loads(first)["findings"][0]["rule"] == "distro/eol"


def test_order_of_input_does_not_change_the_output(envelope: dict) -> None:
    # §3.3: findings sorted by (rule, subject, evidence), coverage by rule,
    # causes by their JSON form. A document that reorders its input must hash
    # the same, or a diff shows a change that did not happen.
    shuffled = base_document()
    shuffled["findings"].reverse()
    shuffled["coverage"].reverse()
    assert (
        validate_document(shuffled, envelope).to_json()
        == validate_document(base_document(), envelope).to_json()
    )


def test_the_build_path_produces_a_document_that_validates(envelope: dict) -> None:
    view = AuditView(envelope)
    document = FindingsDocument(
        audit_id=view.audit_id,
        analyser_id="test/audit",
        analyser_version="1.0.0",
        envelope_schema_version=view.schema_version,
        envelope_probe_version=view.probe_version,
        findings=(
            Finding.violation(
                rule="sudo/nopasswd-all",
                subject="user:deploy",
                message="deploy may run anything without a password",
                evidence=[ADDRESS],
                severity="high",
            ),
            Finding.not_evaluated(
                rule="distro/eol",
                subject="distro:debian:12",
                message="no EOL row for this release",
                evidence=[DISTRO],
                cause=NotEvaluable.snapshot("eol", "no row for debian:12"),
            ),
        ),
        coverage=(
            Coverage.ran(rule="sudo/nopasswd-all", satisfied=1, violations=1),
            Coverage.could_not_run(
                rule="distro/eol",
                causes=[NotEvaluable.snapshot("eol", "no row for debian:12")],
            ),
        ),
        snapshots=({"name": "eol", "as_of": "2026-10-01", "sha256": SHA},),
    )
    document.validate(envelope)
    payload = json.loads(document.to_json())
    # A not_evaluated finding carries no severity and no confidence: there is no
    # fact to be confident about, and a "high confidence unknown" is nonsense.
    unknown = payload["findings"][0]
    assert unknown["outcome"] == "not_evaluated"
    assert "severity" not in unknown and "confidence" not in unknown
    assert payload["coverage"][0]["causes"]


def test_a_future_snapshot_is_refused_unless_the_caller_says_otherwise(
    envelope: dict,
) -> None:
    document = base_document()
    document["snapshots"][0]["as_of"] = "2026-12-01"  # the audit finished 2026-11-29
    with pytest.raises(FindingsError, match="judging the past with the future"):
        validate_document(document, envelope)
    allowed = validate_document(document, envelope, allow_future_snapshots=True)
    assert allowed.snapshots[0]["as_of"] == "2026-12-01"


def test_a_snapshot_dated_the_day_of_the_audit_is_accepted(envelope: dict) -> None:
    # Date granularity: same day is not "the future", and refusing it would
    # reject every PTR resolved on the day of the run.
    document = base_document()
    document["snapshots"][0]["as_of"] = "2026-11-29"
    validate_document(document, envelope)


def test_an_unevaluable_coverage_row_without_causes_is_refused() -> None:
    with pytest.raises(ValueError, match="gave no cause"):
        Coverage.could_not_run(rule="distro/eol", causes=[])


# -- refusals (§3.4 and the cross-checks this module adds) ------------------


def _drop_coverage(document: dict) -> None:
    del document["coverage"]


def _drop_evidence(document: dict) -> None:
    del document["findings"][0]["evidence"]


def _empty_evidence(document: dict) -> None:
    document["findings"][0]["evidence"] = []


def _dangling_pointer(document: dict) -> None:
    document["findings"][0]["evidence"] = ["/results/ip/data/addresses/99/address"]


def _relative_pointer(document: dict) -> None:
    document["findings"][0]["evidence"] = ["results/ip/data/addresses/0/address"]


def _unevaluable_without_cause(document: dict) -> None:
    del document["findings"][1]["cause"]


def _severity_outside_scale(document: dict) -> None:
    document["findings"][0]["severity"] = "severe"


def _coverage_miscounts(document: dict) -> None:
    document["coverage"][0]["violations"] = 3
    document["coverage"][0]["evaluated"] = 4
    document["coverage"][0]["satisfied"] = 1


def _unknown_contract(document: dict) -> None:
    document["contract"] = 2


def _violation_with_cause(document: dict) -> None:
    document["findings"][0]["cause"] = {"kind": "field", "pointer": ADDRESS}


def _unevaluable_with_severity(document: dict) -> None:
    document["findings"][1]["severity"] = "low"


def _violation_without_severity(document: dict) -> None:
    del document["findings"][0]["severity"]


def _gap_without_causes(document: dict) -> None:
    del document["coverage"][1]["causes"]


def _causes_without_gap(document: dict) -> None:
    document["coverage"][0]["causes"] = [{"kind": "field", "pointer": ADDRESS}]


def _evaluated_does_not_add_up(document: dict) -> None:
    document["coverage"][0]["evaluated"] = 5


def _rule_without_domain(document: dict) -> None:
    document["findings"][0]["rule"] = "nopasswd-all"


def _audit_id_mismatch(document: dict) -> None:
    document["audit_id"] = "00000000-0000-4000-8000-000000000009"


def _probe_version_mismatch(document: dict) -> None:
    document["envelope"]["probe_version"] = "0.2.0"


def _duplicate_snapshot_names(document: dict) -> None:
    document["snapshots"].append(
        {"name": "eol", "as_of": "2026-09-01", "sha256": "b" * 64}
    )


def _boolean_count(document: dict) -> None:
    document["coverage"][0]["satisfied"] = True


def _unknown_key(document: dict) -> None:
    document["notes"] = "hello"


def _unknown_cause_kind(document: dict) -> None:
    document["findings"][1]["cause"] = {"kind": "vibes", "reason": "unclear"}


def _finding_without_coverage(document: dict) -> None:
    document["coverage"] = [document["coverage"][0]]


def _truncated_sha(document: dict) -> None:
    document["snapshots"][0]["sha256"] = SHA[:40]


def _not_a_date(document: dict) -> None:
    document["snapshots"][0]["as_of"] = "2026-10-01T00:00:00Z"


def _analyser_without_version(document: dict) -> None:
    del document["analyser"]["version"]


def _not_a_document(document: dict) -> None:
    document.clear()
    document["findings"] = []


REFUSALS = [
    ("unknown contract", _unknown_contract, "$.contract", "unknown contract"),
    ("unknown document key", _unknown_key, "$", "unknown field"),
    ("not a document at all", _not_a_document, "$", "required field"),
    ("missing coverage", _drop_coverage, "$", "required field"),
    ("finding without evidence", _drop_evidence, "$.findings[0]", "evidence"),
    ("empty evidence", _empty_evidence, "$.findings[0].evidence", "non-empty"),
    (
        "dangling pointer",
        _dangling_pointer,
        "$.findings[0].evidence[0]",
        "does not resolve",
    ),
    (
        "relative pointer",
        _relative_pointer,
        "$.findings[0].evidence[0]",
        "must start with '/'",
    ),
    (
        "unevaluable without cause",
        _unevaluable_without_cause,
        "$.findings[1].cause",
        "typed cause",
    ),
    (
        "severity outside scale",
        _severity_outside_scale,
        "$.findings[0].severity",
        "severity",
    ),
    ("coverage miscount", _coverage_miscounts, "$.coverage", "one of the two is lying"),
    (
        "violation with cause",
        _violation_with_cause,
        "$.findings[0].cause",
        "carries no cause",
    ),
    (
        "unevaluable with severity",
        _unevaluable_with_severity,
        "$.findings[1]",
        "no fact",
    ),
    (
        "violation without severity",
        _violation_without_severity,
        "$.findings[0]",
        "must carry a severity",
    ),
    ("gap without causes", _gap_without_causes, "$.coverage[1].causes", "must say why"),
    (
        "causes without gap",
        _causes_without_gap,
        "$.coverage[0].causes",
        "carries no cause",
    ),
    (
        "evaluated does not add up",
        _evaluated_does_not_add_up,
        "$.coverage[0].evaluated",
        "must equal",
    ),
    (
        "rule without a domain",
        _rule_without_domain,
        "$.findings[0].rule",
        "<domain>/<slug>",
    ),
    ("audit id mismatch", _audit_id_mismatch, "$.audit_id", "must quote the producer"),
    (
        "probe version mismatch",
        _probe_version_mismatch,
        "$.envelope.probe_version",
        "must quote",
    ),
    (
        "duplicate snapshot names",
        _duplicate_snapshot_names,
        "$.snapshots",
        "more than once",
    ),
    ("boolean count", _boolean_count, "$.coverage[0].satisfied", "must be an integer"),
    (
        "unknown cause kind",
        _unknown_cause_kind,
        "$.findings[1].cause",
        "unknown cause kind",
    ),
    (
        "finding without coverage",
        _finding_without_coverage,
        "$.coverage",
        "no coverage row",
    ),
    ("truncated sha256", _truncated_sha, "$.snapshots[0].sha256", "cannot be verified"),
    ("timestamp as a date", _not_a_date, "$.snapshots[0].as_of", "is not a date"),
    (
        "analyser without version",
        _analyser_without_version,
        "$.analyser",
        "required field",
    ),
]


@pytest.mark.parametrize(
    "mutate, path, message",
    [(case[1], case[2], case[3]) for case in REFUSALS],
    ids=[case[0] for case in REFUSALS],
)
def test_a_refused_document_says_which_field_and_why(
    envelope: dict, mutate, path: str, message: str
) -> None:
    document = base_document()
    mutate(document)
    with pytest.raises(FindingsError) as caught:
        validate_document(document, envelope)
    assert caught.value.path == path
    assert message in str(caught.value)


def test_a_refusal_is_whole_document_not_partial() -> None:
    # Nothing is returned on the way out: a caller that gets a document got a
    # valid one, and a caller that gets an exception got nothing to report.
    document = base_document()
    document["findings"][0]["severity"] = "severe"
    with pytest.raises(FindingsError):
        validate_document(document)


# -- provenance beyond the envelope (evidence references, observation causes) --


OBSERVATIONS = [
    {
        "name": "ports",
        "at": "2026-11-29T14:02:11Z",
        "sha256": "b" * 64,
        "method": "nmap -Pn -sS",
    }
]


def _by_rule(validated, rule: str):
    return next(finding for finding in validated.findings if finding.rule == rule)


def test_a_snapshot_reference_is_evidence_when_the_document_declares_it(
    envelope: dict,
) -> None:
    document = base_document()
    document["findings"][0]["evidence"] = [{"kind": "snapshot", "name": "eol"}]
    validated = validate_document(document, envelope)
    sudo = _by_rule(validated, "sudo/nopasswd-all")
    assert sudo.evidence == ({"kind": "snapshot", "name": "eol"},)
    assert [f["evidence"] for f in json.loads(validated.to_json())["findings"]] == [
        document["findings"][1]["evidence"],
        [{"kind": "snapshot", "name": "eol"}],
    ]


OBSERVATIONS_WITH_PROVENANCE = [
    {
        "name": "ports",
        "at": "2026-11-29T14:02:11Z",
        "sha256": "b" * 64,
        "method": "nmap -Pn -sS",
        "vantage": {"address": "203.0.113.9", "asn": 64500, "note": "office line"},
        "status": "partial",
    }
]


def test_an_observation_can_say_from_where_and_how_far_it_got(
    envelope: dict,
) -> None:
    # A snapshot carries `as_of` in the document; a measurement's vantage is the
    # same kind of provenance. Without it a reader has to fetch the archive to
    # learn that "port 22 is open" was measured from an office line — the one
    # fact that decides whether the measurement means anything.
    document = base_document()
    document["observations"] = OBSERVATIONS_WITH_PROVENANCE
    validated = validate_document(document, envelope)
    assert validated.to_dict()["observations"] == OBSERVATIONS_WITH_PROVENANCE


@pytest.mark.parametrize(
    ("vantage", "path", "message"),
    [
        ({}, "vantage", "required field"),
        ({"address": "203.0.113.9", "city": "Paris"}, "vantage", "unknown field"),
        ({"address": ""}, "vantage.address", "must not be empty"),
        ({"address": "203.0.113.9", "asn": True}, "asn", "is not an ASN"),
        ({"address": "203.0.113.9", "asn": -1}, "asn", "is not an ASN"),
        ({"address": "203.0.113.9", "note": 5}, "note", "is not a note"),
    ],
)
def test_a_vantage_is_closed_and_an_asn_is_a_number(
    envelope: dict, vantage: dict, path: str, message: str
) -> None:
    document = base_document()
    document["observations"] = [
        {**OBSERVATIONS[0], "vantage": vantage},
    ]
    with pytest.raises(FindingsError) as caught:
        validate_document(document, envelope)
    assert caught.value.path.endswith(path), caught.value.path
    assert message in str(caught.value)


def test_an_observation_status_is_one_of_four(envelope: dict) -> None:
    # The record's own four words, imported from `observation` — a copy here
    # would be a second vocabulary for one measurement.
    document = base_document()
    document["observations"] = [{**OBSERVATIONS[0], "status": "maybe"}]
    with pytest.raises(FindingsError) as caught:
        validate_document(document, envelope)
    assert caught.value.path == "$.observations[0].status"
    assert "unknown status" in str(caught.value)


def test_evidence_names_a_citation_it_does_not_point_into_one(
    envelope: dict,
) -> None:
    # A consumer's spec asks for `{"kind": "observation", "name": "ports",
    # "pointer": "/results/ports/data/…"}`. Refused on purpose: this library does
    # not ship the record, so a pointer it cannot resolve is false precision —
    # the same argument that keeps a snapshot reference pointer-free. What is
    # checkable is the name plus the recorded `sha256`.
    document = base_document()
    document["observations"] = OBSERVATIONS
    document["findings"][0]["evidence"] = [
        {
            "kind": "observation",
            "name": "ports",
            "pointer": "/results/ports/data/rows/0",
        }
    ]
    with pytest.raises(FindingsError) as caught:
        validate_document(document, envelope)
    assert "pointer" in str(caught.value)


def test_an_observation_reference_is_evidence_too(envelope: dict) -> None:
    document = base_document()
    document["observations"] = OBSERVATIONS
    document["findings"][0]["evidence"] = [{"kind": "observation", "name": "ports"}]
    validated = validate_document(document, envelope)
    payload = json.loads(validated.to_json())
    assert payload["observations"] == OBSERVATIONS
    assert _by_rule(validated, "sudo/nopasswd-all").evidence == (
        {"kind": "observation", "name": "ports"},
    )


def test_a_reference_to_something_the_document_does_not_carry_is_refused(
    envelope: dict,
) -> None:
    document = base_document()
    document["findings"][0]["evidence"] = [{"kind": "snapshot", "name": "geo"}]
    with pytest.raises(FindingsError) as caught:
        validate_document(document, envelope)
    assert caught.value.path == "$.findings[0].evidence[0].name"
    assert "cannot be checked" in str(caught.value)


def test_an_observation_reference_without_a_record_is_refused(envelope: dict) -> None:
    document = base_document()
    document["findings"][0]["evidence"] = [{"kind": "observation", "name": "ports"}]
    with pytest.raises(FindingsError, match="carries no observation"):
        validate_document(document, envelope)


@pytest.mark.parametrize(
    "reference, path, message",
    [
        (
            {"kind": "vibes", "name": "ports"},
            "$.findings[0].evidence[0].kind",
            "unknown evidence kind",
        ),
        ({"kind": "snapshot"}, "$.findings[0].evidence[0]", "required field"),
        (
            {"kind": "snapshot", "name": "eol", "pointer": "/0"},
            "$.findings[0].evidence[0]",
            "unknown field",
        ),
        ({"kind": "snapshot", "name": ""}, "$.findings[0].evidence[0].name", "empty"),
    ],
    ids=["unknown kind", "no name", "extra key", "empty name"],
)
def test_a_malformed_reference_is_refused(
    envelope: dict, reference: dict, path: str, message: str
) -> None:
    document = base_document()
    document["findings"][0]["evidence"] = [reference]
    with pytest.raises(FindingsError) as caught:
        validate_document(document, envelope)
    assert caught.value.path == path
    assert message in str(caught.value)


def test_a_malformed_reference_cannot_even_be_built() -> None:
    # The build path is as strict as the parse path: a rule learns at
    # construction, not after the run.
    with pytest.raises(ValueError, match="unknown evidence kind"):
        Finding(
            rule="net/x",
            subject="a",
            message="m",
            evidence=({"kind": "vibes", "name": "ports"},),
        )


def test_mixed_evidence_validates_and_sorts_deterministically(envelope: dict) -> None:
    document = base_document()
    document["observations"] = OBSERVATIONS
    document["findings"][0]["evidence"] = [
        {"kind": "observation", "name": "ports"},
        ADDRESS,
        {"kind": "snapshot", "name": "eol"},
    ]
    first = validate_document(copy.deepcopy(document), envelope).to_json()
    second = validate_document(copy.deepcopy(document), envelope).to_json()
    assert first == second
    # A JSON pointer and a reference live in one list without either changing
    # shape on the way out.
    payload = json.loads(first)
    sudo = next(f for f in payload["findings"] if f["rule"] == "sudo/nopasswd-all")
    assert sudo["evidence"] == [
        {"kind": "observation", "name": "ports"},
        ADDRESS,
        {"kind": "snapshot", "name": "eol"},
    ]


def test_a_document_without_observations_is_still_valid(envelope: dict) -> None:
    # The change is additive: an older document, or one from a rule family that
    # never looks from outside, must keep validating.
    document = base_document()
    assert "observations" not in document
    validated = validate_document(document, envelope)
    assert validated.observations == ()


def test_the_observation_section_is_validated(envelope: dict) -> None:
    document = base_document()
    document["observations"] = [
        {"name": "ports", "at": "2026-11-29", "sha256": "b" * 64}
    ]
    with pytest.raises(FindingsError, match="is a date, not a timestamp"):
        validate_document(document, envelope)
    document["observations"] = OBSERVATIONS + OBSERVATIONS
    with pytest.raises(FindingsError, match="more than once"):
        validate_document(document, envelope)
    document["observations"] = [
        {"name": "ports", "at": "2026-11-29T14:02:11Z", "sha256": "abc"}
    ]
    with pytest.raises(FindingsError, match="is not a sha256"):
        validate_document(document, envelope)


def test_an_observation_cause_is_typed_like_any_other(envelope: dict) -> None:
    document = base_document()
    cause = {
        "kind": "observation",
        "name": "ports",
        "reason": "no record for this audit",
    }
    document["findings"][1]["cause"] = cause
    document["coverage"][1]["causes"] = [cause]
    validated = validate_document(document, envelope)
    assert _by_rule(validated, "distro/eol").cause == cause
    bare = copy.deepcopy(document)
    bare["findings"][1]["cause"] = {"kind": "observation", "name": "ports"}
    with pytest.raises(FindingsError, match="required field"):
        validate_document(bare, envelope)


def test_the_cause_vocabulary_is_still_closed(envelope: dict) -> None:
    document = base_document()
    document["findings"][1]["cause"] = {"kind": "guess", "name": "ports", "reason": "?"}
    with pytest.raises(FindingsError, match="unknown cause kind"):
        validate_document(document, envelope)
