"""The typed view and its one accessor rule (SPECS.md §2.1).

The distinction under test is the whole doctrine: a missing key raises, an
explicit `null` returns `None`, and only `maybe()` conflates them. A view that
returns `None` for both turns "I could not read this" into "this is fine", which
is the failure mode the library exists to prevent.

Envelopes come from the real fixture. Small hand-built dicts appear only where
the subject is *pointer syntax* — they are documents, not claims about what a
probe emits.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from perquisition.envelope import load_envelope
from perquisition.view import (
    AuditView,
    CollectorView,
    NotEvaluable,
    resolve_pointer,
)

FIXTURE = Path(__file__).parent / "fixtures" / "audit-ip.json"
AUDIT_ID = "00000000-0000-4000-8000-000000000002"


@pytest.fixture
def view() -> AuditView:
    return AuditView(load_envelope(FIXTURE))


# -- envelope-level accessors ------------------------------------------------


def test_envelope_facts_are_read_not_guessed(view: AuditView) -> None:
    assert view.schema_version == "1.0.0"
    assert view.probe_version == "0.3.0"
    assert view.audit_id == AUDIT_ID
    assert view.hostname == "fixture"
    assert view.finished_at == "2026-11-29T10:26:19.728Z"
    assert len(view.collectors()) == 16
    assert view.has_collector("ip")
    assert not view.has_collector("firewall")


def test_an_absent_collector_is_a_field_cause_not_a_fake_status(
    view: AuditView,
) -> None:
    # Absent means "never asked" (the schema says audit.requested is the
    # authority), and a fabricated `skipped` would claim the probe answered.
    with pytest.raises(NotEvaluable) as caught:
        view.collector("firewall")
    assert caught.value.kind == "field"
    assert caught.value.to_cause() == {"kind": "field", "pointer": "/results/firewall"}


# -- the accessor rule ------------------------------------------------------


def test_field_reads_nested_facts_and_list_indexes(view: AuditView) -> None:
    ip = view.collector("ip")
    assert ip.field("/addresses/0/address") == "172.17.0.2"
    assert ip.field("/tables_visible/0") == "main"


def test_field_returns_none_for_an_explicit_null(view: AuditView) -> None:
    # The fixture's netlink addresses carry `scope: null`: the probe published
    # "this source cannot express it", which is a fact, not a gap.
    assert view.collector("ip").field("/addresses/0/scope") is None


@pytest.mark.parametrize(
    "pointer",
    [
        "/addresses/99/address",
        "/nope",
        "/addresses/0/nope",
        "/addresses/0/address/deeper",
    ],
)
def test_field_raises_when_the_path_does_not_exist(
    view: AuditView, pointer: str
) -> None:
    with pytest.raises(NotEvaluable) as caught:
        view.collector("ip").field(pointer)
    assert caught.value.kind == "field"
    assert caught.value.to_cause()["pointer"] == pointer


def test_maybe_conflates_absent_and_null_on_purpose(view: AuditView) -> None:
    ip = view.collector("ip")
    assert ip.maybe("/addresses/0/scope") is None  # explicit null
    assert ip.maybe("/nope") is None  # missing
    assert view.maybe("/audit/hostname") == "fixture"


def test_an_empty_pointer_is_the_whole_data_object(view: AuditView) -> None:
    assert view.collector("ip").field("") is view.collector("ip").data
    assert view.field("") is view.envelope


# -- pointer syntax (RFC 6901) ---------------------------------------------


def test_pointer_escapes_are_unescaped_in_rfc_order() -> None:
    document = {"a/b": 1, "m~n": 2, "~01": 3}
    assert resolve_pointer(document, "/a~1b") == 1
    assert resolve_pointer(document, "/m~0n") == 2
    # `~01` is `~1` after the first pass, never `/1`: the reverse order is the
    # classic way to lose a key whose name starts with a tilde.
    assert resolve_pointer(document, "/~001") == 3


@pytest.mark.parametrize("pointer", ["a/b", "/-", "/list/x", "/scalar/child"])
def test_pointers_that_name_nothing_are_refused(pointer: str) -> None:
    document = {"list": [1], "scalar": 3}
    with pytest.raises(NotEvaluable):
        resolve_pointer(document, pointer)


# -- collector results ------------------------------------------------------


def test_a_collector_keeps_its_probe_reason_verbatim(view: AuditView) -> None:
    ip = view.collector("ip")
    assert ip.status == "partial"
    assert ip.usable
    # `incomplete_data` is the probe's code, copied. Minting a friendlier one
    # here would make the report claim a reason that never existed.
    assert ip.cause() == {
        "kind": "collector",
        "collector": "ip",
        "code": "incomplete_data",
    }
    assert ip.notes[0]["message"].startswith("class/net/gre0/iflink")


def test_require_usable_accepts_answered_and_refuses_the_rest(view: AuditView) -> None:
    assert view.collector("ip").require_usable().status == "partial"
    for name, status in (("kernelmodules", "error"), ("systemd", "skipped")):
        collector = view.collector(name)
        assert collector.status == status
        with pytest.raises(NotEvaluable) as caught:
            collector.require_usable()
        assert caught.value.kind == "collector"


def test_a_skip_explained_by_a_note_only_carries_no_code() -> None:
    # The schema allows `skipped` with notes and no error. Inventing a code
    # would put a reason in the report that the probe never gave.
    collector = CollectorView(
        "vpn",
        {
            "status": "skipped",
            "error": None,
            "duration_ms": 0,
            "data": None,
            "notes": [{"message": "not installed"}],
        },
    )
    assert collector.usable is False
    assert collector.cause() == {"kind": "collector", "collector": "vpn"}


# -- requires, checked once -------------------------------------------------


def test_requires_hold_on_a_modern_probe(view: AuditView) -> None:
    assert (
        view.check_requires(
            {"probe": ">=0.3.0", "collectors": ["ip", "machine", "network"]}
        )
        == []
    )


def test_requires_report_every_reason_and_never_raise(view: AuditView) -> None:
    causes = view.check_requires(
        {"probe": ">=0.4.0", "collectors": ["ip", "firewall", "systemd"]}
    )
    assert [c.kind for c in causes] == ["probe_version", "field", "collector"]
    assert causes[0].to_cause() == {
        "kind": "probe_version",
        "required": ">=0.4.0",
        "found": "0.3.0",
    }
    assert causes[2].to_cause()["code"] == "not_found"


def test_a_partial_collector_satisfies_a_requirement(view: AuditView) -> None:
    # It answered; whether the missing part touches a given rule is the rule's
    # judgment, which is what the three-test triad is for.
    assert view.check_requires({"collectors": ["machine"]}) == []


def test_a_skipped_collector_satisfies_presence_and_fails_usability(
    view: AuditView,
) -> None:
    # The skip is the answer a rule of this kind exists to report: "there is no
    # configuration here" is judged *from* it, so `present` must pass where
    # `collectors` refuses. Two questions, two keys — one gate cannot ask both.
    assert view.check_requires({"present": ["systemd"]}) == []
    causes = view.check_requires({"collectors": ["systemd"]})
    assert [c.to_cause() for c in causes] == [
        {"kind": "collector", "collector": "systemd", "code": "not_found"}
    ]


def test_an_error_collector_also_satisfies_presence(view: AuditView) -> None:
    # `present` is about the audit carrying the result, not about what it says:
    # all four statuses pass, and which of them a rule can judge on is the
    # rule's judgment, not this gate's.
    assert view.check_requires({"present": ["kernelmodules"]}) == []
    assert view.check_requires({"collectors": ["kernelmodules"]}) != []


def test_presence_reports_a_collector_the_audit_never_carried(
    view: AuditView,
) -> None:
    # Absent means "never asked" (`audit.requested` is the authority), and it is
    # a `field` cause under both keys — never a fabricated `skipped`.
    causes = view.check_requires({"present": ["firewall"]})
    assert [c.to_cause() for c in causes] == [
        {"kind": "field", "pointer": "/results/firewall"}
    ]


def test_a_name_in_both_keys_is_reported_once(view: AuditView) -> None:
    # `collectors` is the stronger requirement and already implies presence, so
    # declaring a name twice must not put the same cause in the coverage row
    # twice.
    causes = view.check_requires({"collectors": ["firewall"], "present": ["firewall"]})
    assert [c.to_cause() for c in causes] == [
        {"kind": "field", "pointer": "/results/firewall"}
    ]


def test_an_unknown_requirement_key_is_refused(view: AuditView) -> None:
    with pytest.raises(ValueError, match="unknown requirement keys") as caught:
        view.check_requires({"collector": ["ip"]})
    # The refusal is also the only place a consumer learns the vocabulary: a
    # key added here without being named there is a typo the reader cannot fix.
    assert "'present'" in str(caught.value)


def test_a_malformed_specifier_raises_instead_of_passing(view: AuditView) -> None:
    from perquisition.semver import InvalidVersion

    with pytest.raises(InvalidVersion):
        view.check_requires({"probe": "~0.3"})


def test_an_observation_is_the_fifth_cause_kind() -> None:
    # The audit is not the only source of facts: a rule that needed a port state
    # from outside had no honest cause to report, and a cause that lies about its
    # kind is worse than no cause at all.
    from perquisition.view import CAUSE_KINDS

    assert "observation" in CAUSE_KINDS
    cause = NotEvaluable.observation("ports", "no record for this audit")
    assert cause.to_cause() == {
        "kind": "observation",
        "name": "ports",
        "reason": "no record for this audit",
    }
    assert "observation ports" in str(cause)
