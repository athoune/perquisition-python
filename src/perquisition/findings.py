"""The findings document (SPECS.md §3, normative) and its validator.

The document is what a client reads and what a later tool re-reads. Three things
follow, and they explain almost every line below:

- **It holds violations, not successes.** A host with 200 correct units must not
  produce 200 lines. What ran, and what it could not judge, is `coverage` — so
  "no finding" and "no rule" stay distinguishable, which is the difference
  between a good report and a quiet one.
- **Every claim carries its evidence.** A finding without an envelope pointer is
  an opinion dressed as a fact, and the validator refuses it. When the validator
  is given the envelope, the pointer must also resolve: a citation that no
  longer resolves means the analyser read something that is not there.
- **Three outcomes, never two.** A rule that could not run produces
  `not_evaluated` with a typed cause, never `satisfied` and never "clean". That
  is why `cause` is required on `not_evaluated` and forbidden on `violation`: a
  violation is not a failure to evaluate, and a failure to evaluate is not a
  finding about the host.

There is one definition of this shape and it is this module. No JSON Schema
duplicate: half the rules here are cross-checks (`coverage.violations` against
the findings, an evidence pointer against an envelope) that a schema cannot
express, and two definitions would drift in the direction nobody reviews.

**Evidence is not always a pointer into the envelope.** A verdict can rest on
dated knowledge (`snapshots[]`) or on a measurement taken from outside
(`observations[]`), and neither lives in the audit. So `evidence[]` holds two
kinds of item:

```jsonc
"/results/ip/data/addresses/7"                              // the envelope
{"kind": "snapshot",    "name": "asn"}                       // dated knowledge
{"kind": "observation", "name": "ports"}                     // a measurement
```

A reference names an entry the document *carries*, and the validator refuses one
it does not: a citation to a snapshot the document never declared is theatre. It
carries no pointer into the payload — the library does not know a snapshot's
shape, and a pointer it cannot resolve would be the false precision this module
spends its time refusing.

This is additive: a document with only envelope pointers is still valid (the
contract stays 1), and a reader from before the change refuses a reference
loudly rather than reading it as a pointer. The library's minor version is what
carries that.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from datetime import date, datetime
from typing import Any

from .observation import STATUSES
from .snapshot import SHA256_HEX
from .view import CAUSE_KINDS, AuditView, NotEvaluable

# The document shape is versioned too: a reader that does not know this number
# refuses the document rather than guessing which fields to trust.
CONTRACT = 1

# Grype's scale, reused on purpose (SPECS.md §3.1): a report that already prints
# CVE severities must not carry a second scale.
SEVERITIES = ("critical", "high", "medium", "low", "negligible", "unknown")
CONFIDENCES = ("exact", "derived", "uncertain")
OUTCOMES = ("violation", "not_evaluated")

# `<domain>/<slug>`, and it is part of the report's identity: a rename is a new
# rule, because a reader comparing two reports must be able to tell "the rule
# changed" from "the host changed".
_RULE_ID = re.compile(r"^[^/\s]+/[^/\s]+$")

_DOCUMENT_KEYS = {
    "contract",
    "audit_id",
    "analyser",
    "envelope",
    "snapshots",
    "observations",
    "findings",
    "coverage",
}

# Required at the top level. `observations` is not: a rule family that never
# looks from outside produces a document without it, and refusing that would
# break every document ever written.
_REQUIRED_DOCUMENT_KEYS = _DOCUMENT_KEYS - {"observations"}
_FINDING_KEYS = {
    "rule",
    "outcome",
    "severity",
    "confidence",
    "subject",
    "message",
    "evidence",
    "cause",
}
_COVERAGE_KEYS = {
    "rule",
    "evaluated",
    "satisfied",
    "violations",
    "not_evaluated",
    "causes",
}
_SNAPSHOT_KEYS = {"name", "as_of", "sha256"}
_OBSERVATION_KEYS = {"name", "at", "sha256", "method", "vantage", "status"}
_VANTAGE_KEYS = {"address", "asn", "note"}
_EVIDENCE_KINDS = ("snapshot", "observation")


class FindingsError(ValueError):
    """A document this library refuses to interpret.

    `path` is a JSON path into the document (`$.findings[2].severity`), so a
    caller can point at the offending field instead of quoting prose.
    """

    def __init__(self, message: str, path: str = "$") -> None:
        super().__init__(message)
        self.path = path


# -- the objects -------------------------------------------------------------


@dataclass(frozen=True)
class Finding:
    """One judgment about one subject.

    Two constructors, one per outcome, so the invalid combinations cannot be
    written: a violation has a severity and a confidence and no cause; a
    not-evaluated finding has a cause and neither of the other two.
    """

    rule: str
    subject: str
    message: str
    evidence: tuple[Any, ...]  # JSON pointers, or {"kind": …, "name": …}
    outcome: str = "violation"
    severity: str = "unknown"
    confidence: str = "exact"
    cause: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        """Refuse an invalid finding at construction, not at validation time.

        A rule that builds a document and only learns it is invalid after a long
        run has wasted the run — and the shape that `to_dict` silently dropped
        (a severity on a not-evaluated finding) would have disappeared without a
        word. The same invariants are enforced here and in `validate_document`,
        so the two entry points cannot disagree.
        """
        _ensure(
            bool(self.evidence),
            "a finding needs at least one evidence pointer",
            "$.evidence",
        )
        for index, item in enumerate(self.evidence):
            _check_evidence_form(item, f"$.evidence[{index}]")
        _ensure(
            self.outcome in OUTCOMES, f"unknown outcome {self.outcome!r}", "$.outcome"
        )
        if self.outcome == "violation":
            _ensure(self.cause is None, "a violation carries no cause", "$.cause")
            _ensure(
                self.severity in SEVERITIES,
                f"unknown severity {self.severity!r}",
                "$.severity",
            )
            _ensure(
                self.confidence in CONFIDENCES,
                f"unknown confidence {self.confidence!r}",
                "$.confidence",
            )
        else:
            _ensure(
                self.cause is not None,
                "a not_evaluated finding needs a cause",
                "$.cause",
            )
            _ensure(
                self.severity == "unknown" and self.confidence == "exact",
                "a not_evaluated finding carries no severity and no confidence: "
                "there is no fact to be confident about",
                "$.outcome",
            )
            validate_cause(self.cause, "$.cause")

    @classmethod
    def violation(
        cls,
        *,
        rule: str,
        subject: str,
        message: str,
        evidence: Iterable[Any],
        severity: str,
        confidence: str = "exact",
    ) -> Finding:
        return cls(
            rule=rule,
            subject=subject,
            message=message,
            evidence=tuple(evidence),
            outcome="violation",
            severity=severity,
            confidence=confidence,
        )

    @classmethod
    def not_evaluated(
        cls,
        *,
        rule: str,
        subject: str,
        message: str,
        evidence: Iterable[Any],
        cause: NotEvaluable | Mapping[str, Any],
    ) -> Finding:
        raw = cause.to_cause() if isinstance(cause, NotEvaluable) else cause
        return cls(
            rule=rule,
            subject=subject,
            message=message,
            evidence=tuple(evidence),
            outcome="not_evaluated",
            severity="unknown",
            confidence="exact",
            cause=dict(raw),
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "rule": self.rule,
            "outcome": self.outcome,
            "subject": self.subject,
            "message": self.message,
            "evidence": list(self.evidence),
        }
        if self.outcome == "violation":
            out["severity"] = self.severity
            out["confidence"] = self.confidence
        elif self.cause is not None:
            out["cause"] = dict(self.cause)
        return out


@dataclass
class Coverage:
    """One row per rule that was asked to run, including the ones that could not."""

    rule: str
    evaluated: int
    satisfied: int
    violations: int
    not_evaluated: int
    causes: tuple[Mapping[str, Any], ...] = dataclass_field(default_factory=tuple)

    def __post_init__(self) -> None:
        """The counts must add up before the row is written, not after.

        `evaluated` counts the subjects that produced an outcome; the ones that
        could not be judged are a separate population, counted in
        `not_evaluated`. A row whose numbers do not add up is a rule that
        miscounted itself, and it is cheaper to hear about it here.
        """
        _ensure_rule(self.rule)
        for name in ("evaluated", "satisfied", "violations", "not_evaluated"):
            _require_int(getattr(self, name), f"$.{name}")
        _ensure(
            self.evaluated == self.satisfied + self.violations,
            f"evaluated ({self.evaluated}) must equal satisfied + violations "
            f"({self.satisfied} + {self.violations}): the rest were not judged, "
            "and are counted in not_evaluated",
            "$.evaluated",
        )
        if self.not_evaluated > 0:
            _ensure(bool(self.causes), "a gap needs a cause", "$.causes")
        else:
            _ensure(not self.causes, "causes without a gap", "$.causes")
        for cause in self.causes:
            validate_cause(cause, "$.causes")

    @classmethod
    def ran(cls, *, rule: str, satisfied: int, violations: int = 0) -> Coverage:
        return cls(
            rule=rule,
            evaluated=satisfied + violations,
            satisfied=satisfied,
            violations=violations,
            not_evaluated=0,
        )

    @classmethod
    def could_not_run(
        cls, *, rule: str, causes: Iterable[NotEvaluable | Mapping[str, Any]]
    ) -> Coverage:
        typed = tuple(
            c.to_cause() if isinstance(c, NotEvaluable) else dict(c) for c in causes
        )
        if not typed:
            # A row saying "0 evaluated" with no cause is the silent gap this
            # whole design exists to prevent; refusing here beats writing it.
            raise ValueError(
                f"coverage for {rule!r} could not run and gave no cause: an "
                "unexplained gap reads as 'nothing to report'"
            )
        return cls(
            rule=rule,
            evaluated=0,
            satisfied=0,
            violations=0,
            not_evaluated=len(typed),
            causes=typed,
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "rule": self.rule,
            "evaluated": self.evaluated,
            "satisfied": self.satisfied,
            "violations": self.violations,
            "not_evaluated": self.not_evaluated,
        }
        if self.causes:
            out["causes"] = [dict(c) for c in self.causes]
        return out


@dataclass
class FindingsDocument:
    """A whole document, in the shape §3 publishes.

    The provenance is not optional: `analyser` says which code judged, `envelope`
    says which producer and which reader met, and `snapshots` says which dated
    knowledge was allowed to speak. A document missing any of the three is a
    verdict nobody can reproduce.
    """

    audit_id: str
    analyser_id: str
    analyser_version: str
    envelope_schema_version: str
    envelope_probe_version: str
    findings: tuple[Finding, ...] = dataclass_field(default_factory=tuple)
    coverage: tuple[Coverage, ...] = dataclass_field(default_factory=tuple)
    snapshots: tuple[Mapping[str, Any], ...] = dataclass_field(default_factory=tuple)
    observations: tuple[Mapping[str, Any], ...] = dataclass_field(default_factory=tuple)
    contract: int = CONTRACT

    def __post_init__(self) -> None:
        """The provenance is checked where the document is built, too.

        A document is assembled at the end of a run; a rule that mistyped the
        audit id would otherwise be told so only after every other rule had
        finished, and the message would arrive as "invalid document" instead of
        as the one field that is wrong.
        """
        _ensure(
            self.contract == CONTRACT, f"unknown contract {self.contract}", "$.contract"
        )
        _require_str(self.audit_id, "$.audit_id")
        _require_rule_id(self.analyser_id, "$.analyser.id")
        _require_str(self.analyser_version, "$.analyser.version")
        _require_str(self.envelope_schema_version, "$.envelope.schema_version")
        _require_str(self.envelope_probe_version, "$.envelope.probe_version")
        for snapshot in self.snapshots:
            _validate_snapshot(snapshot, "$.snapshots")
        for observation in self.observations:
            _validate_observation(observation, "$.observations")

    def to_dict(self) -> dict[str, Any]:
        """The document, with every array in the order §3.3 prescribes.

        Sorting is not cosmetic: byte-identical output for the same inputs is
        what lets a report be diffed, a document be hashed, and a regression be
        seen as a diff rather than as "the numbers moved".
        """
        findings = sorted(self.findings, key=_finding_key)
        coverage = sorted(self.coverage, key=lambda c: c.rule)
        snapshots = sorted(
            self.snapshots, key=lambda s: (str(s.get("name")), str(s.get("as_of")))
        )
        observations = sorted(self.observations, key=lambda o: str(o.get("name")))
        return {
            "contract": self.contract,
            "audit_id": self.audit_id,
            "analyser": {
                "id": self.analyser_id,
                "version": self.analyser_version,
            },
            "envelope": {
                "schema_version": self.envelope_schema_version,
                "probe_version": self.envelope_probe_version,
            },
            "snapshots": [_ordered_snapshot(s) for s in snapshots],
            "observations": [_ordered_observation(o) for o in observations],
            "findings": [f.to_dict() for f in findings],
            "coverage": [_ordered_coverage(c) for c in coverage],
        }

    def to_json(self) -> str:
        """Canonical JSON: sorted keys, one trailing newline, no timestamp."""
        return json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n"

    def validate(
        self,
        envelope: Mapping[str, Any] | None = None,
        *,
        allow_future_snapshots: bool = False,
    ) -> FindingsDocument:
        """Check this document against §3.4 and return it.

        Passing `self` back keeps the two entry points (`validate_document` and
        `.validate()`) interchangeable, so a caller never has to hold two ideas
        about what validation returns.
        """
        return validate_document(
            self.to_dict(),
            envelope,
            allow_future_snapshots=allow_future_snapshots,
        )


def _ordered_snapshot(snapshot: Mapping[str, Any]) -> dict[str, Any]:
    return {key: snapshot.get(key) for key in ("name", "as_of", "sha256")}


def _ordered_observation(observation: Mapping[str, Any]) -> dict[str, Any]:
    return {
        key: observation[key]
        for key in ("name", "at", "sha256", "method", "vantage", "status")
        if key in observation
    }


def _ordered_coverage(coverage: Coverage) -> dict[str, Any]:
    out = coverage.to_dict()
    if "causes" in out:
        # §3.3: causes sorted by their JSON form, since they have no natural key.
        out["causes"] = sorted(
            out["causes"], key=lambda c: json.dumps(c, sort_keys=True)
        )
    return out


# -- validation --------------------------------------------------------------


def _ensure(condition: bool, message: str, path: str) -> None:
    if not condition:
        raise FindingsError(message, path=path)


def _require_str(value: Any, path: str, minimum: int = 1) -> str:
    _ensure(
        isinstance(value, str), f"must be a string, got {type(value).__name__}", path
    )
    _ensure(len(value) >= minimum, "must not be empty", path)
    return value


def _require_int(value: Any, path: str) -> int:
    # `True` is an `int` in Python and would pass a naive check. A count that
    # is a boolean has been computed by an accident, not by a rule.
    _ensure(
        isinstance(value, int) and not isinstance(value, bool),
        f"must be an integer, got {type(value).__name__}",
        path,
    )
    _ensure(value >= 0, "must be >= 0", path)
    return value


def _require_keys(
    value: Mapping[str, Any], allowed: set[str], required: set[str], path: str
) -> None:
    unknown = sorted(set(value) - allowed)
    _ensure(
        not unknown,
        f"unknown field(s) {unknown}: the document is closed, so an undeclared "
        "field is a contract bug rather than a feature",
        path,
    )
    missing = sorted(required - set(value))
    _ensure(not missing, f"required field(s) {missing} missing", path)


def _ensure_rule(rule: Any) -> None:
    """`<domain>/<slug>`, the one place a rule id is checked."""
    _ensure(
        isinstance(rule, str) and bool(rule),
        "rule must be a non-empty string",
        "$.rule",
    )
    _ensure(
        bool(_RULE_ID.match(rule)),
        f"{rule!r} is not <domain>/<slug>: a rule id is part of the report's "
        "identity, and a rename must read as a new rule",
        "$.rule",
    )


def _require_rule_id(value: Any, path: str) -> str:
    text = _require_str(value, path)
    _ensure(
        bool(_RULE_ID.match(text)),
        f"{text!r} is not <domain>/<slug>: a rule id is part of the report's "
        "identity, and a rename must read as a new rule",
        path,
    )
    return text


def validate_cause(cause: Any, path: str = "$.cause") -> dict[str, Any]:
    """A typed cause (§3.2), in the closed vocabulary, or a refusal.

    `code` on a `collector` cause is optional: a collector skipped with a note
    and no code is real, and minting a code here would make the report claim a
    reason the probe never gave.
    """
    _ensure(isinstance(cause, Mapping), "cause must be an object", path)
    kind = cause.get("kind")
    _ensure(
        kind in CAUSE_KINDS,
        f"unknown cause kind {kind!r}: expected one of {list(CAUSE_KINDS)}",
        path,
    )
    if kind == "collector":
        _require_keys(cause, {"kind", "collector", "code"}, {"kind", "collector"}, path)
        _require_str(cause["collector"], f"{path}.collector")
        if "code" in cause:
            _require_str(cause["code"], f"{path}.code")
    elif kind == "probe_version":
        _require_keys(
            cause, {"kind", "required", "found"}, {"kind", "required", "found"}, path
        )
        _require_str(cause["required"], f"{path}.required")
        _require_str(cause["found"], f"{path}.found")
    elif kind in ("snapshot", "observation"):
        _require_keys(
            cause, {"kind", "name", "reason"}, {"kind", "name", "reason"}, path
        )
        _require_str(cause["name"], f"{path}.name")
        _require_str(cause["reason"], f"{path}.reason")
    else:  # field
        _require_keys(cause, {"kind", "pointer"}, {"kind", "pointer"}, path)
        pointer = _require_str(cause["pointer"], f"{path}.pointer")
        _ensure(
            pointer.startswith("/"),
            f"{pointer!r} is not a JSON pointer: it must start with '/'",
            f"{path}.pointer",
        )
    return dict(cause)


def _parse_date(value: str, path: str) -> date:
    """`YYYY-MM-DD`, and nothing looser: `as_of` is a date, not a timestamp."""
    _ensure(isinstance(value, str), "must be a string", path)
    _ensure(
        len(value) == 10,
        f"{value!r} is not a date (YYYY-MM-DD): a snapshot is dated, not timed, "
        "and a timestamp here would suggest a precision the archive does not have",
        path,
    )
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise FindingsError(f"{value!r} is not a date: {exc}", path=path) from exc


def _audit_date(envelope: AuditView, path: str) -> date:
    finished = envelope.finished_at
    _ensure(
        finished is not None,
        "the envelope carries no audit.finished_at, so 'no future knowledge was "
        "used' cannot be checked",
        path,
    )
    try:
        # The probe writes RFC 3339 UTC (`…Z`), which `fromisoformat` parses
        # directly since 3.11 — the floor of this package (SPECS §10.3).
        return datetime.fromisoformat(str(finished)).date()
    except ValueError as exc:
        raise FindingsError(
            f"audit.finished_at {finished!r} is not ISO-8601: {exc}",
            path=path,
        ) from exc


def _validate_snapshot(snapshot: Any, path: str) -> dict[str, Any]:
    _ensure(isinstance(snapshot, Mapping), "snapshot must be an object", path)
    _require_keys(snapshot, _SNAPSHOT_KEYS, _SNAPSHOT_KEYS, path)
    name = _require_str(snapshot["name"], f"{path}.name")
    as_of = _parse_date(snapshot["as_of"], f"{path}.as_of")
    sha = _require_str(snapshot["sha256"], f"{path}.sha256")
    _ensure(
        bool(SHA256_HEX.match(sha)),
        f"{sha!r} is not a sha256: a truncated hash in a provenance record "
        "cannot be verified, so it is a claim rather than a provenance",
        f"{path}.sha256",
    )
    return {"name": name, "as_of": as_of.isoformat(), "sha256": sha.lower()}


def _validate_observation(entry: Any, path: str) -> dict[str, Any]:
    _ensure(isinstance(entry, Mapping), "observation must be an object", path)
    _require_keys(entry, _OBSERVATION_KEYS, {"name", "at", "sha256"}, path)
    name = _require_str(entry["name"], f"{path}.name")
    at = _require_str(entry["at"], f"{path}.at")
    _ensure(
        "T" in at,
        f"{at!r} is a date, not a timestamp: a measurement is taken at an instant, "
        "and a report that says 'scanned on 2026-11-29' hides the hour it needed",
        f"{path}.at",
    )
    try:
        # A timestamp, not a date: a measurement is taken at an instant, and a
        # report that says "scanned on 2026-11-29" is hiding the hour it needed.
        # The probe's `…Z` parses natively since 3.11, this package's floor.
        datetime.fromisoformat(at)
    except ValueError as exc:
        raise FindingsError(
            f"{at!r} is not an ISO-8601 timestamp: {exc}", path=f"{path}.at"
        ) from exc
    sha = _require_str(entry["sha256"], f"{path}.sha256")
    _ensure(
        bool(SHA256_HEX.match(sha)),
        f"{sha!r} is not a sha256: a measurement nobody can re-fetch must be "
        "reproducible from the record, and a truncated hash is not",
        f"{path}.sha256",
    )
    out: dict[str, Any] = {"name": name, "at": at, "sha256": sha.lower()}
    if "method" in entry:
        out["method"] = _require_str(entry["method"], f"{path}.method")
    if "vantage" in entry:
        # Where the measurement was taken. A snapshot carries `as_of` in the
        # document for the same reason: provenance a reader must not have to
        # fetch an archive to learn. Optional, so an older document stays valid
        # and byte-identical.
        out["vantage"] = _validate_vantage(entry["vantage"], f"{path}.vantage")
    if "status" in entry:
        # The record's own four words, imported from `observation`: a copy here
        # would be a second vocabulary for one measurement. It matters on its
        # own because a `partial` measurement and an `ok` one can support
        # different confidences.
        status = _require_str(entry["status"], f"{path}.status")
        _ensure(
            status in STATUSES,
            f"unknown status {status!r}: expected one of {list(STATUSES)}",
            f"{path}.status",
        )
        out["status"] = status
    return out


def _validate_vantage(entry: Any, path: str) -> dict[str, Any]:
    """From where a measurement was taken: an address, and what a lookup added."""
    _ensure(isinstance(entry, Mapping), "vantage must be an object", path)
    _require_keys(entry, _VANTAGE_KEYS, {"address"}, path)
    out: dict[str, Any] = {"address": _require_str(entry["address"], f"{path}.address")}
    if "asn" in entry:
        asn = entry["asn"]
        # `True` is an `int` in Python: a boolean where the schema promises a
        # number is a contract gap, not an ASN of 1.
        _ensure(
            asn is None
            or (isinstance(asn, int) and not isinstance(asn, bool) and asn >= 0),
            f"{asn!r} is not an ASN: a non-negative integer, or null when the "
            "lookup was not made. 0 is not 'unknown'",
            f"{path}.asn",
        )
        out["asn"] = asn
    if "note" in entry:
        note = entry["note"]
        _ensure(
            note is None or isinstance(note, str),
            f"{note!r} is not a note: a string, or null",
            f"{path}.note",
        )
        out["note"] = note
    return out


def _check_evidence_form(item: Any, path: str) -> None:
    """The shape of one evidence item: a pointer, or a reference by name.

    No context here on purpose — this runs at construction as well as at
    validation, so a rule cannot build a finding its own validator will reject.
    """
    if isinstance(item, str):
        _ensure(
            item.startswith("/"),
            f"{item!r} is not a JSON pointer: it must start with '/'",
            path,
        )
        return
    _ensure(
        isinstance(item, Mapping),
        f"evidence must be a JSON pointer or a reference object, got "
        f"{type(item).__name__}",
        path,
    )
    _require_keys(item, {"kind", "name"}, {"kind", "name"}, path)
    _ensure(
        item["kind"] in _EVIDENCE_KINDS,
        f"unknown evidence kind {item['kind']!r}: expected one of "
        f"{list(_EVIDENCE_KINDS)}",
        f"{path}.kind",
    )
    _require_str(item["name"], f"{path}.name")


def _validate_evidence(
    item: Any,
    path: str,
    envelope: AuditView | None,
    known: Mapping[str, Mapping[str, Any]],
) -> Any:
    _check_evidence_form(item, path)
    if isinstance(item, str):
        if envelope is not None:
            try:
                envelope.field(item)
            except NotEvaluable as exc:
                raise FindingsError(
                    f"evidence pointer does not resolve in the envelope: {exc}",
                    path=path,
                ) from exc
        return item
    kind = str(item["kind"])
    name = str(item["name"])
    _ensure(
        name in known[kind],
        f"the document carries no {kind} named {name!r}: a citation to something "
        "it does not declare cannot be checked, which makes it decoration",
        f"{path}.name",
    )
    return {"kind": kind, "name": name}


def _evidence_key(item: Any) -> str:
    """A total order over two kinds of evidence, for §3.3's sorting."""
    return item if isinstance(item, str) else f"{item['kind']}:{item['name']}"


def _finding_key(finding: Finding) -> tuple[str, str, tuple[str, ...]]:
    return (
        finding.rule,
        finding.subject,
        tuple(_evidence_key(i) for i in finding.evidence),
    )


def _validate_finding(
    finding: Any,
    path: str,
    envelope: AuditView | None,
    known: Mapping[str, Mapping[str, Any]],
) -> Finding:
    _ensure(isinstance(finding, Mapping), "finding must be an object", path)
    _require_keys(
        finding,
        _FINDING_KEYS,
        {"rule", "outcome", "subject", "message", "evidence"},
        path,
    )
    rule = _require_rule_id(finding["rule"], f"{path}.rule")
    outcome = finding["outcome"]
    _ensure(
        outcome in OUTCOMES,
        f"outcome {outcome!r} is not one of {list(OUTCOMES)}",
        f"{path}.outcome",
    )
    subject = _require_str(finding["subject"], f"{path}.subject")
    message = _require_str(finding["message"], f"{path}.message")

    evidence = finding["evidence"]
    _ensure(
        isinstance(evidence, list) and evidence,
        "evidence must be a non-empty array: a finding without evidence is an "
        "opinion dressed as a fact",
        f"{path}.evidence",
    )
    pointers: list[Any] = [
        _validate_evidence(item, f"{path}.evidence[{index}]", envelope, known)
        for index, item in enumerate(evidence)
    ]

    if outcome == "violation":
        _ensure(
            "cause" not in finding,
            "a violation carries no cause: a cause explains a failure to "
            "evaluate, not a judgment about the host",
            f"{path}.cause",
        )
        _ensure("severity" in finding, "a violation must carry a severity", path)
        severity = finding["severity"]
        _ensure(
            severity in SEVERITIES,
            f"severity {severity!r} is not one of {list(SEVERITIES)}: a severity "
            "outside the scale sorts nowhere and disappears from every threshold",
            f"{path}.severity",
        )
        _ensure("confidence" in finding, "a violation must carry a confidence", path)
        confidence = finding["confidence"]
        _ensure(
            confidence in CONFIDENCES,
            f"confidence {confidence!r} is not one of {list(CONFIDENCES)}",
            f"{path}.confidence",
        )
        return Finding(
            rule=rule,
            subject=subject,
            message=message,
            evidence=tuple(pointers),
            outcome="violation",
            severity=severity,
            confidence=confidence,
        )

    # not_evaluated
    _ensure(
        "cause" in finding,
        "a not_evaluated finding must carry a typed cause: without one it is "
        "indistinguishable from a rule that forgot to run",
        f"{path}.cause",
    )
    _ensure(
        "severity" not in finding and "confidence" not in finding,
        "a not_evaluated finding carries no severity and no confidence: there is "
        "no fact to be confident about",
        path,
    )
    cause = validate_cause(finding["cause"], f"{path}.cause")
    return Finding(
        rule=rule,
        subject=subject,
        message=message,
        evidence=tuple(pointers),
        outcome="not_evaluated",
        cause=cause,
    )


def _validate_coverage(row: Any, path: str) -> Coverage:
    _ensure(isinstance(row, Mapping), "coverage row must be an object", path)
    _require_keys(
        row,
        _COVERAGE_KEYS,
        {"rule", "evaluated", "satisfied", "violations", "not_evaluated"},
        path,
    )
    rule = _require_rule_id(row["rule"], f"{path}.rule")
    counts = {
        key: _require_int(row[key], f"{path}.{key}")
        for key in ("evaluated", "satisfied", "violations", "not_evaluated")
    }
    causes_raw = row.get("causes", [])
    _ensure(isinstance(causes_raw, list), "causes must be an array", f"{path}.causes")
    causes = tuple(
        validate_cause(cause, f"{path}.causes[{index}]")
        for index, cause in enumerate(causes_raw)
    )
    # `evaluated` counts the subjects that produced an outcome; the ones that
    # could not be judged are a separate population, counted on their own. That
    # is the reading the two published examples force (`evaluated: 0` with
    # `not_evaluated: 1`), and it is the cross-check that catches a rule which
    # forgets to count what it skipped.
    _ensure(
        counts["evaluated"] == counts["satisfied"] + counts["violations"],
        f"evaluated ({counts['evaluated']}) must equal satisfied + violations "
        f"({counts['satisfied']} + {counts['violations']}): the rest were not "
        "judged, and are counted in not_evaluated",
        f"{path}.evaluated",
    )
    if counts["not_evaluated"] > 0:
        _ensure(
            bool(causes),
            "a coverage row with not_evaluated > 0 must say why, in causes: an "
            "unexplained gap is indistinguishable from a bug",
            f"{path}.causes",
        )
    else:
        _ensure(
            not causes,
            "a coverage row with nothing unevaluated carries no cause",
            f"{path}.causes",
        )
    return Coverage(
        rule=rule,
        evaluated=counts["evaluated"],
        satisfied=counts["satisfied"],
        violations=counts["violations"],
        not_evaluated=counts["not_evaluated"],
        causes=causes,
    )


def validate_document(
    document: Mapping[str, Any] | str,
    envelope: Mapping[str, Any] | None = None,
    *,
    allow_future_snapshots: bool = False,
) -> FindingsDocument:
    """Validate a findings document, or raise `FindingsError`.

    `envelope` is optional and enables the two checks that need it: every
    evidence pointer must resolve, and no snapshot may be dated after
    `audit.finished_at` — unless `allow_future_snapshots`, in which case the
    caller has taken responsibility for marking the facts `derived` and
    publishing the gap (SPECS.md §5.1). The library cannot check that it did;
    it can only refuse by default.
    """
    if isinstance(document, str):
        try:
            document = json.loads(document)
        except json.JSONDecodeError as exc:
            raise FindingsError(f"not JSON: {exc}") from exc

    _ensure(isinstance(document, Mapping), "document must be a JSON object", "$")
    _require_keys(document, _DOCUMENT_KEYS, _REQUIRED_DOCUMENT_KEYS, "$")

    contract = document["contract"]
    _ensure(
        isinstance(contract, int) and not isinstance(contract, bool),
        f"contract must be an integer, got {type(contract).__name__}",
        "$.contract",
    )
    _ensure(
        contract == CONTRACT,
        f"unknown contract {contract}: this build implements contract {CONTRACT} "
        "only, and the document shape is versioned for exactly this reason",
        "$.contract",
    )

    audit_id = _require_str(document["audit_id"], "$.audit_id")

    analyser = document["analyser"]
    _ensure(isinstance(analyser, Mapping), "analyser must be an object", "$.analyser")
    _require_keys(analyser, {"id", "version"}, {"id", "version"}, "$.analyser")
    analyser_id = _require_rule_id(analyser["id"], "$.analyser.id")
    analyser_version = _require_str(analyser["version"], "$.analyser.version")

    provenance = document["envelope"]
    _ensure(
        isinstance(provenance, Mapping),
        "envelope must be an object",
        "$.envelope",
    )
    _require_keys(
        provenance,
        {"schema_version", "probe_version"},
        {"schema_version", "probe_version"},
        "$.envelope",
    )
    schema_version = _require_str(
        provenance["schema_version"], "$.envelope.schema_version"
    )
    probe_version = _require_str(
        provenance["probe_version"], "$.envelope.probe_version"
    )

    raw_snapshots = document["snapshots"]
    _ensure(
        isinstance(raw_snapshots, list), "snapshots must be an array", "$.snapshots"
    )
    snapshots = [
        _validate_snapshot(snapshot, f"$.snapshots[{index}]")
        for index, snapshot in enumerate(raw_snapshots)
    ]
    named = [s["name"] for s in snapshots]
    duplicates = sorted({name for name in named if named.count(name) > 1})
    _ensure(
        not duplicates,
        f"snapshot name(s) {duplicates} appear more than once: two dated copies of "
        "one name make 'which one judged' unanswerable",
        "$.snapshots",
    )

    view = AuditView(envelope) if envelope is not None else None

    if view is not None:
        # Provenance is copied from the envelope, never normalised: a document
        # that quotes a different audit id, probe or schema than the envelope it
        # was checked against is a verdict about something else, and this is the
        # one place where "which audit did you judge" can still be caught.
        for pointer, claimed, label in (
            ("/audit/id", audit_id, ("$.audit_id", "audit id")),
            (
                "/probe/version",
                probe_version,
                ("$.envelope.probe_version", "probe version"),
            ),
            (
                "/schema_version",
                schema_version,
                ("$.envelope.schema_version", "schema version"),
            ),
        ):
            found = view.maybe(pointer)
            _ensure(
                found is not None,
                f"the envelope carries no {pointer}, so the claimed {label[1]} "
                "cannot be checked",
                label[0],
            )
            _ensure(
                str(found) == claimed,
                f"the document claims {label[1]} {claimed!r} but the envelope says "
                f"{found!r}: a report must quote the producer it was given",
                label[0],
            )

        finished = _audit_date(view, "$.envelope.audit.finished_at")
        if not allow_future_snapshots:
            for index, snapshot in enumerate(snapshots):
                as_of = date.fromisoformat(snapshot["as_of"])
                _ensure(
                    as_of <= finished,
                    f"snapshot {snapshot['name']} is dated {as_of} but the audit "
                    f"finished {finished}: judging the past with the future makes "
                    "a withdrawn fact look like a false positive",
                    f"$.snapshots[{index}].as_of",
                )

    raw_observations = document.get("observations", [])
    _ensure(
        isinstance(raw_observations, list),
        "observations must be an array",
        "$.observations",
    )
    observations = [
        _validate_observation(entry, f"$.observations[{index}]")
        for index, entry in enumerate(raw_observations)
    ]
    observed = [entry["name"] for entry in observations]
    duplicates = sorted({name for name in observed if observed.count(name) > 1})
    _ensure(
        not duplicates,
        f"observation name(s) {duplicates} appear more than once: two records of "
        "one name make 'which one measured it' unanswerable",
        "$.observations",
    )

    # What evidence may cite: the document's own declarations, nothing else.
    known: dict[str, dict[str, Any]] = {
        "snapshot": {entry["name"]: entry for entry in snapshots},
        "observation": {entry["name"]: entry for entry in observations},
    }

    raw_findings = document["findings"]
    _ensure(isinstance(raw_findings, list), "findings must be an array", "$.findings")
    findings = tuple(
        _validate_finding(finding, f"$.findings[{index}]", view, known)
        for index, finding in enumerate(raw_findings)
    )

    raw_coverage = document["coverage"]
    _ensure(isinstance(raw_coverage, list), "coverage must be an array", "$.coverage")
    coverage = tuple(
        _validate_coverage(row, f"$.coverage[{index}]")
        for index, row in enumerate(raw_coverage)
    )
    rules = [row.rule for row in coverage]
    _ensure(
        len(rules) == len(set(rules)),
        f"coverage has more than one row for {sorted({r for r in rules if rules.count(r) > 1})}: "
        "one rule, one row, or the counts double",
        "$.coverage",
    )

    # §3.4: coverage.violations must equal the *violation* findings for that
    # rule — a cross-check, in the spirit of the probe cross-checking its own
    # tally. `not_evaluated` is not compared by equality on purpose: coverage is
    # the authority on how many subjects could not be judged, and a rule may
    # summarise thirteen gaps in one row without writing thirteen findings. What
    # is refused is the reverse lie: a not-evaluated finding next to a row that
    # claims everything was judged.
    by_rule: dict[str, list[Finding]] = {}
    for finding in findings:
        by_rule.setdefault(finding.rule, []).append(finding)
    accounted = {row.rule: row for row in coverage}
    for rule, items in by_rule.items():
        _ensure(
            rule in accounted,
            f"rule {rule!r} produced findings but has no coverage row: coverage is "
            "part of the result, and an unaccounted rule is a rule nobody can "
            "audit",
            "$.coverage",
        )
        violations = [item for item in items if item.outcome == "violation"]
        _ensure(
            accounted[rule].violations == len(violations),
            f"coverage for {rule!r} counts {accounted[rule].violations} violation(s) "
            f"but the document holds {len(violations)}: one of the two is lying",
            "$.coverage",
        )
        if len(violations) != len(items):
            _ensure(
                accounted[rule].not_evaluated > 0,
                f"rule {rule!r} reports a subject it could not evaluate, but its "
                "coverage row says not_evaluated: 0",
                "$.coverage",
            )

    return FindingsDocument(
        audit_id=audit_id,
        analyser_id=analyser_id,
        analyser_version=analyser_version,
        envelope_schema_version=schema_version,
        envelope_probe_version=probe_version,
        # Sorted here as well as in `to_dict`: a caller holding the typed object
        # and a caller holding the JSON must see the same order, or a test that
        # passes on one fails on the other for a reason nobody can name.
        findings=tuple(sorted(findings, key=_finding_key)),
        coverage=tuple(sorted(coverage, key=lambda c: c.rule)),
        snapshots=tuple(sorted(snapshots, key=lambda s: (s["name"], s["as_of"]))),
        observations=tuple(sorted(observations, key=lambda o: o["name"])),
        contract=contract,
    )
