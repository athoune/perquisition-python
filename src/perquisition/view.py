"""The typed view over one validated envelope (SPECS.md §2.1).

A rule reads facts, and a fact is only worth reading if "I could not read it" and
"it is null" are different answers. That is the whole point of this module, and
it is one accessor rule:

- `field(pointer)` **raises** `NotEvaluable` when the path does not exist — a
  missing key is a contract gap, and a rule that silently reads it as `None`
  reports "clean" on a host it could not read;
- `field(pointer)` returns `None` when the document holds an explicit `null` —
  that is the probe's published "unknown", a fact to interpret, not a gap;
- `maybe(pointer)` returns `None` for both, and is the permissive accessor on
  purpose: the choice stays visible in review, so that the day someone writes
  `field(...) or 0` the diff says so.

Two more decisions:

- **The view does not re-validate.** It is built from `parse_envelope`'s output;
  running the schema a second time per rule would be a second opinion about the
  envelope, and the second opinion is the one that drifts.
- **`requires` is checked here, once.** A rule that compares versions itself
  gets it wrong once and then runs on a probe that never had the field. The
  check returns the causes instead of raising, so a caller can turn "this rule
  could not run" into a coverage row rather than a traceback.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from . import semver

# The probe's four statuses, and the subset a rule can work from. A `partial`
# collector answered; what it missed is the rule's business, not this module's.
USABLE_STATUSES = ("ok", "partial")

# Closed vocabulary of causes (SPECS.md §3.2). A cause outside it sorts nowhere
# and disappears from every report, which is why the document validator refuses
# it rather than trusting whoever built it.
#
# `observation` is the fifth kind, and it exists because the audit is not the
# only source of facts: a rule that needed a port state measured from outside
# could previously say "no snapshot" or "no collector" for a gap that was
# neither, and a cause that lies about its kind is worse than no cause.
CAUSE_KINDS = ("collector", "probe_version", "snapshot", "observation", "field")


class NotEvaluable(Exception):
    """A fact a rule needed could not be read, with a typed cause.

    The exception is the accessor's; the cause is the findings document's. They
    are the same object so the reason a rule could not judge travels with it, in
    the vocabulary the report already reads.
    """

    def __init__(self, cause: Mapping[str, Any]) -> None:
        self.cause = dict(cause)
        kind = self.cause.get("kind")
        if kind not in CAUSE_KINDS:
            raise ValueError(
                f"unknown cause kind {kind!r}: expected one of {CAUSE_KINDS}"
            )
        super().__init__(_describe(self.cause))

    @property
    def kind(self) -> str:
        return str(self.cause["kind"])

    def to_cause(self) -> dict[str, Any]:
        """The cause as the findings document carries it."""
        return dict(self.cause)

    # -- constructors: one per kind, so a hand-built dict cannot drift --------

    @classmethod
    def field(cls, pointer: str) -> NotEvaluable:
        return cls({"kind": "field", "pointer": pointer})

    @classmethod
    def collector(cls, name: str, code: str | None = None) -> NotEvaluable:
        # `code` is copied from the probe’s closed list, never minted. A skip
        # explained by a note alone carries no code, and inventing one here
        # would make the report claim a reason the probe never gave.
        cause: dict[str, Any] = {"kind": "collector", "collector": name}
        if code is not None:
            cause["code"] = code
        return cls(cause)

    @classmethod
    def probe_version(cls, required: str, found: str) -> NotEvaluable:
        return cls({"kind": "probe_version", "required": required, "found": found})

    @classmethod
    def snapshot(cls, name: str, reason: str) -> NotEvaluable:
        return cls({"kind": "snapshot", "name": name, "reason": reason})

    @classmethod
    def observation(cls, name: str, reason: str) -> NotEvaluable:
        """A measurement that was not taken — `name` is the check, not the tool.

        `name` is `ports`, `dns`, `tls`, `path` or `index`: the *measurement*,
        because that is what a rule asked for and did not get. Which binary
        produced it belongs in the observation record, not in a cause.
        """
        return cls({"kind": "observation", "name": name, "reason": reason})


def _describe(cause: Mapping[str, Any]) -> str:
    kind = cause.get("kind")
    if kind == "field":
        return f"field {cause.get('pointer')}: the envelope has no such path"
    if kind == "collector":
        code = cause.get("code")
        suffix = f" ({code})" if code else ""
        return f"collector {cause.get('collector')} could not be used{suffix}"
    if kind == "probe_version":
        return f"probe {cause.get('found')} does not satisfy {cause.get('required')}"
    if kind == "snapshot":
        return f"snapshot {cause.get('name')}: {cause.get('reason')}"
    if kind == "observation":
        return f"observation {cause.get('name')}: {cause.get('reason')}"
    return f"not evaluable: {dict(cause)}"


def _unescape(token: str) -> str:
    # RFC 6901: `~1` is `/` and `~0` is `~`, in that order — the reverse order
    # turns `~01` into `/1`, which is the classic way to lose a key.
    return token.replace("~1", "/").replace("~0", "~")


def resolve_pointer(document: Any, pointer: str) -> Any:
    """Resolve an RFC 6901 JSON pointer, or raise `NotEvaluable(kind="field")`.

    `""` is the whole document. A list index must be a number: `-` (the
    append marker of JSON Patch, not of JSON Pointer) does not resolve, because
    a pointer that names a position that does not exist must not read as "the
    end of the list".
    """
    if not isinstance(pointer, str):
        raise TypeError(f"pointer must be a string, got {type(pointer).__name__}")
    if pointer == "":
        return document
    if not pointer.startswith("/"):
        raise NotEvaluable.field(pointer)
    node: Any = document
    for raw in pointer[1:].split("/"):
        token = _unescape(raw)
        if isinstance(node, Mapping):
            if token not in node:
                raise NotEvaluable.field(pointer)
            node = node[token]
        elif isinstance(node, (list, tuple)):
            if not token.isdigit():
                raise NotEvaluable.field(pointer)
            index = int(token)
            if index >= len(node):
                raise NotEvaluable.field(pointer)
            node = node[index]
        else:
            # A scalar has no children: the path is a contract gap, not a null.
            raise NotEvaluable.field(pointer)
    return node


class CollectorView:
    """One `results.<name>` entry: its status, and its `data` behind a pointer."""

    def __init__(self, name: str, result: Mapping[str, Any]) -> None:
        self.name = name
        self._result = result

    @property
    def status(self) -> str:
        return str(self._result.get("status"))

    @property
    def duration_ms(self) -> int | None:
        value = self._result.get("duration_ms")
        return value if isinstance(value, int) else None

    @property
    def error(self) -> Mapping[str, Any] | None:
        """The probe's structured error, or `None`. Its `code` is copied, never
        minted: an unknown code is legitimate and reported verbatim."""
        value = self._result.get("error")
        return value if isinstance(value, Mapping) else None

    @property
    def notes(self) -> tuple[Mapping[str, Any], ...]:
        value = self._result.get("notes")
        return tuple(value) if isinstance(value, list) else ()

    @property
    def data(self) -> Any:
        """The collector's payload. `None` is a published fact (skipped, error),
        and the envelope schema guarantees the key is present."""
        return self._result.get("data")

    @property
    def usable(self) -> bool:
        return self.status in USABLE_STATUSES

    def field(self, pointer: str = "") -> Any:
        """A fact inside `data`, by pointer relative to that object."""
        return resolve_pointer(self.data, pointer)

    def maybe(self, pointer: str = "") -> Any | None:
        try:
            return self.field(pointer)
        except NotEvaluable:
            return None

    def cause(self) -> dict[str, Any]:
        """This collector, as a published cause — code when the probe gave one."""
        error = self.error
        code = None
        if error is not None and isinstance(error.get("code"), str):
            code = error["code"]
        return NotEvaluable.collector(self.name, code).to_cause()

    def require_usable(self) -> CollectorView:
        """Raise `NotEvaluable` unless the collector answered (ok or partial)."""
        if not self.usable:
            raise NotEvaluable(self.cause())
        return self


class AuditView:
    """The read-only view a rule is given, built from a validated envelope."""

    def __init__(self, envelope: Mapping[str, Any]) -> None:
        self._envelope = envelope

    # -- envelope-level facts -------------------------------------------------

    @property
    def envelope(self) -> Mapping[str, Any]:
        return self._envelope

    @property
    def schema_version(self) -> str:
        return str(self.field("/schema_version"))

    @property
    def probe_version(self) -> str:
        return str(self.field("/probe/version"))

    @property
    def audit(self) -> Mapping[str, Any]:
        return self.field("/audit")

    @property
    def audit_id(self) -> str:
        return str(self.audit["id"])

    @property
    def hostname(self) -> str | None:
        value = self.audit.get("hostname")
        return value if isinstance(value, str) else None

    @property
    def finished_at(self) -> str | None:
        """Raw ISO-8601 from the probe. Parsed by whoever needs a date, not here:
        the envelope schema types it as a string, and a view that refuses an
        audit over its timestamp would refuse one the loader accepted."""
        value = self.audit.get("finished_at")
        return value if isinstance(value, str) else None

    @property
    def results(self) -> Mapping[str, Any]:
        return self.field("/results")

    def collectors(self) -> Iterable[str]:
        """The collectors this audit carries, in envelope order."""
        return tuple(self.results)

    def has_collector(self, name: str) -> bool:
        return name in self.results

    def collector(self, name: str) -> CollectorView:
        """A collector's result. An absent one is a *field* cause, not a
        fabricated `skipped`: the collector was never asked, and the schema says
        `audit.requested` is the authority on selection."""
        if name not in self.results:
            raise NotEvaluable.field(f"/results/{name}")
        return CollectorView(name, self.results[name])

    # -- facts, by pointer ----------------------------------------------------

    def field(self, pointer: str) -> Any:
        """Resolve an absolute pointer; raises when the path does not exist."""
        return resolve_pointer(self._envelope, pointer)

    def maybe(self, pointer: str) -> Any | None:
        """Resolve an absolute pointer, `None` when absent *or* null."""
        try:
            return self.field(pointer)
        except NotEvaluable:
            return None

    # -- gates ---------------------------------------------------------------

    def check_requires(self, requires: Mapping[str, Any]) -> list[NotEvaluable]:
        """Every reason this audit cannot satisfy `requires`, or `[]`.

        `{"probe": ">=0.3.0", "collectors": ["ip"], "present": ["auditd"]}`.
        Every key is optional; an unknown key raises, because a typo'd
        requirement would silently disable the gate it was meant to install.

        The two collector keys ask two different questions, and a rule picks the
        one its judgment rests on:

        - `collectors` — the collector **answered usably** (`ok` or `partial`).
          A `partial` one passes: it answered, and whether the missing part
          touches a given rule is the rule's judgment. That is what the
          three-test triad exists for.
        - `present` — the audit **carries** the collector, whatever it answered.
          A `skipped` or `error` result satisfies it. A rule whose subject is
          the absence the probe published ("no audit configuration here") would
          otherwise be gated out by the very answer it exists to report.

        A collector the audit never carried is a `field` cause under both keys:
        "never asked" is not "answered nothing" (§2.1), and `audit.requested` is
        the authority on selection. `collectors` is the stronger key; a name in
        both is reported once.
        """
        unknown = set(requires) - {"probe", "collectors", "present"}
        if unknown:
            raise ValueError(
                f"unknown requirement keys {sorted(unknown)}: "
                "supported keys are 'probe', 'collectors' and 'present'"
            )
        causes: list[NotEvaluable] = []
        specifier = requires.get("probe")
        if specifier is not None:
            found = self.probe_version
            # A malformed specifier is a bug in the rule, not a fact about the
            # host: it raises instead of being reported as not-evaluable.
            if not semver.satisfies(found, str(specifier)):
                causes.append(NotEvaluable.probe_version(str(specifier), found))
        usable = {str(name) for name in requires.get("collectors", ())}
        for name in requires.get("present", ()):
            if str(name) not in usable and not self.has_collector(str(name)):
                causes.append(NotEvaluable.field(f"/results/{name}"))
        for name in requires.get("collectors", ()):
            try:
                collector = self.collector(str(name))
            except NotEvaluable as exc:
                causes.append(exc)
                continue
            if not collector.usable:
                causes.append(NotEvaluable(collector.cause()))
        return causes
