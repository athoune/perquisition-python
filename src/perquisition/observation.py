"""Read the observation record behind `observations[].sha256` (SPECS.md §2.2).

A findings document can *cite* an outside measurement — `observations[]` carries
`{name, at, sha256}` and evidence can reference it by name — but the cited file
had no reader here, so the digest was a claim nobody could check and every
consumer wrote its own parser. This module is that reader, and the citation
becomes checkable: `sha256_of` hashes the archived bytes, the same bytes the
document recorded.

**This is the one contract this package authors rather than vendors.** Every
other shape here comes from the probe: its schema is copied at a tag and the
library only consumes it. The observation record has no such upstream — its
producer is a consumer tool that *depends on this library* — so putting the
source of truth with the producer would be the private format both projects
refuse. The price is stated where it is paid: this package cannot test the
producer, and the fixture that closes that gap must come from a real run.

Three decisions, and each is the reason a reader might expect something else:

- **The schema does not describe `results[*].data`**, exactly as the envelope's
  does not describe a collector's `data`. A validated record is a well-formed
  measurement, not a validated set of facts; the payload is the producer's spec.
- **A missing path inside a check is an `observation` cause, not a `field` one.**
  A `field` cause points into the *envelope* (§3.2), and the record is not part
  of the document the report ships: that pointer would resolve nowhere. The
  `observation` kind exists for "the outside fact could not be read", so it
  carries the check's name and the path in its reason.
- **The header is read directly, not through a pointer accessor.** Every field
  that is not `data` is schema-guaranteed, and a record-level accessor would
  have to invent a name for its cause: `observation` needs a check, and the
  header belongs to none. `check(name).field(pointer)` is where the accessor
  rule lives, because `data` is the only part the schema leaves open.

The digest is over **bytes as archived**, never a re-serialization:
`:func:`sha256_of` takes `bytes` and refuses `str`, because encoding a string is
a decision the caller must make visibly — two producers that pretty-print
differently would otherwise publish two digests for one record.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from datetime import datetime
from importlib import resources
from typing import Any

import jsonschema

from .view import NotEvaluable, resolve_pointer

#: The probe's four statuses, and the subset a rule can work from. Imported
#: nowhere else on purpose: this module owns the copy, and the findings document
#: imports it for `observations[].status`, so there is one list of four words.
STATUSES = ("ok", "partial", "error", "skipped")
USABLE_STATUSES = ("ok", "partial")

SCHEMA_NAME = "schema/observation.schema.json"

_SEMVER = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")


class ObservationError(ValueError):
    """The payload is not an observation record this build can interpret.

    `path` is a JSON path into the record (`$.results.ports.status`), so a
    caller can point at the offending field instead of quoting prose.
    """

    def __init__(self, message: str, path: str = "$") -> None:
        super().__init__(message)
        self.path = path


def _schema() -> dict[str, Any]:
    """Load the authored schema. Read once per call: it is frozen and small."""
    text = (
        resources.files(__package__).joinpath(SCHEMA_NAME).read_text(encoding="utf-8")
    )
    return json.loads(text)


def supported_observation_major() -> int:
    """The observation major this build understands, as declared by the schema.

    Read *from the schema* rather than kept in a constant beside it: a copied
    major and a declared one are two truths, and the day they disagree the code
    reads a document it does not understand.
    """
    return int(_schema()["x-observation-major"])


def sha256_of(payload: bytes) -> str:
    """The digest of archived bytes — what `observations[].sha256` must equal.

    Bytes only. A `str` would make the encoding an invisible decision at the one
    point where the citation has to reproduce exactly, and a document that was
    re-serialized before hashing is a different document whose digest no longer
    matches the file on disk.
    """
    if not isinstance(payload, bytes):
        raise TypeError(
            "sha256_of hashes archived bytes, got "
            f"{type(payload).__name__}: encode the file's bytes, never a "
            "re-serialization of the document"
        )
    return hashlib.sha256(payload).hexdigest()


def parse_observation(text: str) -> ObservationView:
    """Parse a record from the text of its file and validate it."""
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ObservationError(f"not JSON: {exc}") from exc
    validate_observation(document)
    return ObservationView(document)


def validate_observation(document: Any) -> None:
    """Validate a record against the authored schema, or raise ObservationError."""
    if not isinstance(document, dict):
        raise ObservationError(
            f"observation record must be a JSON object, got {type(document).__name__}"
        )

    # schema_version first, and its major before anything else: without it we do
    # not know which other fields are required, or what they mean.
    if "schema_version" not in document:
        raise ObservationError("observation record is missing 'schema_version'")
    _check_major(document["schema_version"])

    try:
        jsonschema.validate(instance=document, schema=_schema())
    except jsonschema.ValidationError as exc:
        raise ObservationError(_describe(exc), path=_json_path(exc)) from exc

    _check_times(document)


def _check_major(value: Any) -> None:
    if not isinstance(value, str) or not (match := _SEMVER.match(value)):
        raise ObservationError(
            f"schema_version must be semver, got {value!r}", path="$.schema_version"
        )
    major = int(match.group(1))
    supported = supported_observation_major()
    if major != supported:
        raise ObservationError(
            f"unsupported schema_version {value}: this build supports observation "
            f"major {supported} only; the producer and this library must be "
            "upgraded together",
            path="$.schema_version",
        )


def _check_times(document: Mapping[str, Any]) -> None:
    """Both timestamps are instants, and the run ends after it starts.

    The schema types them as strings, as the envelope's schema does for the
    probe's timestamps: a JSON Schema format assertion is advisory in most
    validators, and this is the loader's job. A date without a time is refused
    because a measurement happens at an instant, not on a day.
    """
    parsed: dict[str, datetime] = {}
    for field in ("started_at", "finished_at"):
        value = document[field]
        if not isinstance(value, str) or "T" not in value:
            raise ObservationError(
                f"{value!r} is not an ISO-8601 timestamp: a measurement is taken "
                "at an instant, and a report that says 'measured on 2026-12-09' "
                "hides the hour it needed",
                path=f"$.{field}",
            )
        try:
            parsed[field] = datetime.fromisoformat(value)
        except ValueError as exc:
            raise ObservationError(
                f"{value!r} is not an ISO-8601 timestamp: {exc}",
                path=f"$.{field}",
            ) from exc
    try:
        ordered = parsed["finished_at"] >= parsed["started_at"]
    except TypeError as exc:
        raise ObservationError(
            "started_at and finished_at must both carry an offset or neither: a "
            "naive and an aware timestamp cannot be ordered, and guessing the "
            "zone would invent the hour the run happened",
            path="$.finished_at",
        ) from exc
    if not ordered:
        raise ObservationError(
            f"finished_at ({document['finished_at']}) precedes started_at "
            f"({document['started_at']})",
            path="$.finished_at",
        )


def _describe(error: jsonschema.ValidationError) -> str:
    """A refusal a human can act on, without quoting a schema document."""
    where = _json_path(error)
    if error.validator == "required":
        missing = error.message.split("'")[1] if "'" in error.message else error.message
        return f"{where}: required field {missing!r} is missing"
    if error.validator == "additionalProperties":
        return (
            f"{where}: {error.message} (the record is closed: an undeclared field "
            "is a contract bug)"
        )
    return f"{where}: {error.message}"


def _json_path(error: jsonschema.ValidationError) -> str:
    out = "$"
    for part in error.absolute_path:
        out += f"[{part}]" if isinstance(part, int) else f".{part}"
    return out


class ObservationView:
    """One validated record: its provenance, and its checks behind a cause.

    The header is exposed as schema-guaranteed mappings and strings; no pointer
    accessor here, for the reason the module docstring gives.
    """

    def __init__(self, document: Mapping[str, Any]) -> None:
        self._document = document

    @property
    def document(self) -> Mapping[str, Any]:
        return self._document

    @property
    def schema_version(self) -> str:
        return str(self._document["schema_version"])

    @property
    def observer(self) -> Mapping[str, Any]:
        return self._document["observer"]

    @property
    def subject(self) -> Mapping[str, Any]:
        return self._document["subject"]

    @property
    def vantage(self) -> Mapping[str, Any]:
        return self._document["vantage"]

    @property
    def started_at(self) -> str:
        """Raw ISO-8601 from the producer. Parsed by whoever needs a date, as
        the audit view does for `audit.finished_at`."""
        return str(self._document["started_at"])

    @property
    def finished_at(self) -> str:
        return str(self._document["finished_at"])

    def checks(self) -> tuple[str, ...]:
        """The checks this record carries, in document order."""
        return tuple(self._document["results"])

    def check(self, name: str) -> CheckView:
        """One check's result.

        A check the record does not carry is an `observation` cause naming the
        checks it *does* carry — "the record says nothing about tls" and "the
        producer misspelt tls" must not look the same in a report.
        """
        results = self._document["results"]
        if name not in results:
            carried = ", ".join(results)
            raise NotEvaluable.observation(name, f"the record carries {carried}")
        return CheckView(name, results[name])


class CheckView:
    """One `results.<check>` entry: its status, and its `data` behind a pointer."""

    def __init__(self, name: str, result: Mapping[str, Any]) -> None:
        self.name = name
        self._result = result

    @property
    def status(self) -> str:
        return str(self._result["status"])

    @property
    def error(self) -> Mapping[str, Any] | None:
        value = self._result.get("error")
        return value if isinstance(value, Mapping) else None

    @property
    def notes(self) -> tuple[Mapping[str, Any], ...]:
        value = self._result.get("notes")
        return tuple(value) if isinstance(value, list) else ()

    @property
    def data(self) -> Any:
        """The check's payload. `null` is a published fact, and the schema
        guarantees the key is present."""
        return self._result.get("data")

    @property
    def usable(self) -> bool:
        return self.status in USABLE_STATUSES

    def cause(self) -> dict[str, Any]:
        """This check, as the document's `observation` cause.

        The probe's code is folded into `reason`: the cause kind carries no code
        field (§3.2), and dropping the code would lose the one machine-readable
        part of the refusal.
        """
        error = self.error
        if error is None:
            reason = f"status {self.status}"
        else:
            reason = f"{error['code']}: {error['message']}"
        return NotEvaluable.observation(self.name, reason).to_cause()

    def field(self, pointer: str = "") -> Any:
        """A fact inside `data`, by pointer relative to that object.

        Raises an `observation` cause when the path does not exist: a `field`
        cause would name a pointer into a document the report does not ship.
        """
        try:
            return resolve_pointer(self.data, pointer)
        except NotEvaluable as exc:
            raise NotEvaluable.observation(
                self.name, f"the record's {self.name} has no {pointer or '/'}"
            ) from exc

    def maybe(self, pointer: str = "") -> Any | None:
        try:
            return self.field(pointer)
        except NotEvaluable:
            return None
