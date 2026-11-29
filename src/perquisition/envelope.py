"""Parse and validate a perquisition envelope (the probe's SPECS.md §3).

The envelope is the only contract between the probe and everything downstream,
and its **source of truth is a JSON Schema**, not this module: the probe
publishes `schema/envelope.schema.json`, this project vendors a pinned copy, and
validation here is literally the schema being executed. There is no second
hand-written description of the envelope to drift from it.

`schema_version` is read before anything else, because it is the field that says
which *other* fields to expect. A major we do not know is refused outright: an
audit loaded with the wrong assumptions is worse than an audit refused, because
the report it feeds will say "no problem" with confidence.

What the schema deliberately does not describe is each collector's `data`. That
is per collector, in the probe's SPECS.md §6, and it is why a validated envelope
means a well-formed audit — not a validated set of facts.
"""

from __future__ import annotations

import json
import re
from importlib import resources
from pathlib import Path
from typing import Any

import jsonschema

# A JSON Schema pattern is an ECMA-262 regex; Python's `re` agrees on the subset
# used here. The pre-check exists to produce a readable refusal ("major 2 is not
# supported") rather than a pattern mismatch from deep inside the validator.
_SEMVER = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")

SCHEMA_NAME = "schema/envelope.schema.json"


class EnvelopeError(ValueError):
    """The payload is not an envelope this loader can honestly interpret.

    `path` is a JSON path into the envelope (`$.results.cpu.status`), so a
    caller can point at the offending field instead of quoting prose.
    """

    def __init__(self, message: str, path: str = "$") -> None:
        super().__init__(message)
        self.path = path


def _schema() -> dict[str, Any]:
    """Load the vendored schema. Read once per call: it is 8 KB and frozen."""
    text = (
        resources.files(__package__).joinpath(SCHEMA_NAME).read_text(encoding="utf-8")
    )
    return json.loads(text)


def supported_major() -> int:
    """The envelope major this build understands, as declared by the schema."""
    return int(_schema()["x-envelope-major"])


def load_envelope(path: str | Path) -> dict[str, Any]:
    """Read an audit file and return its validated envelope."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise EnvelopeError(f"cannot read audit {path}: {exc}") from exc
    return parse_envelope(text)


def parse_envelope(text: str) -> dict[str, Any]:
    """Parse an envelope from text and validate it."""
    try:
        env = json.loads(text)
    except json.JSONDecodeError as exc:
        raise EnvelopeError(f"not JSON: {exc}") from exc
    validate_envelope(env)
    return env


def validate_envelope(env: Any) -> None:
    """Validate the envelope against the published schema, or raise EnvelopeError."""
    if not isinstance(env, dict):
        raise EnvelopeError(f"envelope must be a JSON object, got {type(env).__name__}")

    # schema_version first, and its major before anything else: without it we do
    # not know which other fields are required, or what they mean.
    if "schema_version" not in env:
        raise EnvelopeError("envelope is missing 'schema_version'")
    _check_major(env["schema_version"])

    schema = _schema()
    try:
        jsonschema.validate(instance=env, schema=schema)
    except jsonschema.ValidationError as exc:
        raise EnvelopeError(_describe(exc), path=_json_path(exc)) from exc


def _check_major(value: Any) -> None:
    if not isinstance(value, str) or not (match := _SEMVER.match(value)):
        raise EnvelopeError(f"schema_version must be semver, got {value!r}")
    major = int(match.group(1))
    supported = supported_major()
    if major != supported:
        raise EnvelopeError(
            f"unsupported schema_version {value}: this build supports major "
            f"{supported} only; the probe and this library must be upgraded "
            "together"
        )


def _describe(error: jsonschema.ValidationError) -> str:
    """A refusal a human can act on, without quoting a schema document."""
    where = _json_path(error)
    if error.validator == "required":
        missing = error.message.split("'")[1] if "'" in error.message else error.message
        return f"{where}: required field {missing!r} is missing"
    if error.validator == "additionalProperties":
        return f"{where}: {error.message} (the schema is closed: an undeclared field is a contract bug)"
    if error.validator == "enum":
        return f"{where}: {error.message}"
    if error.validator in ("type", "const", "minLength", "minItems", "pattern"):
        return f"{where}: {error.message}"
    # `if`/`then` invariants (ok carries no error, a skipped collector explains
    # itself) surface as a failure of the branch, not of its name.
    return f"{where}: {error.message}"


def _json_path(error: jsonschema.ValidationError) -> str:
    out = "$"
    for part in error.absolute_path:
        out += f"[{part}]" if isinstance(part, int) else f".{part}"
    return out
