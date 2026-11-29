"""Dated knowledge a rule may read, with the provenance that makes it citable (SPECS.md §3).

A rule that judges a host against an end-of-life table, a CVE feed or an ASN map
is reading facts the audit never carried. Those facts come from somewhere, they
were true at a date, and they are the one part of a verdict that a reader cannot
reconstruct from the envelope. So the library ships the *type* and refuses to
ship the *shape*: `data` is opaque here, because a snapshot's schema belongs to
whoever produced it.

Why a type at all, when the findings document already validates `snapshots[]`?
Because they answer different questions. The document validates a *claim* that
was already serialized — it checks keys, a date format, a digest it can only
trust. A rule needs the object *before* that: something that refused to be built
with a truncated hash, so the claim never gets written in the first place. The
document validator is the last line; this is the first.

Two decisions worth stating:

- **`as_of` is a date, not a timestamp.** A consumer compares it to
  `audit.finished_at` to keep knowledge that did not exist at audit time from
  judging the audit (§6.2). Truncating a timestamp to a day is that consumer's
  explicit choice, not a decision hidden in a constructor.
- **The digest is normalized, not refused.** `A` and `a` are the same bytes, and
  a citation that differs by case is a citation a reader has to normalize before
  checking it. The document writer already lowercases; this type does the same,
  so one field has one spelling everywhere.

`SHA256_HEX` lives here because a digest is a snapshot's citation before it is
anything else's; the document imports it for the observations that carry one too.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Any

__all__ = ["SHA256_HEX", "Snapshot"]

# Uppercase is accepted on the way in and folded to lowercase below: `hashlib`
# prints lowercase, and a digest a human copied from `sha256sum` is the same one.
# `\Z`, not `$`: `$` also matches before a trailing newline, so a digest pasted
# whole would carry one into the document and still look valid.
SHA256_HEX = re.compile(r"\A[0-9a-fA-F]{64}\Z")


@dataclass(frozen=True)
class Snapshot:
    """Dated knowledge an analysis may read, with its provenance.

    The four fields are the whole type, and each earns its place:

    - `name` is what a rule asks for (`"eol"`, `"grype"`), and what a cause names
      when it is missing;
    - `as_of` is the date the knowledge was true, compared against
      `audit.finished_at`. A `datetime` is refused although it *is* a `date`:
      accepting one would truncate a timezone-bearing instant to a day that the
      caller never chose;
    - `sha256` is the citation. A snapshot without a digest cannot be quoted in a
      report, so it is validated here: a typo in a digest is a bug in the caller,
      not a fact about the host;
    - `data` is opaque, and `repr=False` because a snapshot holds whole datasets
      and one of them will hold something that does not belong in a log line.
    """

    name: str
    as_of: date
    sha256: str
    data: Any = field(repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.name, str):
            raise TypeError(
                f"snapshot name must be a string, got {type(self.name).__name__}"
            )
        if not self.name:
            raise ValueError(
                "a snapshot needs a name: it is what a cause names when it is missing"
            )
        # Wrong *type* is a `TypeError`, a wrong *value* is a `ValueError` — the
        # same split `view.resolve_pointer` makes, and the one a caller's
        # `except ValueError` will not accidentally swallow.
        if not isinstance(self.as_of, date) or isinstance(self.as_of, datetime):
            raise TypeError(
                f"snapshot {self.name!r}: as_of must be a date, got {type(self.as_of).__name__}"
            )
        if not isinstance(self.sha256, str):
            raise TypeError(
                f"snapshot {self.name!r}: sha256 must be a string, got {type(self.sha256).__name__}"
            )
        if not SHA256_HEX.match(self.sha256):
            raise ValueError(
                f"snapshot {self.name!r}: sha256 must be 64 hex characters"
            )
        # `frozen=True` blocks assignment, not `object.__setattr__`. This is the
        # one normalization the type performs, so it happens in the constructor
        # rather than in every reader that compares two citations.
        object.__setattr__(self, "sha256", self.sha256.lower())
