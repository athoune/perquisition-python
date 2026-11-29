"""The snapshot type: a citation, or nothing (SPECS.md §3).

The subject is narrow on purpose. A snapshot is the one input to a verdict that
the envelope cannot reconstruct, so the only thing worth asserting is that an
object which reaches a rule carries what a report needs to quote it: a name, a
date, and a digest that matches its bytes. A snapshot that builds with a
truncated hash is a citation invented after the fact, and it would pass every
check downstream that only compares strings.

The split under test is the repo's: a wrong *type* raises `TypeError`, a wrong
*value* raises `ValueError` — the same line `resolve_pointer` draws, so a
caller's `except ValueError` does not swallow a bug in its own call.

Nothing here touches the document writer. `findings` validates `snapshots[]` as
it finds them, and the two rules meet on one constant, `SHA256_HEX` — asserted
below so the meeting stays real.
"""

from __future__ import annotations

from dataclasses import FrozenInstanceError
from datetime import date, datetime

import pytest

from perquisition.snapshot import SHA256_HEX, Snapshot


def snapshot(**kwargs: object) -> Snapshot:
    """A valid snapshot, minus the field a test is about."""
    fields: dict = {
        "name": "eol",
        "as_of": date(2026, 10, 1),
        "sha256": "a" * 64,
        "data": {"debian": 13},
    }
    fields.update(kwargs)
    return Snapshot(**fields)


def test_a_snapshot_carries_its_citation() -> None:
    built = Snapshot(
        name="eol", as_of=date(2026, 10, 1), sha256="a" * 64, data={"debian": 13}
    )
    assert built.name == "eol"
    assert built.as_of == date(2026, 10, 1)


@pytest.mark.parametrize(
    "sha256",
    [
        "",  # present but empty
        "abc",  # a truncation nobody would notice in a report
        "a" * 63,
        "a" * 65,
        "g" * 64,  # 64 characters, and not hex
        "a" * 64 + "\n",  # `sha256sum` output pasted whole
    ],
)
def test_a_value_that_is_not_a_digest_is_refused(sha256: str) -> None:
    with pytest.raises(ValueError, match="sha256"):
        snapshot(sha256=sha256)


@pytest.mark.parametrize("sha256", [b"a" * 64, 64, None])
def test_a_digest_that_is_not_even_a_string_is_a_type_error(sha256: object) -> None:
    with pytest.raises(TypeError, match="sha256"):
        snapshot(sha256=sha256)


def test_a_snapshot_needs_a_name() -> None:
    with pytest.raises(ValueError, match="name"):
        snapshot(name="")
    with pytest.raises(TypeError, match="name"):
        snapshot(name=None)


def test_an_uppercase_digest_is_the_same_digest() -> None:
    # `hashlib` prints lowercase, but a digest pasted from a vendor advisory is
    # often not. Folding is the document writer's behaviour too, so one field has
    # one spelling everywhere instead of two that compare unequal.
    assert snapshot(sha256="A" * 64).sha256 == "a" * 64


def test_a_snapshot_date_is_a_date() -> None:
    with pytest.raises(TypeError, match="as_of"):
        snapshot(as_of="2026-10-01")


def test_a_timestamp_is_not_a_date() -> None:
    # A `datetime` *is* a `date` to `isinstance`, which is exactly the trap:
    # accepting one would truncate a timezone-bearing instant to a day the
    # caller never chose, and `isoformat()` would then emit a time where the
    # document expects a date.
    with pytest.raises(TypeError, match="as_of"):
        snapshot(as_of=datetime(2026, 10, 1, 14, 2))


def test_a_snapshot_payload_stays_out_of_the_repr() -> None:
    # Snapshots hold whole datasets; one of them will hold something that does
    # not belong in a log line.
    assert "secret" not in repr(snapshot(data="secret"))


def test_a_snapshot_is_frozen() -> None:
    built = snapshot()
    with pytest.raises(FrozenInstanceError):
        built.as_of = date(2026, 2, 1)  # type: ignore[misc]


def test_the_document_and_the_type_share_one_digest_rule() -> None:
    # Two copies of one regex is a second truth: the day they disagree, an object
    # that built fine produces a document that refuses itself.
    from perquisition import findings

    assert findings.SHA256_HEX is SHA256_HEX
