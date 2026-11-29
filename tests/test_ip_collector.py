"""The `ip` collector (probe SPECS.md §6.16): a v0.3 audit, answered generically.

v0.3 added `ip` and moved nothing in the envelope, so the library's answer is
the one it already had: a collector's `data` is stored verbatim and reached with
`json_extract`, because a projection that drops a field is a bug found only
after it is trusted.

`tests/fixtures/audit-ip.json` is a real 0.3.0 audit of a live container (probe
commit 486962e), sanitised by `tests/fixtures/sanitize.py`. It exists because
the published offline fixture predates the collector and cannot exercise it: a
suite that only ever sees v0.2 audits would call v0.3 support a claim.

The shape asserted below is the collector's, not this library's: addresses stay
**flat, with a nullable `dev`**, because no file maps an IPv4 address to an
interface and nesting would have nowhere to put "unknown" (§6.16, §1.3).
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from perquisition.db import connect, load_file
from perquisition.envelope import load_envelope

FIXTURE = Path(__file__).parent / "fixtures" / "audit-ip.json"
FIXTURES = FIXTURE.parent
AUDIT_ID = "00000000-0000-4000-8000-000000000002"


@pytest.fixture
def envelope() -> dict:
    return load_envelope(FIXTURE)


@pytest.fixture
def conn(tmp_path: Path) -> sqlite3.Connection:
    c = connect(tmp_path / "audit.sqlite")
    yield c
    c.close()


def test_the_fixture_is_an_audit_that_carries_the_collector(envelope: dict) -> None:
    assert envelope["probe"]["version"] == "0.3.0"
    assert envelope["audit"]["mode"] == "live"
    assert envelope["results"]["ip"]["status"] == "partial"
    # v0.3 is the release that made the collector set sixteen.
    assert len(envelope["results"]) == 16


def test_the_result_is_projected_as_status_plus_verbatim_data(
    conn: sqlite3.Connection,
) -> None:
    load_file(conn, FIXTURE)
    row = conn.execute(
        "SELECT status, error_code, data FROM collector_result"
        " WHERE audit_id = ? AND collector = 'ip'",
        (AUDIT_ID,),
    ).fetchone()
    assert row["status"] == "partial"
    assert row["error_code"] == "incomplete_data"
    # The JSON is the record; everything below is read out of it.
    assert json.loads(row["data"])["tables_visible"] == ["main"]
    assert (
        conn.execute(
            "SELECT json_array_length(data, '$.addresses') FROM collector_result"
            " WHERE audit_id = ? AND collector = 'ip'",
            (AUDIT_ID,),
        ).fetchone()[0]
        == 3
    )


def test_addresses_are_flat_and_attributed_to_no_interface(envelope: dict) -> None:
    data = envelope["results"]["ip"]["data"]
    assert data["addresses"], "the fixture must carry addresses or it proves nothing"
    for address in data["addresses"]:
        assert {"dev", "family", "address", "prefixlen"} <= set(address)
    # The one structural refusal of §6.16: nesting would hide an unattributable
    # address, so the list is flat and `dev` may be null.
    assert all("addresses" not in interface for interface in data["interfaces"])
    assert data["routes"] and all("destination" in route for route in data["routes"])


def documented_join() -> str:
    """The `ip` + `network` query, taken from the README itself (not copied)."""
    text = (Path(__file__).parent.parent / "README.md").read_text(encoding="utf-8")
    heading = "### The join `ip` + `network`"
    assert heading in text, f"the README lost its {heading!r} section"
    start = text.index("```sql", text.index(heading)) + len("```sql")
    return text[start : text.index("```", start)]


@pytest.mark.parametrize("fixture", [FIXTURE, FIXTURES / "audit-offline.json"])
def test_the_readmes_join_query_executes_and_counts_one_row_per_listener(
    tmp_path: Path, fixture: Path
) -> None:
    # A documented query that no longer runs is a lie with a syntax error in it.
    # Neither committed fixture carries a listening socket (one is offline, the
    # other is a container with none), so what this proves is parsing and
    # cardinality — the joins must not fan a listener out into several rows —
    # not the CASE behind `boundary`.
    c = connect(tmp_path / "join.sqlite")
    try:
        load_file(c, fixture)
        rows = c.execute(documented_join()).fetchall()
        listeners = c.execute(
            "SELECT COALESCE(SUM(json_array_length(data, '$.sockets')), 0)"
            " FROM collector_result WHERE collector = 'network'"
        ).fetchone()[0]
        assert len(rows) == listeners
    finally:
        c.close()


def test_the_collectors_notes_reach_the_note_table(
    conn: sqlite3.Connection, envelope: dict
) -> None:
    load_file(conn, FIXTURE)
    notes = [
        row["message"]
        for row in conn.execute(
            "SELECT message FROM note WHERE audit_id = ? AND collector = 'ip'"
            " ORDER BY position",
            (AUDIT_ID,),
        )
    ]
    assert len(notes) == len(envelope["results"]["ip"]["notes"])
    # A partial status is explained, not just announced: this host's tunnels
    # publish an iflink the probe will not pretend to interpret.
    assert any("iflink" in message for message in notes)
