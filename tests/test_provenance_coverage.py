"""The v0.9 coverage block: three parts that add up, and a list never null.

`provenance.coverage` split `unowned` into an overlay count in 0.9.0 and
published `managers` as `[]` instead of `null` in 0.9.1 (probe SPECS §6.21).
The envelope schema deliberately does not see inside `data` (probe SPECS §3),
so the vendored fixture is the only artifact that can hold these promises —
and a consumer branching on `coverage` needs both to be true of the audit it
was handed.
"""

from __future__ import annotations

import json

from conftest import AUDIT_ID

COUNTS = ("paths", "owned", "container_overlay", "unowned")


def coverage(conn) -> dict:
    row = conn.execute(
        "SELECT status, data FROM collector_result"
        " WHERE audit_id = ? AND collector = 'provenance'",
        (AUDIT_ID,),
    ).fetchone()
    assert row is not None, "the vendored fixture must carry a provenance result"
    assert row[0] == "ok", f"provenance answered {row[0]!r}: no coverage to hold"
    return json.loads(row[1])["coverage"]


def test_the_three_parts_add_up(conn) -> None:
    # 0.9.0's promise: `unowned` names the hand-installed surface, and a
    # container's overlay is counted apart instead of inflating it.
    cov = coverage(conn)
    assert all(isinstance(cov[name], int) and cov[name] >= 0 for name in COUNTS)
    assert cov["paths"] == cov["owned"] + cov["container_overlay"] + cov["unowned"]


def test_managers_is_a_list_and_never_null(conn) -> None:
    # 0.9.1's promise: an audit with nothing to attribute still publishes `[]`.
    # `null` was the one array a consumer had to special-case, and it is what
    # the published fixture shipped until that release.
    assert isinstance(coverage(conn)["managers"], list)
