"""Storing a real grype report: a projection of grype's document, not a rewrite."""

from __future__ import annotations

import json

import pytest
from conftest import AUDIT_ID, REPORT_FIXTURE

from perquisition.db import DatabaseError, create_schema, record_grype_run

META = {
    "distro": "debian:12",
    "report_distro": "debian:12",
    "grype_version": "0.122.1",
    "db_schema": "v6.1.10",
    "db_built": "2026-11-27T06:22:11Z",
    "config_sha256": "a" * 64,
    "sbom_path": "fixtures/sbom.json",
    "sbom_sha256": "b" * 64,
    "report_path": "fixtures/report.json",
    "report_sha256": "c" * 64,
}


def _report() -> dict:
    return json.loads(REPORT_FIXTURE.read_text())


def test_every_match_becomes_a_row(conn) -> None:
    report = _report()
    run = record_grype_run(conn, AUDIT_ID, report=report, **META)
    assert run == 1
    stored = conn.execute("SELECT COUNT(*) FROM vulnerability").fetchone()[0]
    assert stored == len(report["matches"]) > 0
    run_row = conn.execute("SELECT * FROM grype_run").fetchone()
    assert run_row["matches"] == stored
    assert run_row["grype_version"] == "0.122.1"
    assert run_row["distro"] == "debian:12"
    assert run_row["db_built"] == "2026-11-27T06:22:11Z"


def test_severities_and_fixes_are_queryable(conn) -> None:
    report = _report()
    record_grype_run(conn, AUDIT_ID, report=report, **META)
    expected = {}
    for match in report["matches"]:
        sev = match["vulnerability"].get("severity")
        expected[sev] = expected.get(sev, 0) + 1
    rows = conn.execute(
        "SELECT severity, COUNT(*) AS n FROM vulnerability GROUP BY severity"
    ).fetchall()
    assert {r["severity"]: r["n"] for r in rows} == expected

    # fix_versions is JSON on purpose: the report's own array, queryable.
    sample = next(
        m
        for m in report["matches"]
        if m["vulnerability"].get("fix", {}).get("versions")
    )
    row = conn.execute(
        "SELECT fix_versions FROM vulnerability WHERE vuln_id = ? AND package_name = ?",
        (sample["vulnerability"]["id"], sample["artifact"]["name"]),
    ).fetchone()
    assert json.loads(row["fix_versions"]) == sample["vulnerability"]["fix"]["versions"]


def test_a_malformed_match_stores_nothing(conn) -> None:
    report = _report()
    del report["matches"][0]["vulnerability"]["id"]
    with pytest.raises(DatabaseError, match=r"matches\[0\]"):
        record_grype_run(conn, AUDIT_ID, report=report, **META)
    # One transaction: neither the run row nor the matches that parsed.
    assert conn.execute("SELECT COUNT(*) FROM grype_run").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM vulnerability").fetchone()[0] == 0


def test_replays_keep_their_history(conn) -> None:
    report = _report()
    assert record_grype_run(conn, AUDIT_ID, report=report, **META) == 1
    assert record_grype_run(conn, AUDIT_ID, report=report, **META) == 2
    runs = conn.execute("SELECT run, matches FROM grype_run ORDER BY run").fetchall()
    assert [r["run"] for r in runs] == [1, 2]
    assert conn.execute("SELECT COUNT(*) FROM vulnerability").fetchone()[0] == (
        2 * len(report["matches"])
    )


def test_run_rows_cascade_with_the_audit(conn) -> None:
    record_grype_run(conn, AUDIT_ID, report=_report(), **META)
    conn.execute("DELETE FROM audit WHERE audit_id = ?", (AUDIT_ID,))
    assert conn.execute("SELECT COUNT(*) FROM grype_run").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM vulnerability").fetchone()[0] == 0


def test_a_run_records_which_document_it_scanned(conn) -> None:
    run = record_grype_run(
        conn, AUDIT_ID, report=_report(), **META, scope="container:5c2de2e0541a"
    )
    row = conn.execute("SELECT scope FROM grype_run WHERE run = ?", (run,)).fetchone()
    assert row["scope"] == "container:5c2de2e0541a"


def test_a_pre_scope_database_migrates_and_records_the_fact(conn) -> None:
    # Rebuild grype_run exactly as it was before scopes existed: CREATE TABLE
    # IF NOT EXISTS cannot add a column to it, and an un-migrated table would
    # reject the very first scoped INSERT.
    conn.execute("DROP TABLE vulnerability")
    conn.execute("DROP TABLE grype_run")
    conn.execute(
        """CREATE TABLE grype_run (
            audit_id     TEXT NOT NULL REFERENCES audit(audit_id) ON DELETE CASCADE,
            run          INTEGER NOT NULL,
            ran_at       TEXT NOT NULL,
            grype_version TEXT NOT NULL,
            distro       TEXT NOT NULL,
            report_distro TEXT NOT NULL,
            db_schema    TEXT,
            db_built     TEXT,
            config_sha256 TEXT NOT NULL,
            sbom_path    TEXT,
            sbom_sha256  TEXT,
            report_path  TEXT,
            report_sha256 TEXT,
            matches      INTEGER NOT NULL,
            PRIMARY KEY (audit_id, run)
        )"""
    )
    cols = {row["name"] for row in conn.execute("PRAGMA table_info(grype_run)")}
    assert "scope" not in cols

    # What any grype run does first against a database it did not create.
    create_schema(conn)
    cols = {row["name"] for row in conn.execute("PRAGMA table_info(grype_run)")}
    assert "scope" in cols

    # A row written the old way (no scope column) records the fact about those
    # historical runs: they scanned the host document — the only one the tool
    # used to build.
    conn.execute(
        "INSERT INTO grype_run (audit_id, run, ran_at, grype_version, distro,"
        " report_distro, config_sha256, matches)"
        " VALUES (?, 1, '2026-11-27T00:00:00Z', '0.100.0', 'debian:12',"
        " 'debian:12', ?, 0)",
        (AUDIT_ID, "d" * 64),
    )
    assert conn.execute("SELECT scope FROM grype_run").fetchone()[0] == "host"
