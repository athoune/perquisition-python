"""The `grype` subcommand, end to end, against the fake binary."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from conftest import AUDIT_ID, FIXTURE, REPORT_FIXTURE, add_container

from perquisition.cli import main


def _loaded_db(tmp_path: Path, capsys) -> Path:
    db = tmp_path / "audit.sqlite"
    assert main(["load", str(FIXTURE), "--db", str(db)]) == 0
    capsys.readouterr()
    return db


def _second_audit(tmp_path: Path) -> Path:
    env = json.loads(FIXTURE.read_text())
    env["audit"]["id"] = "00000000-0000-4000-8000-000000000002"
    path = tmp_path / "second.json"
    path.write_text(json.dumps(env))
    return path


def test_grype_end_to_end(fake_grype, tmp_path, capsys, monkeypatch) -> None:
    # The fake scans with the real committed report, so the echo (debian:12),
    # the descriptor and the matches are all genuine grype output.
    monkeypatch.setenv("FAKE_GRYPE_REPORT", str(REPORT_FIXTURE))
    db = _loaded_db(tmp_path, capsys)
    expected_matches = len(json.loads(REPORT_FIXTURE.read_text())["matches"])

    assert main(["grype", "--db", str(db)]) == 0
    out = capsys.readouterr().out
    assert f"{expected_matches} matches" in out
    assert "Critical=" in out
    assert "vs debian:12" in out

    out_dir = db.parent / "audit-grype"
    assert (out_dir / f"sbom-{AUDIT_ID}-host.json").exists()
    report_file = out_dir / f"report-{AUDIT_ID}-host.json"
    assert report_file.exists()

    conn = sqlite3.connect(db)
    try:
        stored = conn.execute("SELECT COUNT(*) FROM vulnerability").fetchone()[0]
        version = conn.execute("SELECT grype_version FROM grype_run").fetchone()[0]
    finally:
        conn.close()
    assert stored == expected_matches
    assert version == "0.122.1"  # from the real report's descriptor
    # The stored report is grype's document, not a rewrite.
    assert json.loads(report_file.read_text())["matches"]


def test_replay_increments_the_run(fake_grype, tmp_path, capsys, monkeypatch) -> None:
    monkeypatch.setenv("FAKE_GRYPE_REPORT", str(REPORT_FIXTURE))
    db = _loaded_db(tmp_path, capsys)
    assert main(["grype", "--db", str(db)]) == 0
    capsys.readouterr()
    assert main(["grype", "--db", str(db)]) == 0
    assert "run 2" in capsys.readouterr().out
    conn = sqlite3.connect(db)
    try:
        runs = conn.execute("SELECT run FROM grype_run ORDER BY run").fetchall()
    finally:
        conn.close()
    assert [r[0] for r in runs] == [1, 2]


def test_two_audits_need_an_explicit_choice(
    fake_grype, tmp_path, capsys, monkeypatch
) -> None:
    monkeypatch.setenv("FAKE_GRYPE_REPORT", str(REPORT_FIXTURE))
    db = _loaded_db(tmp_path, capsys)
    assert main(["load", str(_second_audit(tmp_path)), "--db", str(db)]) == 0
    capsys.readouterr()

    assert main(["grype", "--db", str(db)]) == 1
    err = capsys.readouterr().err
    assert (
        "--audit" in err
        and AUDIT_ID in err
        and "00000000-0000-4000-8000-000000000002" in err
    )

    assert main(["grype", "--db", str(db), "--audit", AUDIT_ID]) == 0
    capsys.readouterr()


def test_invalid_db_stops_before_the_scan(
    fake_grype, tmp_path, capsys, monkeypatch, grype_argv
) -> None:
    bad = tmp_path / "db-status.json"
    bad.write_text(json.dumps({"valid": False, "error": "built 2 weeks ago"}))
    monkeypatch.setenv("FAKE_GRYPE_DB", str(bad))
    db = _loaded_db(tmp_path, capsys)

    assert main(["grype", "--db", str(db)]) == 1
    assert "grype db update" in capsys.readouterr().err
    # The scan never started: only the status call was made, and no report
    # exists (the SBOM was already written — harmless and useful to re-send).
    (argv,) = grype_argv()
    assert argv[:2] == ["db", "status"]
    out_dir = db.parent / "audit-grype"
    assert (out_dir / f"sbom-{AUDIT_ID}-host.json").exists()
    assert not (out_dir / f"report-{AUDIT_ID}-host.json").exists()


def test_scan_failure_stores_nothing_but_keeps_the_sbom(
    fake_grype, tmp_path, capsys, monkeypatch, grype_argv
) -> None:
    monkeypatch.setenv("FAKE_GRYPE_MODE", "fail-scan")
    db = _loaded_db(tmp_path, capsys)

    assert main(["grype", "--db", str(db)]) == 1
    assert "exit 3" in capsys.readouterr().err
    conn = sqlite3.connect(db)
    try:
        assert conn.execute("SELECT COUNT(*) FROM grype_run").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM vulnerability").fetchone()[0] == 0
    finally:
        conn.close()
    # The SBOM survives: it is what the failing run would need to be re-sent.
    assert (db.parent / "audit-grype" / f"sbom-{AUDIT_ID}-host.json").exists()


def test_malformed_distro_flag_is_usage_shaped(fake_grype, tmp_path, capsys) -> None:
    db = _loaded_db(tmp_path, capsys)
    capsys.readouterr()
    assert main(["grype", "--db", str(db), "--distro", "debian12"]) == 1
    assert "id:version" in capsys.readouterr().err


def test_missing_distribution_facts_need_an_override(
    fake_grype, tmp_path, capsys
) -> None:
    db = _loaded_db(tmp_path, capsys)
    conn = sqlite3.connect(db)
    try:
        conn.execute(
            "UPDATE collector_result SET data = NULL WHERE collector = 'distribution'"
        )
        conn.commit()
    finally:
        conn.close()
    capsys.readouterr()

    assert main(["grype", "--db", str(db)]) == 1
    assert "no distribution facts" in capsys.readouterr().err

    assert main(["grype", "--db", str(db), "--distro", "debian:12"]) == 0
    assert "matches" in capsys.readouterr().out


def test_audit_without_packages_has_nothing_to_scan(
    fake_grype, tmp_path, capsys
) -> None:
    db = _loaded_db(tmp_path, capsys)
    conn = sqlite3.connect(db)
    try:
        conn.execute("DELETE FROM package")
        conn.commit()
    finally:
        conn.close()
    capsys.readouterr()
    assert main(["grype", "--db", str(db)]) == 1
    assert "no packages" in capsys.readouterr().err


def test_one_document_per_scope(fake_grype, tmp_path, capsys) -> None:
    db = _loaded_db(tmp_path, capsys)
    cid = "5c2de2e0541a"
    conn = sqlite3.connect(db)
    try:
        add_container(conn, distro={"id": "debian", "version_id": "12"}, records=2)
    finally:
        conn.close()
    capsys.readouterr()

    assert main(["grype", "--db", str(db)]) == 0
    out = capsys.readouterr().out
    assert "run 1 scope host:" in out and "vs debian:12" in out
    assert f"run 2 scope container:{cid}:" in out

    out_dir = db.parent / "audit-grype"
    assert (out_dir / f"sbom-{AUDIT_ID}-host.json").exists()
    assert (out_dir / f"sbom-{AUDIT_ID}-container-{cid}.json").exists()
    assert (out_dir / f"report-{AUDIT_ID}-container-{cid}.json").exists()

    conn = sqlite3.connect(db)
    try:
        scopes = [
            row[0] for row in conn.execute("SELECT scope FROM grype_run ORDER BY run")
        ]
        runs = dict(
            conn.execute(
                "SELECT run, COUNT(*) FROM vulnerability GROUP BY run"
            ).fetchall()
        )
    finally:
        conn.close()
    assert scopes == ["host", f"container:{cid}"]
    assert sorted(runs) == [1, 2]  # each document's matches stay on its own run


def test_container_packages_stored_under_a_prefix_are_still_scanned(
    fake_grype, tmp_path, capsys
) -> None:
    # The reported regression: a real audit joined nothing because the
    # packages half carried a 12-character prefix, and every container was
    # printed as "0 packages" with its package rows sitting right there.
    db = _loaded_db(tmp_path, capsys)
    full = "5c2de2e0541a88f6fa10f644745a402da3d4c709a0ce482dca43236b74bfd1db"
    conn = sqlite3.connect(db)
    try:
        add_container(
            conn,
            cid=full,
            package_id=full[:12],
            distro={"id": "debian", "version_id": "12"},
        )
    finally:
        conn.close()
    capsys.readouterr()

    assert main(["grype", "--db", str(db)]) == 0
    out = capsys.readouterr().out
    assert f"run 2 scope container:{full}:" in out
    assert "0 packages" not in out


def test_container_without_a_distro_is_skipped_and_the_host_still_scans(
    fake_grype, tmp_path, capsys
) -> None:
    db = _loaded_db(tmp_path, capsys)
    cid = "5c2de2e0541a"
    conn = sqlite3.connect(db)
    try:
        add_container(conn, distro=None, records=2)
    finally:
        conn.close()
    capsys.readouterr()

    assert main(["grype", "--db", str(db)]) == 0
    out = capsys.readouterr().out
    # The refusal is named, actionable, and scoped: it never silently drops a
    # container into the host's document, and it never blocks the host scan.
    assert f"scope container:{cid}: SKIPPED" in out
    assert "has no distro" in out
    assert "--container-distro" in out
    assert "run 1 scope host:" in out

    out_dir = db.parent / "audit-grype"
    assert (out_dir / f"sbom-{AUDIT_ID}-container-{cid}.json").exists() is False
    conn = sqlite3.connect(db)
    try:
        runs = conn.execute("SELECT COUNT(*) FROM grype_run").fetchone()[0]
    finally:
        conn.close()
    assert runs == 1


def test_container_distro_override_unblocks_the_scope(
    fake_grype, tmp_path, capsys
) -> None:
    db = _loaded_db(tmp_path, capsys)
    cid = "5c2de2e0541a"
    conn = sqlite3.connect(db)
    try:
        add_container(conn, distro=None, records=2)
    finally:
        conn.close()
    capsys.readouterr()

    assert (
        main(["grype", "--db", str(db), "--container-distro", f"{cid}=debian:12"]) == 0
    )
    out = capsys.readouterr().out
    assert f"run 2 scope container:{cid}:" in out
    assert "vs debian:12" in out
    conn = sqlite3.connect(db)
    try:
        scopes = [
            row[0] for row in conn.execute("SELECT scope FROM grype_run ORDER BY run")
        ]
    finally:
        conn.close()
    assert scopes == ["host", f"container:{cid}"]


def test_malformed_container_distro_flag_is_usage_shaped(
    fake_grype, tmp_path, capsys
) -> None:
    db = _loaded_db(tmp_path, capsys)
    capsys.readouterr()
    assert main(["grype", "--db", str(db), "--container-distro", "debian:12"]) == 1
    assert "container-id=id:version" in capsys.readouterr().err
