"""The `accounts` facts through the whole pipeline: probe → envelope → schema → loader → SQLite.

`audit-accounts.json` is a real probe run over `tests/fixtures/root` (the
Fixtures section of the README says how, and the fixture carries the probe's
own commit in `probe.commit`), because a hand-written envelope proves nothing
about the contract it exists to test. The root it was taken from is the same
tree committed beside it, so the assertions below can be read against the
files the probe actually read.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from perquisition.db import connect, load_file

FIXTURE = Path(__file__).parent / "fixtures" / "audit-accounts.json"
AUDIT_ID = "00000000-0000-4000-8000-000000000003"


@pytest.fixture
def conn(tmp_path: Path):
    c = connect(tmp_path / "audit.sqlite")
    load_file(c, FIXTURE)
    yield c
    c.close()


def accounts_data(conn) -> dict:
    row = conn.execute(
        "SELECT data FROM collector_result WHERE audit_id = ?"
        " AND collector = 'accounts'",
        (AUDIT_ID,),
    ).fetchone()
    assert row is not None, "the fixture must carry the accounts collector"
    return json.loads(row[0])


def test_the_fixture_carries_the_new_collector_and_it_answered(conn) -> None:
    # A new collector key in `results` is a `data` fact, not a schema change —
    # and this is the test that says the loader accepts one without the schema
    # moving (probe SPECS §6.20's envelope consequence).
    row = conn.execute(
        "SELECT status, error_code FROM collector_result"
        " WHERE audit_id = ? AND collector = 'accounts'",
        (AUDIT_ID,),
    ).fetchone()
    assert row[0] == "ok"
    assert row[1] is None

    audit = conn.execute(
        "SELECT requested FROM audit WHERE audit_id = ?", (AUDIT_ID,)
    ).fetchone()
    assert "accounts" in json.loads(audit[0]), "the selection must name the collector"


def test_users_are_sorted_and_carry_the_whole_row(conn) -> None:
    users = accounts_data(conn)["users"]
    assert [u["uid"] for u in users] == sorted(u["uid"] for u in users)
    assert [u["name"] for u in users] == [
        "root",
        "daemon",
        "bin",
        "sys",
        "www-data",
        "sshd",
        "ci",
        "nobody",
    ]
    for user in users:
        assert set(user) == {"name", "uid", "gid", "home", "shell", "locked"}


def test_the_lock_state_is_a_tristate(conn) -> None:
    # false: a hash; true: the shadow file's own lock marks; null: an account
    # the shadow does not name. The third one is the value a lockout rule must
    # never be allowed to read as "locked" — and it is the one a naive parser
    # fills in with `False`.
    by_name = {u["name"]: u["locked"] for u in accounts_data(conn)["users"]}
    assert by_name["root"] is False  # $6$… hash
    assert by_name["daemon"] is True  # "!"
    assert by_name["bin"] is True  # "*"
    assert by_name["ci"] is False  # service account with a password
    assert by_name["nobody"] is None  # no shadow entry at all

    notes = conn.execute(
        "SELECT message FROM note WHERE audit_id = ? AND collector = 'accounts'",
        (AUDIT_ID,),
    ).fetchall()
    assert any(
        "no entry for 1 of the inventoried accounts" in note[0] for note in notes
    ), "the null lock state must name why it is null"


def test_group_membership_is_published_whole(conn) -> None:
    groups = accounts_data(conn)["groups"]
    by_name = {g["name"]: g["members"] for g in groups}
    assert by_name["docker"] == ["ci"], "the root-equivalence group, members included"
    assert by_name["users"] == [], "an empty member list is an array, never null"
    assert [g["gid"] for g in groups] == sorted(g["gid"] for g in groups)


def test_sources_name_relative_paths_with_outcomes(conn) -> None:
    sources = accounts_data(conn)["sources"]
    assert [(s["path"], s["outcome"]) for s in sources] == [
        ("etc/group", "read"),
        ("etc/passwd", "read"),
        ("etc/shadow", "read"),
    ]
    for source in sources:
        assert source["source"] == "file"
        # data never carries absolute host paths (the probe's AGENTS rule 5):
        # an absolute path would leak the operator's tree into an archived audit.
        assert not source["path"].startswith("/")


def test_the_fixture_says_which_probe_built_it(conn) -> None:
    # Provenance travels inside the envelope, so a fixture cannot be mistaken
    # for the output of a build that never had this collector: `go run`'s
    # placeholder ("unknown") must not be enough to commit one.
    row = conn.execute(
        "SELECT probe_name, probe_version, probe_commit FROM audit"
        " WHERE audit_id = ?",
        (AUDIT_ID,),
    ).fetchone()
    assert row[0] == "perquisition"
    assert row[1], "probe_version must be present: consumers gate on it"
    assert row[2] and row[2] != "unknown", (
        "the fixture was built without the Makefile's ldflags: "
        "probe.commit is how a reader knows which source produced these facts"
    )
