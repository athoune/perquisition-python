"""The `supervisors` facts through the whole pipeline: probe v0.5 → envelope → schema → loader → SQLite.

`audit-supervisors.json` is probe **0.5.0 built at the `v0.5` tag** (the tag's
commit travels in `probe.commit`) run over `tests/fixtures/root`. It is the
fourth fixture and the one that makes the table's `| v0.5 | 0.5.x | 1.0 |` row
a result instead of a claim: the three older fixtures were all produced by
probes that never published this collector, so none of them can say the row was
run. What it holds is not a supervisor (the miniature root declares none) but
the collector's own discipline: every configured source consulted and answered,
an empty list that says why it is empty, and a provenance a reader can pin to
the release.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from perquisition.db import connect, load_file

FIXTURE = Path(__file__).parent / "fixtures" / "audit-supervisors.json"
README = Path(__file__).parent.parent / "README.md"
AUDIT_ID = "00000000-0000-4000-8000-000000000004"


@pytest.fixture
def conn(tmp_path: Path):
    c = connect(tmp_path / "audit.sqlite")
    load_file(c, FIXTURE)
    yield c
    c.close()


def supervisors_data(conn) -> dict:
    row = conn.execute(
        "SELECT data FROM collector_result WHERE audit_id = ?"
        " AND collector = 'supervisors'",
        (AUDIT_ID,),
    ).fetchone()
    assert row is not None, "the fixture must carry the supervisors collector"
    return json.loads(row[0])


def series(text: str) -> tuple[int, int]:
    major, minor, *_ = text.removeprefix("v").split(".")
    return int(major), int(minor)


def test_the_fixture_proves_the_row_it_earned(conn) -> None:
    # What this fixture backs is the table's `| v0.5 | …` row: an audit from
    # that probe release was loaded here. It is deliberately *not* tied to
    # `UPSTREAM`, which names the vendored artifact and moves with every
    # refresh — this fixture is an older probe on purpose, exactly the history
    # the table exists to keep ("a minor adds a row and the previous one keeps
    # its own"). The row for its series must exist, or the claim this fixture
    # exists for has no artifact anybody can find.
    probe_version, probe_commit = conn.execute(
        "SELECT probe_version, probe_commit FROM audit WHERE audit_id = ?",
        (AUDIT_ID,),
    ).fetchone()
    major, minor = series(probe_version)
    assert f"| v{major}.{minor} |" in README.read_text(encoding="utf-8"), (
        f"probe {probe_version} was loaded here, yet no table row names "
        f"v{major}.{minor}: a fixture with no row is evidence nobody can find"
    )
    assert probe_commit and probe_commit != "unknown", (
        "built without the Makefile's ldflags: probe.commit is how a reader "
        "knows which source produced these facts"
    )


def test_the_whole_collector_set_is_here_and_it_answered(conn) -> None:
    # Twenty collectors is the v0.5 set; `supervisors` is the one the older
    # fixtures cannot carry. A new key in `results` is a `data` fact, not a
    # schema change — this is the test that says the loader stores it anyway.
    row = conn.execute(
        "SELECT status, error_code FROM collector_result"
        " WHERE audit_id = ? AND collector = 'supervisors'",
        (AUDIT_ID,),
    ).fetchone()
    assert row[0] == "ok"
    assert row[1] is None

    requested = json.loads(
        conn.execute(
            "SELECT requested FROM audit WHERE audit_id = ?", (AUDIT_ID,)
        ).fetchone()[0]
    )
    assert len(requested) == 20, f"the v0.5 set is twenty collectors: {requested}"
    assert "supervisors" in requested
    stored = {
        r[0]
        for r in conn.execute(
            "SELECT collector FROM collector_result WHERE audit_id = ?", (AUDIT_ID,)
        )
    }
    assert stored == set(requested), "every requested collector has exactly one row"


def test_an_empty_answer_says_why_it_is_empty(conn) -> None:
    # `supervisors: []` on a root that declares nothing is a fact, and §6.19
    # requires the emptiness to be ours when it is ours: `--root` consults no
    # marker, so `observed` would be a guess about every row that is not
    # published. The note is the difference between "no supervisor here" and
    # "I did not look where supervisors declare themselves".
    data = supervisors_data(conn)
    assert set(data) == {"supervisors", "sources"}
    assert data["supervisors"] == []

    notes = [
        r[0]
        for r in conn.execute(
            "SELECT message FROM note WHERE audit_id = ? AND collector = 'supervisors'",
            (AUDIT_ID,),
        )
    ]
    assert any(
        "runtime markers were not consulted in --root mode" in note for note in notes
    ), "an empty list must name the limit that emptied it"
    assert any("our limit, not the image's" in note for note in notes), (
        "the limit is ours: blaming the image for a restriction we imposed "
        "would be the one lie this project cannot afford (probe AGENTS rule 8)"
    )


def test_every_configured_source_is_consulted_relative_and_sorted(conn) -> None:
    # The `sources[]` ladder is what makes the empty list readable: eleven
    # configured declaration paths, each answered rather than skipped, none of
    # them absolute (an absolute path would leak the operator's tree into an
    # archived audit), sorted by (source, path) like every other array.
    sources = supervisors_data(conn)["sources"]
    assert [(s["source"], s["path"], s["outcome"]) for s in sources] == [
        ("config", "etc/cron.d", "absent"),
        ("config", "etc/crontab", "absent"),
        ("config", "etc/dinit.d", "absent"),
        ("config", "etc/s6-overlay/s6-rc.d", "absent"),
        ("config", "etc/service", "absent"),
        ("config", "etc/supervisor/conf.d", "absent"),
        ("config", "etc/supervisor/supervisord.conf", "absent"),
        ("config", "etc/supervisord.conf", "absent"),
        ("config", "etc/supervisord.d", "absent"),
        ("config", "etc/sv", "absent"),
        ("config", "var/spool/cron", "absent"),
    ]
    for source in sources:
        assert source["detail"] is None
        assert not source["path"].startswith("/")
    # No `runtime` row at all: in `--root` mode the runtime ladder is not
    # consulted, and a path we never looked at must not be published as one we
    # looked at and found absent.
    assert {s["source"] for s in sources} == {"config"}
