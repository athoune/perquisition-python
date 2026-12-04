"""The container inventory has one owner, and "unanswered" is never "empty".

`containers_of` is what `container_distro` builds its verdict on: a `[]` it
did not read is an Alpine container silently scanned against the host's
advisories. The owner of the fact moves with the probe (SPECS §6.10 hands it
to §6.18's `containers` collector), so the accessor reads the owner *from the
audit* — and every way the audit can fail to answer raises instead of
returning a list nobody collected.

Each test below is a way the old code lied, pinned in the direction it lied.
"""

from __future__ import annotations

import json

import pytest
from conftest import AUDIT_ID, add_container

from perquisition.sbom import DistroError, build_sbom, container_distro, containers_of

# A §6.18-shaped payload: the fields both owners publish for a container, plus
# the section's own `runtimes`/`sources` so the fixture reads like the spec.
NEW_OWNER_DATA = {
    "containers": [
        {
            "id": "aaaa11112222",
            "name": "forgejo",
            "image": "codeberg.org/forgejo/forgejo:16",
            "distro": {"id": "alpine", "version_id": "3.23.6"},
        },
        {
            "id": "bbbb33334444",
            "name": "sidecar",
            "image": "registry.example/sidecar:1.2",
            "distro": None,
        },
    ],
    "runtimes": [
        {"runtime": "docker", "detected": True, "answered": True, "containers_seen": 2}
    ],
    "sources": [],
}


def add_containers_collector(
    conn, data: dict | None = None, status: str = "ok"
) -> None:
    """Give the loaded audit a `containers` result (SPECS §6.18's owner).

    An upsert, not an insert: the vendored v0.9 fixture already carries the
    result (an empty `--root` inventory with its note), and a second INSERT
    would only violate the one-result-per-collector key.
    """
    payload = json.dumps(data if data is not None else NEW_OWNER_DATA)
    cursor = conn.execute(
        "UPDATE collector_result SET status = ?, data = ?"
        " WHERE audit_id = ? AND collector = 'containers'",
        (status, payload, AUDIT_ID),
    )
    if cursor.rowcount == 0:
        conn.execute(
            "INSERT INTO collector_result (audit_id, collector, status, data)"
            " VALUES (?, 'containers', ?, ?)",
            (AUDIT_ID, status, payload),
        )
    conn.commit()


def packages_data(conn) -> dict:
    row = conn.execute(
        "SELECT data FROM collector_result WHERE audit_id = ?"
        " AND collector = 'packages'",
        (AUDIT_ID,),
    ).fetchone()
    return json.loads(row[0])


def set_packages(conn, data: dict, status: str = "ok") -> None:
    conn.execute(
        "UPDATE collector_result SET data = ?, status = ?"
        " WHERE audit_id = ? AND collector = 'packages'",
        (json.dumps(data), status, AUDIT_ID),
    )
    conn.commit()


def remove_collector(conn, collector: str) -> None:
    """Delete a collector's result (and its notes), leaving the selection alone."""
    conn.execute(
        "DELETE FROM note WHERE audit_id = ? AND collector = ?",
        (AUDIT_ID, collector),
    )
    conn.execute(
        "DELETE FROM collector_result WHERE audit_id = ? AND collector = ?",
        (AUDIT_ID, collector),
    )
    conn.commit()


def forget_selection(conn, collector: str = "containers") -> None:
    """Drop a collector from the audit's selection.

    The fixture's own `requested` names every collector it asked for, and that
    is the authority on "asked for and published nothing" (probe SPECS §3).
    Deleting the result without touching the selection builds an audit §6.18's
    accessor must refuse *before* it reaches the packages fallback — correct,
    but not the case these tests mean to exercise.
    """
    row = conn.execute(
        "SELECT requested, implicit, excluded FROM audit WHERE audit_id = ?",
        (AUDIT_ID,),
    ).fetchone()
    kept = [
        json.dumps([c for c in json.loads(row[i] or "[]") if c != collector])
        for i in range(3)
    ]
    conn.execute(
        "UPDATE audit SET requested = ?, implicit = ?, excluded = ? WHERE audit_id = ?",
        (*kept, AUDIT_ID),
    )
    conn.commit()


def test_the_new_owner_answers_even_when_packages_publishes_no_list(conn) -> None:
    # The exact transition §6.10 and §6.18 describe: packages stops publishing
    # `containers[]` — the v0.9 fixture no longer carries it — and the
    # inventory moves to its own collector. Reading packages here returns []
    # ("no containers on this host"), which is the lie the move prevents.
    assert "containers" not in packages_data(conn), (
        "the fixture's packages result must not carry the old list"
    )
    add_containers_collector(conn)

    inventory = containers_of(conn, AUDIT_ID)
    assert [c["id"] for c in inventory] == ["aaaa11112222", "bbbb33334444"]
    assert inventory[0]["distro"] == {"id": "alpine", "version_id": "3.23.6"}
    assert inventory[1]["distro"] is None  # null is an answer, not a gap


def test_one_owner_per_fact_the_new_one_wins(conn) -> None:
    # Both halves can exist during a transition (the probe published both for
    # one release), and two lists with different membership is the two-truths
    # bug this accessor exists to prevent. The section that owns the fact
    # answers; the other one is not consulted.
    packages = packages_data(conn)
    packages["containers"] = [
        {
            "id": "oldowner0000",
            "name": "old",
            "image": "old:1",
            "distro": {"id": "debian", "version_id": "12"},
        }
    ]
    set_packages(conn, packages)
    add_containers_collector(conn)

    assert [c["id"] for c in containers_of(conn, AUDIT_ID)] == [
        "aaaa11112222",
        "bbbb33334444",
    ]


def test_an_unusable_new_owner_is_not_an_empty_inventory(conn) -> None:
    # A `containers` result that did not answer (skipped, denied, timeout) is
    # "we do not know", and [] would be "there are none" — the silent absence
    # the probe's §6.18 is written around.
    add_containers_collector(conn, status="skipped")

    with pytest.raises(DistroError, match="unanswered — not an empty inventory"):
        containers_of(conn, AUDIT_ID)


def test_a_result_that_is_missing_is_refused_when_the_selection_asks_for_it(
    conn,
) -> None:
    # No row, but the envelope's own selection names the collector: it was
    # asked for and published nothing. `audit.requested`/`implicit`/`excluded`
    # are the authority on selection (probe SPECS §3), and they are the only
    # place an audit can say "this was never collected". The vendored fixture's
    # own `requested` already names `containers`, so removing the result is the
    # whole setup — no synthetic selection needed.
    remove_collector(conn, "containers")

    with pytest.raises(DistroError, match="named in this audit's selection"):
        containers_of(conn, AUDIT_ID)


def test_an_audit_with_no_inventory_row_cannot_claim_no_containers(conn) -> None:
    # The old code returned [] here: an audit whose scan never arrived
    # reported "no containers on this host", and the SBOM path went on to scan
    # a container against the host's distro. Under §6.18 the authority is the
    # `containers` result; the packages fallback only answers for an audit old
    # enough not to carry it — so neither row, and a selection that no longer
    # names the collector, is the gap this refuses.
    remove_collector(conn, "containers")
    remove_collector(conn, "packages")
    forget_selection(conn)

    with pytest.raises(DistroError, match="no container inventory"):
        containers_of(conn, AUDIT_ID)


def test_an_unusable_packages_result_is_refused(conn) -> None:
    # The packages fallback still owns the fact for an audit outside §6.18's
    # reach: with the new result gone and the selection not naming it, a
    # degraded packages result must refuse rather than read as empty.
    remove_collector(conn, "containers")
    forget_selection(conn)
    data = packages_data(conn)
    data["containers"] = [
        {"id": "deadbeefcafe", "name": "x", "image": "y", "distro": None}
    ]
    set_packages(conn, data, status="error")

    with pytest.raises(DistroError, match="reported 'error'"):
        containers_of(conn, AUDIT_ID)


def test_a_usable_result_without_the_key_still_reads_as_no_containers(conn) -> None:
    # The one [] that is an answer: §6.10 omits an empty list, so a packages
    # result that answered and carries no key says the host has none. Refusing
    # here would make every container-less host unscannable — the over-strict
    # mirror of the bug above. The fallback is the subject, so the new owner
    # and its selection entry are removed first; with them present the answer
    # would come from §6.18 instead.
    assert "containers" not in packages_data(conn)
    remove_collector(conn, "containers")
    forget_selection(conn)
    assert containers_of(conn, AUDIT_ID) == []


def test_the_refusal_cites_the_pointer_it_read_from(conn) -> None:
    # Half an evidence is a message naming the collector but not the path: the
    # findings rule this library itself enforces asks for the pointer. The
    # pointer follows the owner — §6.18's result answers for the vendored
    # fixture, and the packages fallback is cited once that result and its
    # selection entry are gone.
    with pytest.raises(DistroError, match=r"\(/results/containers/data/containers\)"):
        container_distro(conn, AUDIT_ID, "deadbeefcafe")

    remove_collector(conn, "containers")
    forget_selection(conn)
    with pytest.raises(DistroError, match=r"\(/results/packages/data/containers\)"):
        container_distro(conn, AUDIT_ID, "deadbeefcafe")


def test_a_document_carries_the_gap_instead_of_being_refused(conn) -> None:
    # The container-scoped SBOM decorates itself with the container's name and
    # image. That decoration is the one thing here that must not turn into a
    # refusal — but silence would be worse: the property says the inventory
    # was unreadable, with the reason, instead of leaving a reader to infer
    # the image never had a name.
    cid = add_container(conn)
    # Neither owner can answer now: the document must still build, with the
    # gap carried as a property rather than a silent absence.
    remove_collector(conn, "containers")
    remove_collector(conn, "packages")
    forget_selection(conn)

    doc = build_sbom(conn, AUDIT_ID, ("alpine", "3.21"), container=cid)
    meta = {p["name"]: p["value"] for p in doc["metadata"]["properties"]}
    assert meta["perquisition:scope"] == f"container:{cid}"
    assert meta["perquisition:container_inventory"].startswith("unavailable:")
    assert "no container inventory" in meta["perquisition:container_inventory"]
    assert "perquisition:container_name" not in meta
