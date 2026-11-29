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
    """Give the loaded audit a `containers` result (SPECS §6.18's owner)."""
    conn.execute(
        "INSERT INTO collector_result (audit_id, collector, status, data)"
        " VALUES (?, 'containers', ?, ?)",
        (AUDIT_ID, status, json.dumps(data if data is not None else NEW_OWNER_DATA)),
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


def set_selection(conn, *, excluded: list[str] | None = None) -> None:
    conn.execute(
        "UPDATE audit SET excluded = ? WHERE audit_id = ?",
        (json.dumps(excluded or []), AUDIT_ID),
    )
    conn.commit()


def test_the_new_owner_answers_even_when_packages_publishes_no_list(conn) -> None:
    # The exact transition §6.10 and §6.18 describe: packages stops publishing
    # `containers[]`, and the inventory moves to its own collector. Reading
    # packages here returns [] — "no containers on this host" — which is the
    # lie the move is built to prevent.
    assert "containers" not in packages_data(conn), (
        "the fixture must start on the old owner"
    )
    add_containers_collector(conn)

    inventory = containers_of(conn, AUDIT_ID)
    assert [c["id"] for c in inventory] == ["aaaa11112222", "bbbb33334444"]
    assert inventory[0]["distro"] == {"id": "alpine", "version_id": "3.23.6"}
    assert inventory[1]["distro"] is None  # null is an answer, not a gap


def test_one_owner_per_fact_the_new_one_wins(conn) -> None:
    # Both halves can exist during a transition (the probe publishes both for
    # one release), and two lists with different membership is the two-truths
    # bug this accessor exists to prevent. The section that owns the fact
    # answers; the other one is not consulted.
    add_container(conn, cid="oldowner0000", distro={"id": "debian", "version_id": "12"})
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
    # asked for (or excluded) and published nothing. `audit.requested` and
    # `excluded` are the authority on selection (SPECS §3), and they are the
    # only place an audit can say "this was never collected".
    set_selection(conn, excluded=["containers"])

    with pytest.raises(DistroError, match="named in this audit's selection"):
        containers_of(conn, AUDIT_ID)


def test_an_audit_without_a_packages_result_cannot_claim_no_containers(conn) -> None:
    # The old code returned [] here: an audit loaded with `--skip packages`,
    # or one whose result never arrived, reported "no containers on this host"
    # and the SBOM path went on to scan a container against the host's distro.
    conn.execute(
        "DELETE FROM collector_result WHERE audit_id = ? AND collector = 'packages'",
        (AUDIT_ID,),
    )
    conn.commit()

    with pytest.raises(DistroError, match="no container inventory"):
        containers_of(conn, AUDIT_ID)


def test_an_unusable_packages_result_is_refused(conn) -> None:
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
    # mirror of the bug above.
    assert "containers" not in packages_data(conn)
    assert containers_of(conn, AUDIT_ID) == []


def test_the_refusal_cites_the_pointer_it_read_from(conn) -> None:
    # Half an evidence is a message naming the collector but not the path: the
    # findings rule this library itself enforces asks for the pointer.
    with pytest.raises(DistroError, match=r"\(/results/packages/data/containers\)"):
        container_distro(conn, AUDIT_ID, "deadbeefcafe")

    add_containers_collector(conn)
    with pytest.raises(DistroError, match=r"\(/results/containers/data/containers\)"):
        container_distro(conn, AUDIT_ID, "deadbeefcafe")


def test_a_document_carries_the_gap_instead_of_being_refused(conn) -> None:
    # The container-scoped SBOM decorates itself with the container's name and
    # image. That decoration is the one thing here that must not turn into a
    # refusal — but silence would be worse: the property says the inventory
    # was unreadable, with the reason, instead of leaving a reader to infer
    # the image never had a name.
    cid = add_container(conn)
    conn.execute(
        "DELETE FROM collector_result WHERE audit_id = ? AND collector = 'packages'",
        (AUDIT_ID,),
    )
    conn.commit()

    doc = build_sbom(conn, AUDIT_ID, ("alpine", "3.21"), container=cid)
    meta = {p["name"]: p["value"] for p in doc["metadata"]["properties"]}
    assert meta["perquisition:scope"] == f"container:{cid}"
    assert meta["perquisition:container_inventory"].startswith("unavailable:")
    assert "no container inventory" in meta["perquisition:container_inventory"]
    assert "perquisition:container_name" not in meta
