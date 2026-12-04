"""Shared fixtures: a loaded audit and a fake grype executable.

The fake grype follows the same idea as the probe's fake-exec tests: every
argv, exit code and stdout shape this tool depends on is exercised without
grype installed, without network, and without a vulnerability database. The
real tool gets its own integration test, skipped when it is absent.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from perquisition.db import connect, load_file

FIXTURE = Path(__file__).parent / "fixtures" / "audit-offline.json"
REPORT_FIXTURE = Path(__file__).parent / "fixtures" / "grype-report-debian12.json"
AUDIT_ID = "00000000-0000-4000-8000-000000000001"

# Behaviours are selected with FAKE_GRYPE_MODE so one script covers the happy
# path, both failure points (status and scan), a hang for the timeout, and two
# malformed outputs. FAKE_GRYPE_DB / FAKE_GRYPE_REPORT swap in other documents.
FAKE_GRYPE = r"""#!/usr/bin/env python3
import json, os, sys, time

argv = sys.argv[1:]
log = os.environ.get("FAKE_GRYPE_LOG")
if log:
    with open(log, "a") as fh:
        fh.write(json.dumps(argv) + "\n")

mode = os.environ.get("FAKE_GRYPE_MODE", "ok")
is_status = argv[:2] == ["db", "status"]
is_scan = bool(argv) and argv[0].startswith("sbom:")

if mode == "hang":
    time.sleep(120)
if mode == "fail-status" and is_status:
    sys.stderr.write("fake: status refused\n"); sys.exit(3)
if mode == "fail-scan" and is_scan:
    sys.stderr.write("fake: scan refused\n"); sys.exit(3)
if mode == "badjson-status" and is_status:
    print("this is not json"); sys.exit(0)
if mode == "badreport" and is_scan:
    print("{}"); sys.exit(0)

if is_status:
    doc = {
        "schemaVersion": "v6.1.10-fake",
        "built": "2026-11-27T06:22:11Z",
        "valid": True,
        "path": "/fake/vulnerability.db",
        "from": "https://example.invalid/db",
    }
    override = os.environ.get("FAKE_GRYPE_DB")
    if override:
        doc = json.load(open(override))
    print(json.dumps(doc)); sys.exit(0)

if is_scan:
    override = os.environ.get("FAKE_GRYPE_REPORT")
    if override:
        doc = json.load(open(override))
    else:
        doc = {
            "matches": [{
                "vulnerability": {
                    "id": "CVE-FAKE-1", "severity": "High",
                    "namespace": "debian:distro:debian:12",
                    "dataSource": "https://example.invalid/CVE-FAKE-1",
                    "risk": 7.5,
                    "fix": {"state": "fixed", "versions": ["1.2.4-1"]},
                },
                "artifact": {
                    "name": "openssl", "version": "3.0.11-1~deb12u2",
                    "type": "deb", "purl": "pkg:deb/debian/openssl@3.0.11-1~deb12u2",
                },
                "matchDetails": [{"type": "exact-indirect-match"}],
            }],
            "distro": {"name": "debian", "version": "12", "idLike": ["debian"]},
            "descriptor": {
                "name": "grype", "version": "0.0.0-fake",
                "configuration": {"marker": "fake"},
            },
        }
    print(json.dumps(doc)); sys.exit(0)

if argv[:1] == ["version"]:
    print(json.dumps({"application": "grype", "version": "0.0.0-fake"}))
    sys.exit(0)

sys.stderr.write("fake grype: unexpected argv %r\n" % (argv,))
sys.exit(4)
"""


@pytest.fixture
def conn(tmp_path: Path):
    """A database holding the committed fixture audit."""
    c = connect(tmp_path / "audit.sqlite")
    load_file(c, FIXTURE)
    yield c
    c.close()


@pytest.fixture
def fake_grype(tmp_path: Path, monkeypatch) -> Path:
    """A fake `grype` first on PATH, logging every argv it is given."""
    bin_dir = tmp_path / "fake-bin"
    bin_dir.mkdir()
    script = bin_dir / "grype"
    script.write_text(FAKE_GRYPE)
    script.chmod(script.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    log = tmp_path / "grype-argv.log"
    monkeypatch.setenv("FAKE_GRYPE_LOG", str(log))
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    return script


@pytest.fixture
def grype_argv(tmp_path: Path):
    """Read back what the fake grype was asked to do."""
    log = tmp_path / "grype-argv.log"

    def read() -> list[list[str]]:
        if not log.exists():
            return []
        return [json.loads(line) for line in log.read_text().splitlines()]

    return read


# The shape a loaded audit must have for scope tests: package rows tagged with
# the id `packages[].container` carries, plus the `data.containers` entry
# `containers[].distro` is read from. Both halves matter — the distro lives
# only in the second one. `package_id` mirrors an audit emitted before probe
# 0.10.0, where the packages half was a 12-character prefix of the inventory's
# full id: the case that made a container scope read zero packages.
DEFAULT_CONTAINER_DISTRO = {"id": "alpine", "version_id": "3.21"}


def add_container(
    conn,
    *,
    cid: str = "5c2de2e0541a",
    package_id: str | None = None,
    name: str = "forgejo",
    image: str = "codeberg.org/forgejo/forgejo:16",
    distro: dict | None = DEFAULT_CONTAINER_DISTRO,
    records: int = 2,
    manager: str = "apk",
) -> str:
    """Give the loaded fixture audit one container; returns its inventory id.

    The inventory has an owner, and the owner moved with the probe: from
    `packages[].containers` to §6.18's `containers` collector (probe SPECS
    §6.10, §6.18). The container is seeded in the section that answers for the
    vendored fixture — a `--root` tree, whose own inventory is empty by
    construction, so every test adds the row it needs. The package rows are
    what a container-scoped SBOM reads.

    `distro=None` mirrors an image with no os-release (distroless, or a probe
    older than the field) — the case that must be refused rather than answered
    with the host's identity. `package_id` writes the package rows under a
    different spelling of the same id (a prefix), which is what an audit
    emitted before probe 0.10.0 carries.
    """
    # Positions are allocated past whatever is already there: two containers in
    # one audit must not collide on the primary key.
    position = conn.execute(
        "SELECT COALESCE(MAX(position), 0) FROM package WHERE audit_id = ?",
        (AUDIT_ID,),
    ).fetchone()[0]
    stored_id = package_id or cid
    for i in range(records):
        conn.execute(
            "INSERT INTO package (audit_id, position, manager, name, version,"
            " arch, db, container) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                AUDIT_ID,
                position + 1 + i,
                manager,
                f"in-container-{i}",
                "1.0",
                "aarch64",
                "/lib/apk/db/installed",
                stored_id,
            ),
        )
    row = conn.execute(
        "SELECT data FROM collector_result WHERE audit_id = ?"
        " AND collector = 'containers'",
        (AUDIT_ID,),
    ).fetchone()
    # row[0], not row["data"]: this helper serves both perquisition's Row
    # connections and the plain sqlite3.connect the CLI tests use.
    if row is None:
        data = {"containers": [], "runtimes": [], "sources": []}
        conn.execute(
            "INSERT INTO collector_result (audit_id, collector, status, data)"
            " VALUES (?, 'containers', 'ok', ?)",
            (AUDIT_ID, json.dumps(data)),
        )
    else:
        data = json.loads(row[0])
    containers = data.setdefault("containers", [])
    containers[:] = [c for c in containers if c.get("id") != cid]
    containers.append(
        {
            "id": cid,
            "name": name,
            "image": image,
            "distro": distro,
            "packages": records,
        }
    )
    conn.execute(
        "UPDATE collector_result SET data = ? WHERE audit_id = ?"
        " AND collector = 'containers'",
        (json.dumps(data), AUDIT_ID),
    )
    conn.commit()
    return cid
