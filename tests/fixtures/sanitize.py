"""Sanitize a raw perquisition audit on STDIN for use as a committed fixture.

The envelope of SPECS.md §3 carries host identity (hostname, machine_id,
boot_id) and the audited root path, which on a workstation leaks the operator's
username. A committed fixture must leak neither, so the regeneration pipeline
is `probe | sanitize > audit-offline.json`: the shapes stay real, only the
identity is replaced.

The audit id is replaced too, and is the one thing a fixture must choose: two
committed fixtures with the same id cannot be loaded into one database, and one
database is how successive audits are compared. `--id` names it explicitly.

Run from the repository root (see the Fixtures section of the README).
"""

import argparse
import json
import sys

FIXTURE_ID = "00000000-0000-4000-8000-000000000001"
FIXTURE_HOSTNAME = "fixture"
# The tree committed *in this repository* (tests/fixtures/root) — fixtures
# generated here are taken from it. The old value, `analysis/tests/fixtures/root`,
# named the probe's tree from when this package lived there; it produced
# fixtures pointing at a tree nobody had, which is the same lie the probe's
# published fixture carried. The probe now writes its own `schema/fixtures/root`.
FIXTURE_ROOT = "tests/fixtures/root"


def sanitize(env: dict, audit_id: str = FIXTURE_ID) -> dict:
    audit = env["audit"]
    audit["id"] = audit_id
    audit["hostname"] = FIXTURE_HOSTNAME
    audit["machine_id"] = None
    audit["boot_id"] = None
    # The probe resolves --root to an absolute path; the committed fixture
    # records the repository-relative one so it reads the same everywhere.
    if audit.get("root"):
        audit["root"] = FIXTURE_ROOT
    return env


def main() -> int:
    parser = argparse.ArgumentParser(
        description="sanitise a perquisition audit on STDIN"
    )
    parser.add_argument(
        "--id",
        default=FIXTURE_ID,
        help="audit id to write: one per committed fixture (default: the offline one)",
    )
    args = parser.parse_args()
    env = json.load(sys.stdin)
    json.dump(sanitize(env, args.id), sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
