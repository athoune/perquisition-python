"""Command line entry point: `perquisition-analysis <command>`.

Deliberately small. This is the local side of the fence, where scripts are
ephemeral — the CLI only does the two things every analysis needs: put an audit
into SQLite, and show what is in there.
"""

from __future__ import annotations

import argparse
import sqlite3
import sys
from pathlib import Path

from . import __version__
from . import grype as grype_tool
from .db import (
    DatabaseError,
    connect,
    create_schema,
    load_file,
    record_grype_run,
)
from .envelope import EnvelopeError
from .sbom import (
    DistroError,
    audit_distro,
    build_sbom,
    container_distro,
    containers_of,
    package_container_key,
    write_json,
    write_sbom,
)


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (EnvelopeError, DatabaseError, DistroError, grype_tool.GrypeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except sqlite3.Error as exc:
        print(f"error: sqlite: {exc}", file=sys.stderr)
        return 1


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="perquisition-analysis",
        description="Load perquisition audits into SQLite and look at them.",
    )
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    load = sub.add_parser("load", help="load an audit JSON into a SQLite database")
    load.add_argument("audit", help="audit file as emitted on the probe's STDOUT")
    load.add_argument(
        "--db",
        help="destination database (default: the audit file with a .sqlite suffix)",
    )
    load.add_argument(
        "--force",
        action="store_true",
        help="replace the rows of an audit id already present",
    )
    load.set_defaults(func=_cmd_load)

    summary = sub.add_parser("summary", help="print what the database holds")
    summary.add_argument("--db", required=True, help="database to summarize")
    summary.set_defaults(func=_cmd_summary)

    scan = sub.add_parser(
        "grype",
        help="build the SBOM of an audit and scan it with grype (needs the grype binary)",
    )
    scan.add_argument("--db", required=True, help="database holding the loaded audit")
    scan.add_argument(
        "--audit",
        help="audit id to scan; required when the database holds several",
    )
    scan.add_argument(
        "--out",
        help="directory for the SBOM and report files (default: <db>-grype/ beside the database)",
    )
    scan.add_argument(
        "--container-distro",
        action="append",
        metavar="ID=id:version",
        default=[],
        help=(
            "assert one container's distro when the audit has none (repeatable;"
            " containers[].distro is null for distroless images and for audits"
            " older than the field)"
        ),
    )
    scan.add_argument(
        "--distro",
        help="override the distro context as id:version (default: the audit's own distribution facts)",
    )
    scan.add_argument(
        "--timeout",
        type=float,
        default=grype_tool.DEFAULT_TIMEOUT,
        help=f"seconds before grype is considered hung (default {grype_tool.DEFAULT_TIMEOUT:g})",
    )
    scan.set_defaults(func=_cmd_grype)
    return parser


def _cmd_load(args: argparse.Namespace) -> int:
    audit_path = Path(args.audit)
    db_path = Path(args.db) if args.db else audit_path.with_suffix(".sqlite")
    conn = connect(db_path)
    try:
        audit_id = load_file(conn, audit_path, force=args.force)
        counts = {
            status: n
            for status, n in conn.execute(
                "SELECT status, COUNT(*) FROM collector_result"
                " WHERE audit_id = ? GROUP BY status ORDER BY status",
                (audit_id,),
            )
        }
        total_packages = conn.execute(
            "SELECT COUNT(*) FROM package WHERE audit_id = ?", (audit_id,)
        ).fetchone()[0]
    finally:
        conn.close()
    breakdown = ", ".join(f"{status}={n}" for status, n in counts.items())
    print(f"loaded {audit_id} -> {db_path} ({breakdown}; packages={total_packages})")
    return 0


def _cmd_summary(args: argparse.Namespace) -> int:
    conn = connect(args.db)
    try:
        has_schema = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'audit'"
        ).fetchone()
        if has_schema is None:
            print("no audit loaded")
            return 0
        has_runs = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'grype_run'"
        ).fetchone()
        audits = conn.execute(
            "SELECT audit_id, hostname, mode, schema_version, probe_version,"
            " started_at FROM audit ORDER BY loaded_at, audit_id"
        ).fetchall()
        if not audits:
            print("no audit loaded")
            return 0
        for audit in audits:
            print(
                f"audit {audit['audit_id']}  host={audit['hostname']!r}"
                f"  mode={audit['mode']}  envelope={audit['schema_version']}"
                f"  probe={audit['probe_version']}  started={audit['started_at']}"
            )
            for row in conn.execute(
                "SELECT collector, status, error_code, duration_ms"
                " FROM collector_result WHERE audit_id = ?"
                " ORDER BY collector",
                (audit["audit_id"],),
            ):
                reason = f"  ({row['error_code']})" if row["error_code"] else ""
                print(
                    f"  {row['collector']:<16} {row['status']:<8}"
                    f" {row['duration_ms']:>6} ms{reason}"
                )
            packages = conn.execute(
                "SELECT COUNT(DISTINCT manager), COUNT(*) FROM package"
                " WHERE audit_id = ?",
                (audit["audit_id"],),
            ).fetchone()
            print(f"  packages: {packages[1]} records, {packages[0]} managers")
            if has_runs:
                for run in conn.execute(
                    "SELECT run, scope, grype_version, matches, db_built, distro"
                    " FROM grype_run WHERE audit_id = ? ORDER BY run",
                    (audit["audit_id"],),
                ):
                    print(
                        f"  grype run {run['run']} scope {run['scope']}:"
                        f" {run['matches']} matches"
                        f" vs {run['distro']} (grype {run['grype_version']},"
                        f" db built {run['db_built']})"
                    )
    finally:
        conn.close()
    return 0


def _resolve_audit(conn: sqlite3.Connection, wanted: str | None) -> str:
    if wanted:
        if (
            conn.execute("SELECT 1 FROM audit WHERE audit_id = ?", (wanted,)).fetchone()
            is None
        ):
            raise DatabaseError(f"audit {wanted} is not loaded in this database")
        return wanted
    ids = [
        row[0]
        for row in conn.execute(
            "SELECT audit_id FROM audit ORDER BY loaded_at, audit_id"
        )
    ]
    if not ids:
        raise DatabaseError("no audit loaded; run `load` first")
    if len(ids) == 1:
        return ids[0]
    raise DatabaseError(
        f"this database holds {len(ids)} audits; choose one with --audit: "
        + ", ".join(ids)
    )


def _parse_distro(value: str) -> tuple[str, str]:
    parts = value.replace("@", ":").split(":")
    if len(parts) != 2 or not all(parts):
        raise grype_tool.GrypeError(
            f"--distro must be id:version (e.g. debian:12), got {value!r}"
        )
    return parts[0], parts[1]


def _parse_container_distros(values: list[str]) -> dict[str, tuple[str, str]]:
    """--container-distro <container-id>=<id:version>, repeatable."""
    out: dict[str, tuple[str, str]] = {}
    for value in values:
        container_id, sep, distro = value.partition("=")
        parts = distro.replace("@", ":").split(":") if sep else []
        if not container_id or len(parts) != 2 or not all(parts):
            raise grype_tool.GrypeError(
                "--container-distro must be container-id=id:version"
                f" (e.g. 5c2de2e0541a=alpine:3.21), got {value!r}"
            )
        out[container_id] = (parts[0], parts[1])
    return out


def _cmd_grype(args: argparse.Namespace) -> int:
    conn = connect(args.db)
    try:
        # Idempotent: a database loaded before this feature existed gets the
        # grype tables here instead of failing on its first scan.
        create_schema(conn)
        audit_id = _resolve_audit(conn, args.audit)
        packages = conn.execute(
            "SELECT COUNT(*) FROM package WHERE audit_id = ?", (audit_id,)
        ).fetchone()[0]
        if packages == 0:
            raise DatabaseError(
                f"audit {audit_id} has no packages loaded; nothing to scan"
            )
        # One document per scope: the host first — its distro refusal is the
        # one that stops everything — then every container the audit reported.
        # A container is never folded into the host's document: its purls are
        # namespaced by a distro the host does not run.
        overrides = _parse_container_distros(args.container_distro or [])
        scopes: list[tuple[str, str | None]] = [("host", None)]
        for container in containers_of(conn, audit_id):
            # The package rows may spell the id differently from the inventory
            # (audits emitted before probe 0.10.0 carry a 12-character prefix).
            # Joining on the inventory's spelling alone found zero rows and
            # reported a container with packages as having nothing to scan.
            try:
                key = package_container_key(conn, audit_id, container["id"])
            except DistroError as exc:
                print(f"scope container:{container['id']}: SKIPPED — {exc}")
                continue
            records = conn.execute(
                "SELECT COUNT(*) FROM package WHERE audit_id = ? AND container = ?",
                (audit_id, key),
            ).fetchone()[0]
            if records == 0:
                # Explicit, not silent: an inventory with no records has
                # nothing to scan, and saying so is not a failure.
                print(
                    f"scope container:{container['id']}: 0 packages —"
                    " no document (nothing to scan)"
                )
                continue
            scopes.append((f"container:{container['id']}", container["id"]))

        out = (
            Path(args.out)
            if args.out
            else Path(args.db).parent / (Path(args.db).stem + "-grype")
        )
        grype_bin: str | None = None
        status: dict | None = None

        for scope, container_id in scopes:
            try:
                if container_id is None:
                    distro = (
                        _parse_distro(args.distro)
                        if args.distro
                        else audit_distro(conn, audit_id)
                    )
                elif container_id in overrides:
                    distro = overrides[container_id]
                else:
                    distro = container_distro(conn, audit_id, container_id)
            except DistroError as exc:
                if container_id is None:
                    raise  # the host's distro is not optional
                # Refused for this scope only: scoping the refusal is the
                # whole point of scoping the scan. The reason — and the
                # --container-distro escape it carries — is printed, not
                # swallowed, and the host's scan is unaffected.
                print(f"scope {scope}: SKIPPED — {exc}")
                continue
            distro_str = f"{distro[0]}:{distro[1]}"
            suffix = "host" if container_id is None else f"container-{container_id}"

            sbom = build_sbom(conn, audit_id, distro, container=container_id)
            sbom_path = out / f"sbom-{audit_id}-{suffix}.json"
            sbom_sha = write_sbom(sbom, sbom_path)

            if grype_bin is None:
                # After the first SBOM is on disk, on purpose: when grype's own
                # database is unusable, the document that caused it must exist
                # to be inspected, and the refusal keeps its wording.
                grype_bin = grype_tool.locate()
                status = grype_tool.db_status(grype_bin, timeout=args.timeout)
                grype_tool.require_valid_db(status)

            report, _stderr = grype_tool.scan(
                grype_bin, sbom_path, distro_str, timeout=args.timeout
            )
            echo = grype_tool.check_report_distro(report, *distro)

            report_path = out / f"report-{audit_id}-{suffix}.json"
            report_sha = write_json(report, report_path)
            run = record_grype_run(
                conn,
                audit_id,
                report=report,
                distro=distro_str,
                report_distro=echo,
                grype_version=grype_tool.grype_version(report),
                db_schema=status.get("schemaVersion"),
                db_built=status.get("built"),
                config_sha256=grype_tool.config_fingerprint(report),
                sbom_path=str(sbom_path),
                sbom_sha256=sbom_sha,
                report_path=str(report_path),
                report_sha256=report_sha,
                scope=scope,
            )
            severities = conn.execute(
                "SELECT severity, COUNT(*) AS n FROM vulnerability"
                " WHERE audit_id = ? AND run = ? GROUP BY severity",
                (audit_id, run),
            ).fetchall()
            order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Negligible": 4}
            breakdown = ", ".join(
                f"{row['severity'] or 'unknown'}={row['n']}"
                for row in sorted(
                    severities,
                    key=lambda r: (order.get(r["severity"], 9), r["severity"] or ""),
                )
            )
            total = sum(row["n"] for row in severities)
            print(
                f"run {run} scope {scope}: {total} matches"
                + (f" ({breakdown})" if breakdown else "")
                + f" vs {distro_str}"
            )
            print(
                f"  grype {grype_tool.grype_version(report)}, db built"
                f" {status.get('built')} ({status.get('schemaVersion')})"
            )
            print(f"  sbom:    {sbom_path}  sha256={sbom_sha}")
            print(f"  report:  {report_path}  sha256={report_sha}")
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
