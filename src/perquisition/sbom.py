"""Build a CycloneDX SBOM from the packages loaded in the database (SPECS.md §12).

The probe enumerates; the local phase owns the standard. This module turns the
`package` table plus the `distribution` facts into the document Grype reads.

Five decisions, each a place where a plausible SBOM would have been wrong:

- **PURL by manager, namespace by distro, nothing where either is unknown.**
  The purl *type* comes from the manager that produced the record (dpkg -> deb,
  apk -> apk, rpm -> rpm), which is a fact; the namespace comes from the audit's
  own `distribution.id`. pacman and gentoo records get no purl: guessing a
  scheme Grype may not resolve is how a component silently drops out of every
  match. The gap is reported, not papered over.
- **The distro is also a CycloneDX `operating-system` component** (what syft
  writes), so an SBOM that leaves this tool still carries its distro for a
  consumer that runs Grype without `--distro`. Our own runs pass `--distro`
  explicitly: the flag has precedence and stamps every package.
- **`version: null` is kept, not invented.** dpkg entries that were never
  unpacked have no version; a component without a version cannot be matched
  against a vulnerability record, which is the honest outcome, and the record
  says so with a property instead of receiving a fabricated "0".
- **One document per scope.** The host and each container are separate SBOMs,
  namespaced by their *own* distro: a container's packages stamped with the
  host's distro are matched against advisories they do not belong to, and
  against version schemes they do not use. A scope whose distro is unknown is
  refused, never folded into another scope's document.
- **The package join key is the container's full id.** `containers[].id` and
  `packages[].container` are the same string in the probe (SPECS §6.10,
  §6.18); audits emitted before probe 0.10.0 carry a 12-character prefix in the
  packages half. Both spellings are read, and a prefix that names two
  containers is refused instead of attributed to one of them.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import quote

from . import __version__
from .view import USABLE_STATUSES

# One definition of "this collector answered": `USABLE_STATUSES` is the view's
# subset of the probe's four statuses. A second one defined here would be the
# two-truths bug in a smaller room, and it would drift the day `partial`
# changes meaning.

# Manager -> purl scheme (purl-spec "type"). Only what the probe's five
# parsers can produce; anything else is reported as an omitted purl.
PURL_SCHEMES = {"dpkg": "deb", "apk": "apk", "rpm": "rpm"}

SPEC_VERSION = "1.5"


class DistroError(RuntimeError):
    """The audit cannot answer which distro its packages belong to."""


def audit_distro(conn, audit_id: str) -> tuple[str, str]:
    """Return (id, version_id) from the distribution collector's facts.

    Refusing here is deliberate: Grype's OS matching is namespaced
    (debian:12), so scanning without the distro would return "no
    vulnerabilities" for every OS package — the false negative this whole
    phase exists to avoid.
    """
    row = conn.execute(
        "SELECT status, data FROM collector_result"
        " WHERE audit_id = ? AND collector = 'distribution'",
        (audit_id,),
    ).fetchone()
    if row is None or row["data"] is None:
        raise DistroError(
            f"audit {audit_id}: no distribution facts loaded; cannot namespace"
            " OS package matches (load the audit that contains the distribution"
            " collector, or pass --distro id:version if you know better)"
        )
    data = json.loads(row["data"])
    distro_id, version_id = data.get("id"), data.get("version_id")
    if not distro_id or not version_id:
        raise DistroError(
            f"audit {audit_id}: distribution facts are incomplete"
            f" (id={distro_id!r}, version_id={version_id!r}); a missing"
            " VERSION_ID would silently read as 'not this distro' downstream"
        )
    if row["status"] not in ("ok", "partial"):
        raise DistroError(
            f"audit {audit_id}: distribution collector status is"
            f" {row['status']!r}; its facts are not usable as distro context"
        )
    return str(distro_id), str(version_id)


def containers_of(conn, audit_id: str) -> list[dict[str, Any]]:
    """The containers this audit reported, with their own distro facts.

    The inventory has an owner, and the owner moves with the probe: it is
    `packages[].containers` until §6.18's `containers` collector publishes it
    (probe SPECS §6.10 and §6.18 — one owner per fact, which is why the move
    is written down in both sections). Reading the wrong side is always the
    same lie, and it is always in the same direction: a `[]` that reads as
    "no containers here" when it means "nobody asked here".

    So the owner is read *from the audit*, never assumed:

    - `results/containers` is present → it answers, and an unusable status
      raises instead of passing for an empty inventory;
    - no result, but this audit's own selection names that collector → it was
      asked for or excluded and published nothing → raises;
    - otherwise `packages` owns the fact: a missing or unusable packages
      result raises, because an audit loaded without its container scan
      cannot say there are no containers; a usable one that omits the key
      says there are none (§6.10 omits an empty list) — the one `[]` that is
      an answer rather than a gap.

    Refusing is the whole point: this is the accessor `container_distro`
    builds its verdict on, and an "empty" it did not read is an Alpine
    container silently scanned as the host. The caller that only decorates a
    document (`build_sbom`) reads `_container_inventory` itself and carries
    the gap as a property instead of failing.
    """
    containers, _pointer = _container_inventory(conn, audit_id)
    return containers


def _container_inventory(conn, audit_id: str) -> tuple[list[dict[str, Any]], str]:
    """(the inventory, the JSON pointer it was read from), or DistroError.

    The pointer travels with the answer so a refusal can say where the fact
    was expected: a message naming the collector but not the path is half an
    evidence, and this library's own findings rule asks for the pointer.
    """
    row = conn.execute(
        "SELECT status, data FROM collector_result"
        " WHERE audit_id = ? AND collector = 'containers'",
        (audit_id,),
    ).fetchone()
    if row is not None:
        pointer = "/results/containers/data/containers"
        if row[0] not in USABLE_STATUSES or row[1] is None:
            raise DistroError(
                f"audit {audit_id}: the containers collector reported"
                f" {row[0]!r}: this audit cannot say which containers exist,"
                f" so {pointer} is unanswered — not an empty inventory"
                " (SPECS §6.18)"
            )
        return _extract_containers(json.loads(row[1]).get("containers")), pointer

    if "containers" in _selection(conn, audit_id):
        raise DistroError(
            f"audit {audit_id}: the containers collector is named in this"
            " audit's selection but published no result: the inventory is"
            " unanswered, not empty (SPECS §6.18)"
        )

    pointer = "/results/packages/data/containers"
    row = conn.execute(
        "SELECT status, data FROM collector_result"
        " WHERE audit_id = ? AND collector = 'packages'",
        (audit_id,),
    ).fetchone()
    if row is None or row[1] is None:
        raise DistroError(
            f"audit {audit_id}: no container inventory: the packages result"
            " carries no data, and until §6.18's collector answers, that is"
            f" where the probe publishes it ({pointer})"
        )
    if row[0] not in USABLE_STATUSES:
        raise DistroError(
            f"audit {audit_id}: the packages collector reported {row[0]!r}:"
            " the container inventory was not collected, so it cannot be"
            " reported as an empty one"
        )
    return _extract_containers(json.loads(row[1]).get("containers")), pointer


def _selection(conn, audit_id: str) -> set[str]:
    """Every collector name this audit's selection mentions.

    `audit.requested`/`implicit`/`excluded` is the authority on which
    collectors were asked for (probe SPECS §3), and the envelope carries it
    whether or not each of them produced a result — which is exactly the
    distinction an absent result row cannot make on its own.
    """
    row = conn.execute(
        "SELECT requested, implicit, excluded FROM audit WHERE audit_id = ?",
        (audit_id,),
    ).fetchone()
    if row is None:
        return set()
    names: set[str] = set()
    for raw in row:
        for name in json.loads(raw or "[]"):
            names.add(str(name))
    return names


def _extract_containers(value: Any) -> list[dict[str, Any]]:
    """The subset §6.10 and §6.18 both publish, one row per container."""
    containers: list[dict[str, Any]] = []
    for c in value or []:
        cid = str(c.get("id") or "")
        if not cid:
            continue
        containers.append(
            {
                "id": cid,
                "name": str(c.get("name") or ""),
                "image": str(c.get("image") or ""),
                "distro": c.get("distro") or None,
            }
        )
    return containers


def container_distro(conn, audit_id: str, container_id: str) -> tuple[str, str]:
    """(id, version_id) of the container's own distribution.

    Same doctrine as audit_distro: a container scanned against a distro it does
    not run is the same false negative one scope over — so a missing or
    incomplete `containers[].distro` (distroless image, or a probe older than
    the field) is refused with the assertion that would unblock it, never
    defaulted to the host's identity.
    """
    inventory, pointer = _container_inventory(conn, audit_id)
    known = {c["id"]: c for c in inventory}
    if container_id not in known:
        raise DistroError(
            f"audit {audit_id}: container {container_id} is not in this audit"
            f" ({pointer}); there is nothing to namespace its packages with"
        )
    distro = known[container_id].get("distro") or {}
    distro_id, version_id = distro.get("id"), distro.get("version_id")
    if not distro_id or not version_id:
        raise DistroError(
            f"audit {audit_id}: container {container_id} has no distro"
            f" (containers[].distro = {distro!r}: distroless image, or a probe"
            f" older than the field); pass --container-distro"
            f" {container_id}=id:version if you know better"
        )
    return str(distro_id), str(version_id)


def package_container_key(conn, audit_id: str, container_id: str) -> str:
    """The spelling `package.container` uses for one inventory container id.

    The probe publishes the daemon's full id in both places — `containers[].id`
    and `packages[].container` (probe SPECS §6.10, §6.18) — but audits emitted
    before probe 0.10.0 carry a 12-character prefix in the packages half. An
    audit is evidence and cannot be re-emitted, so both spellings must be read,
    and neither may be assumed:

    - an exact match is the key;
    - otherwise the one stored key that is a prefix of the inventory id (or the
      one inventory id that is a prefix of the key) is the key;
    - a key that names two containers means two ids share the stored prefix:
      joining on it would attribute another container's packages to this scope,
      so the ambiguity is refused rather than resolved by luck;
    - no key at all is not an error: the container may genuinely have no
      package row (a distroless image, a merged dir we could not open), and
      zero is the answer the caller reports.
    """
    keys = [
        row[0]
        for row in conn.execute(
            "SELECT DISTINCT container FROM package"
            " WHERE audit_id = ? AND container IS NOT NULL AND container <> ''",
            (audit_id,),
        )
    ]
    if container_id in keys:
        return container_id
    matches = [
        key
        for key in keys
        if container_id.startswith(key) or key.startswith(container_id)
    ]
    if not matches:
        return container_id
    if len(matches) > 1:
        raise DistroError(
            f"audit {audit_id}: container {container_id} matches {len(matches)}"
            f" stored package keys ({', '.join(sorted(matches))}); picking one"
            " would attribute another container's packages to this scope"
        )
    key = matches[0]
    owners = sorted(
        c["id"]
        for c in containers_of(conn, audit_id)
        if c["id"] == key or c["id"].startswith(key) or key.startswith(c["id"])
    )
    if len(owners) > 1:
        raise DistroError(
            f"audit {audit_id}: container {container_id} cannot be joined to its"
            f" packages: the stored key {key!r} also matches"
            f" {len(owners) - 1} other container(s) ({', '.join(owners)}); a"
            " truncated id is not a join key, and attributing either"
            " container's packages to this scope would be a guess"
        )
    return key


def build_sbom(
    conn,
    audit_id: str,
    distro: tuple[str, str] | None = None,
    *,
    container: str | None = None,
) -> dict[str, Any]:
    """Return the CycloneDX document for one *scope's* packages.

    The scope is the host (`container=None`) or one container, never a
    mixture: the document's distro namespaces every purl in it, so a scope
    without its own distro is not a thinner document — it is a wrong answer
    waiting to be trusted. `distro` overrides the facts (the CLI does this for
    --distro and --container-distro); when it is None, the scope's own facts
    are read — audit_distro for the host, container_distro for a container —
    or DistroError is raised.
    """
    scope = "host" if container is None else f"container:{container}"
    if distro is None:
        distro = (
            audit_distro(conn, audit_id)
            if container is None
            else container_distro(conn, audit_id, container)
        )
    distro_id, version_id = distro

    if container is None:
        rows = conn.execute(
            "SELECT * FROM package WHERE audit_id = ?"
            " AND (container IS NULL OR container = '') ORDER BY position",
            (audit_id,),
        ).fetchall()
    else:
        # The join key, not the inventory's spelling: see
        # package_container_key for the audits that predate probe 0.10.0.
        key = package_container_key(conn, audit_id, container)
        rows = conn.execute(
            "SELECT * FROM package WHERE audit_id = ? AND container = ?"
            " ORDER BY position",
            (audit_id, key),
        ).fetchall()

    components: list[dict[str, Any]] = []
    for row in rows:
        components.append(_component(dict(row), distro_id, version_id))
    # Deterministic document: same audit, same bytes, regardless of row order
    # accidents (SPECS.md's determinism rule, inherited).
    components.sort(
        key=lambda c: (c.get("purl") or "", c["name"], c.get("version") or "")
    )

    # The scope travels inside the document: a file that leaves this tool must
    # say which system it describes, or the next reader re-mixes what has just
    # been separated.
    metadata_properties: list[dict[str, str]] = [
        {"name": "perquisition:scope", "value": scope}
    ]
    if container is not None:
        # Enrichment only: this adds the container's name and image to a
        # document whose scope is already stamped. An inventory we cannot read
        # must not refuse the document — but the gap travels with it as a
        # property, so a reader is told the metadata is missing, not invited
        # to infer that the image never carried it.
        try:
            infos, _pointer = _container_inventory(conn, audit_id)
        except DistroError as exc:
            infos = []
            metadata_properties.append(
                {
                    "name": "perquisition:container_inventory",
                    "value": f"unavailable: {exc}",
                }
            )
        for info in infos:
            if info["id"] != container:
                continue
            if info["name"]:
                metadata_properties.append(
                    {"name": "perquisition:container_name", "value": info["name"]}
                )
            if info["image"]:
                metadata_properties.append(
                    {"name": "perquisition:container_image", "value": info["image"]}
                )
            break

    sbom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "version": 1,
        "metadata": {
            "tools": [
                {
                    "vendor": "perquisition",
                    "name": "perquisition-analysis",
                    "version": __version__,
                }
            ],
            # What syft writes, so the document is self-describing even when
            # a downstream tool reads it without our --distro.
            "component": {
                "type": "operating-system",
                "name": distro_id,
                "version": version_id,
            },
            "properties": metadata_properties,
        },
        "components": components,
    }
    return sbom


def purl_for(record: dict[str, Any], distro_id: str) -> str | None:
    """The purl for one normalized record, or None when it cannot be honest."""
    scheme = PURL_SCHEMES.get(record.get("manager") or "")
    if scheme is None:
        return None
    name = record.get("name")
    version = record.get("version")
    if not name or not version:
        # No version: nothing to pin, and a purl without one invites a
        # downstream equality check against "" that never matches anything.
        return None

    if record.get("manager") == "rpm":
        # rpm keys its records on [epoch:]version-release (SPECS.md §6.10
        # keeps them apart); combining them is the fact the DB stores.
        version = str(version)
        if record.get("release"):
            version = f"{version}-{record['release']}"
        if record.get("epoch") is not None:
            version = f"{record['epoch']}:{version}"

    purl = f"pkg:{scheme}/{quote(str(distro_id), safe='')}/{quote(str(name), safe='')}"
    purl += f"@{quote(version, safe='')}"
    arch = record.get("arch")
    if arch:
        purl += f"?arch={quote(str(arch), safe='')}"
    return purl


def _component(
    record: dict[str, Any], distro_id: str, version_id: str
) -> dict[str, Any]:
    purl = purl_for(record, distro_id)
    component: dict[str, Any] = {
        "type": "library",
        "name": record["name"],
    }
    if record.get("version") is not None:
        component["version"] = record["version"]
    if purl is not None:
        component["purl"] = purl

    properties = [
        {"name": "perquisition:manager", "value": record.get("manager") or ""}
    ]
    if record.get("status"):
        properties.append({"name": "perquisition:status", "value": record["status"]})
    if record.get("container"):
        properties.append(
            {"name": "perquisition:container", "value": record["container"]}
        )
    if purl is None:
        reason = (
            "no purl scheme for manager " + repr(record.get("manager"))
            if record.get("manager") not in PURL_SCHEMES
            else "no version: this record cannot be pinned"
        )
        properties.append({"name": "perquisition:purl_omitted", "value": reason})
    component["properties"] = properties
    return component


def write_sbom(sbom: dict[str, Any], path: str | Path) -> str:
    """Write the document as pretty JSON; returns the sha256 of the bytes."""
    return write_json(sbom, path)


def write_json(document: dict[str, Any], path: str | Path) -> str:
    """Write pretty JSON with a trailing newline; returns the sha256."""
    import hashlib

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = (
        json.dumps(document, indent=2, ensure_ascii=False, sort_keys=False) + "\n"
    ).encode("utf-8")
    path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()
