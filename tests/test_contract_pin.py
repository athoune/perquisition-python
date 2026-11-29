"""The pin: the tag we vendored, the table we publish, and the envelope we hold.

Three documents make the same claim from three sides, and any two of them
drifting is enough to make the claim false:

- `tests/fixtures/UPSTREAM` — what `tools/refresh-upstream` actually copied;
- the README's compatibility table — what this release says it was tested
  against ("a table row with no corresponding tag is a claim, not a result");
- `SPECS.md` §1 — the same table, in the spec.

Nothing read `UPSTREAM` before, which made the half of the rule that says "a
test can say which release the library was checked against" a promise. This is
that test: it fails when a refresh forgets its row, when a row is added without
a refresh, and when the two tables stop being the same table.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from perquisition.semver import parse

ROOT = Path(__file__).resolve().parent.parent
UPSTREAM = ROOT / "tests" / "fixtures" / "UPSTREAM"
README = ROOT / "README.md"
SPECS = ROOT / "SPECS.md"
FIXTURE = ROOT / "tests" / "fixtures" / "audit-offline.json"

PROBE_REPO = "athoune/perquisition"

_UPSTREAM_LINE = re.compile(r"^(v\d+\.\d+(?:\.\d+)?) \((?P<repo>[^)]+)\)$")
_SERIES = re.compile(r"^v?(\d+)\.(\d+)(?:\.\d+)?$")
_LIBRARY_SERIES = re.compile(r"^\d+\.\d+\.x$")
_TABLE_HEADER = re.compile(r"^\s*\|\s*probe\s*\|\s*library\s*\|\s*envelope\s*\|\s*$")
_TABLE_ROW = re.compile(r"^\s*\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|\s*$")


def series(tag: str) -> tuple[int, int]:
    """`v0.3` and `v0.3.1` are the same series: a patch never moves the contract."""
    match = _SERIES.match(tag.strip())
    assert match is not None, f"{tag!r} is not a probe version"
    return int(match.group(1)), int(match.group(2))


def upstream() -> tuple[str, str]:
    """The (tag, repo) recorded by the refresh tool."""
    lines = [
        line.strip()
        for line in UPSTREAM.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    assert len(lines) == 1, (
        f"UPSTREAM must hold exactly one unpinned line, found {lines}"
    )
    match = _UPSTREAM_LINE.match(lines[0])
    assert match is not None, f"UPSTREAM: {lines[0]!r} is not `<tag> (<owner>/<name>)`"
    return lines[0].split(" ")[0], match.group("repo")


def compatibility_table(text: str, where: str) -> list[tuple[str, str, str]]:
    """Every row of the `| probe | library | envelope |` table in `text`, in order."""
    lines = text.splitlines()
    starts = [i for i, line in enumerate(lines) if _TABLE_HEADER.match(line)]
    assert len(starts) == 1, (
        f"{where}: expected exactly one compatibility table, found {len(starts)}"
    )

    rows: list[tuple[str, str, str]] = []
    for line in lines[starts[0] + 1 :]:
        if not line.strip().startswith("|"):
            break
        if re.fullmatch(r"\|[\s:|-]+\|", line.strip()):
            continue  # the --- separator
        match = _TABLE_ROW.match(line)
        assert match is not None, f"{where}: unreadable table row {line!r}"
        rows.append((match.group(1), match.group(2), match.group(3)))
    assert rows, f"{where}: the compatibility table has no rows"
    return rows


def test_upstream_records_one_released_tag_from_the_probe_repository() -> None:
    tag, repo = upstream()
    assert repo == PROBE_REPO, (
        f"vendored from {repo}, but the README points at {PROBE_REPO}"
    )
    assert _SERIES.match(tag), f"{tag!r} is not a vMAJOR.MINOR[.PATCH] tag"


def test_newest_row_is_the_vendored_tag() -> None:
    # The order is the claim: the first row is the release this build ships for.
    rows = compatibility_table(README.read_text(encoding="utf-8"), "README.md")
    tag, _ = upstream()
    assert series(rows[0][0]) == series(tag), (
        f"UPSTREAM says {tag}, the newest README row says {rows[0][0]}: "
        "a refresh without its row, or a row without its tag"
    )


def test_the_vendored_fixture_was_built_by_the_vendored_release() -> None:
    # The third document of the three: `UPSTREAM` names the release vendored,
    # the two tables name the pair tested, and the fixture must name the *build*
    # that produced its facts. Without that, the claim rests on an artifact
    # nobody can trace — and the probe hands `go run` the placeholders
    # `0.0.0-dev` / `unknown`, which is what its published fixture used to
    # carry. 0.0.0-dev sorts below every release by design (the envelope schema
    # says so), so every `probe.version >= …` rule in this library, and every
    # analyser's `requires`, rejects the project's own reference audit.
    #
    # Red here means "refresh pending", not "a bug in this library": the probe
    # now regenerates its fixture with `make fixture` (a stamped build, gated by
    # its own TestFixturesCarryAReleaseIdentity), the fix ships with the next
    # probe tag — a tag is never moved — and `tools/refresh-upstream` on that
    # tag is what turns this green. Until then this test is the loud half of
    # the half-refresh alarm.
    tag, _ = upstream()
    probe = json.loads(FIXTURE.read_text(encoding="utf-8"))["probe"]
    version = probe["version"]
    assert not version.startswith("0.0.0-dev"), (
        f"the vendored fixture says probe.version {version!r} (commit "
        f"{probe.get('commit')!r}): it was built without the probe's ldflags, "
        "so no `probe.version >= …` rule in this library accepts it. The probe "
        "fixes this with `make fixture`; this repository then needs "
        "`tools/refresh-upstream vX.Y` on the tag that carries it"
    )
    parsed = parse(version)
    assert (parsed.major, parsed.minor) == series(tag), (
        f"the fixture was built by probe {version}, UPSTREAM vendors {tag}: "
        "the vendored artifact and the vendored tag name different releases"
    )


def test_rows_are_ordered_newest_first_and_name_a_series() -> None:
    rows = compatibility_table(README.read_text(encoding="utf-8"), "README.md")
    versions = [series(row[0]) for row in rows]
    assert versions == sorted(versions, reverse=True), (
        f"rows are not newest-first: {versions}"
    )
    # One row per *pair*: the README's own rule is "a minor adds a row" and the
    # previous one keeps its own, so the probe column legitimately repeats
    # (v0.3 was tested against 0.2.x and against 0.4.x). What must stay unique
    # is the pair a reader would quote — two identical rows are a copy-paste,
    # not two results.
    pairs = list(zip(versions, [row[1] for row in rows]))
    assert len(set(pairs)) == len(pairs), f"two rows for one pair: {pairs}"
    for _, library, _ in rows:
        assert _LIBRARY_SERIES.match(library), (
            f"library column {library!r} must be `X.Y.x`"
        )


def test_newest_row_names_the_envelope_we_vendor() -> None:
    # A row is a tested pair, and the envelope column is the schema's own minor:
    # if the probe moved it, the vendored copy above must have moved with it.
    rows = compatibility_table(README.read_text(encoding="utf-8"), "README.md")
    fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
    major, minor, *_ = fixture["schema_version"].split(".")
    assert rows[0][2] == f"{major}.{minor}", (
        f"the newest row claims envelope {rows[0][2]}, the vendored fixture carries "
        f"{fixture['schema_version']}"
    )


def test_the_spec_and_the_readme_carry_the_same_table() -> None:
    # Two copies on purpose (the spec is normative, the README is what people
    # read); identical is the only state that cannot mislead.
    readme = compatibility_table(README.read_text(encoding="utf-8"), "README.md")
    specs = compatibility_table(SPECS.read_text(encoding="utf-8"), "SPECS.md")
    assert specs == readme, f"SPECS.md §1 has {specs}, README has {readme}"
