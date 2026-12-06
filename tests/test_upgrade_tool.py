"""The upgrade tool's pure parts: status parsing, table insertion, tag reading.

`tools/upgrade-upstream` decides whether to commit an upgrade, so its refusals
have to be tested like the validator's are — the bug this file was written for
is instructive: the tool's `git()` helper strips its whole output, and porcelain
puts the status marker *in* the leading whitespace of the first line, so
` M tests/fixtures/UPSTREAM` came back as `M tests/fixtures/UPSTREAM` and the
path slice `[3:]` reported `ests/…` — a managed file, refused as unowned. Only
the first line loses its marker (the others keep theirs inside the string),
which is why exactly one file looked guilty.

The tool is a script without a `.py` extension — deliberate, like its siblings
in `tools/` — so it is loaded explicitly rather than imported.
"""

from __future__ import annotations

import importlib.util
from importlib.machinery import SourceFileLoader
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
_TOOL = ROOT / "tools" / "upgrade-upstream"

_loader = SourceFileLoader("upgrade_upstream", str(_TOOL))
_spec = importlib.util.spec_from_loader("upgrade_upstream", _loader)
assert _spec is not None
upgrade = importlib.util.module_from_spec(_spec)
_loader.exec_module(upgrade)

MANAGED = {path.resolve() for path in upgrade.MANAGED}

TABLE = """# Title

| probe | library | envelope |
|---|---|---|
| v0.5 | 0.5.x | 1.0 |
| v0.3 | 0.4.x | 1.0 |
| v0.2 | 0.1.x | 1.0 |

Prose after the table stays prose.
"""


def rows(text: str) -> list[tuple[str, str, str]]:
    return upgrade.rows_of(text, "sample")


# --- paths_outside: the raw-status contract ---------------------------------


def test_managed_files_in_raw_status_are_not_reported() -> None:
    # The first line is the one a `.strip()` would mangle; it must survive.
    status = " M tests/fixtures/UPSTREAM\n M tests/fixtures/audit-offline.json\n"
    assert upgrade.paths_outside(status, MANAGED, ROOT) == []


def test_an_unmanaged_path_is_reported_unshifted() -> None:
    status = " M tests/fixtures/UPSTREAM\n?? notes.md\n M tools/upgrade-upstream\n"
    # `[3:]` of `?? notes.md` is `notes.md`: the marker is two characters plus
    # a space, and a shifted slice would report `otes.md` — a path that exists
    # nowhere, which is how a refusal becomes impossible to verify.
    assert upgrade.paths_outside(status, MANAGED, ROOT) == [
        "notes.md",
        "tools/upgrade-upstream",
    ]


def test_a_clean_status_reports_nothing() -> None:
    assert upgrade.paths_outside("", MANAGED, ROOT) == []


# --- insert_row: the table stays newest-first -------------------------------


def test_a_new_series_goes_to_the_top() -> None:
    updated = upgrade.insert_row(TABLE, "| v0.6 | 0.6.x | 1.0 |")
    assert rows(updated)[0] == ("v0.6", "0.6.x", "1.0")
    assert [series for series, _, _ in rows(updated)] == [
        "v0.6",
        "v0.5",
        "v0.3",
        "v0.2",
    ]


def test_a_second_row_for_one_series_keeps_both_and_orders_by_library() -> None:
    # The probe column legitimately repeats (v0.3 was run against 0.2.x and
    # 0.4.x): the new row must not evict the old one, and the newer library
    # series sorts first so the table's first row stays the one a reader quotes.
    once = upgrade.insert_row(TABLE, "| v0.6 | 0.6.x | 1.0 |")
    twice = upgrade.insert_row(once, "| v0.6 | 0.7.x | 1.0 |")
    assert rows(twice)[:2] == [
        ("v0.6", "0.7.x", "1.0"),
        ("v0.6", "0.6.x", "1.0"),
    ]
    assert len(rows(twice)) == 5


def test_a_row_lands_between_the_series_it_belongs_to() -> None:
    updated = upgrade.insert_row(TABLE, "| v0.4 | 0.4.x | 1.0 |")
    assert [series for series, _, _ in rows(updated)] == [
        "v0.5",
        "v0.4",
        "v0.3",
        "v0.2",
    ]


def test_indentation_of_a_nested_table_is_kept() -> None:
    # SPECS.md's table sits under a bullet: the written row must carry the same
    # indent or the document's structure changes under the reader.
    nested = (
        TABLE.replace("| probe", "  | probe")
        .replace("|---", "  |---")
        .replace("| v0.", "  | v0.")
    )
    updated = upgrade.insert_row(nested, "| v0.6 | 0.6.x | 1.0 |")
    inserted = [line for line in updated.splitlines() if "v0.6" in line]
    assert inserted, "the new row must be somewhere in the document"
    assert inserted[0].startswith("  | v0.6 |")
    assert rows(updated)[0] == ("v0.6", "0.6.x", "1.0")


# --- library_series_for: which series a row promises ------------------------


def test_a_released_current_series_passes_the_promise_to_the_next_minor() -> None:
    # pyproject says 0.5.0, the tag v0.5.0 exists and 0.5.x already carries a
    # row — it shipped, so the row this upgrade writes promises 0.6.x, the
    # release that will carry it.
    assert upgrade.library_series_for(rows(TABLE), "0.5.0", tagged=True) == "0.6.x"


def test_a_series_still_awaiting_its_release_keeps_the_promise() -> None:
    # v0.5.0 is not tagged: the version is still releasable, and it is the one
    # being tested right now — promising 0.6.x here would claim a run that has
    # not happened.
    without_current = TABLE.replace("| v0.5 | 0.5.x | 1.0 |\n", "")
    assert rows(without_current)[0] == ("v0.3", "0.4.x", "1.0")
    assert (
        upgrade.library_series_for(rows(without_current), "0.5.0", tagged=False)
        == "0.5.x"
    )


def test_a_tagged_version_is_released_even_with_no_row_of_its_own() -> None:
    # The 0.9.0 case: it shipped the 0.8.0 tree under a new number, so it moved
    # no upstream pair and left no row. The tag still says the number is spent,
    # and a row written now must promise the release that will carry it — the
    # table alone would have promised 0.9.x, which never held this fixture.
    without_current = TABLE.replace("| v0.5 | 0.5.x | 1.0 |\n", "")
    assert (
        upgrade.library_series_for(rows(without_current), "0.5.0", tagged=True)
        == "0.6.x"
    )


def test_an_untagged_version_with_a_row_still_passes_the_promise() -> None:
    # The fallback for a clone whose tags were not fetched: a series that
    # already carries a row was released, tag or no tag.
    assert upgrade.library_series_for(rows(TABLE), "0.5.0", tagged=False) == "0.6.x"


# --- series_of: what the arguments mean -------------------------------------


def test_a_tag_and_a_series_both_read() -> None:
    assert upgrade.series_of("v0.6.1") == (0, 6)
    assert upgrade.series_of("0.6") == (0, 6)


def test_something_that_is_not_a_release_refuses() -> None:
    with pytest.raises(upgrade.UpgradeError, match="not vMAJOR.MINOR"):
        upgrade.series_of("v0.6-rc1-gdeadbeef")
