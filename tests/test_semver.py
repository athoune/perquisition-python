"""Version precedence and one-operator gates (SPECS.md §2, `perquisition.semver`).

Every case here is a way a naive comparison gets a verdict wrong on a host
nobody looked at: build metadata, a prerelease, and a specifier nobody
implemented.
"""

from __future__ import annotations

from itertools import pairwise

import pytest

from perquisition.semver import InvalidVersion, Version, parse, satisfies


@pytest.mark.parametrize(
    "text, expected",
    [
        ("0.3.0", Version(0, 3, 0)),
        ("1.10.0", Version(1, 10, 0)),
        ("0.3.0+4.g284cb8b", Version(0, 3, 0, build=("4", "g284cb8b"))),
        ("0.0.0-dev", Version(0, 0, 0, prerelease=("dev",))),
        ("1.0.0-rc.1+build.5", Version(1, 0, 0, ("rc", "1"), ("build", "5"))),
    ],
)
def test_parse_keeps_every_part(text: str, expected: Version) -> None:
    assert parse(text) == expected
    assert str(parse(text)) == text


def test_precedence_order_walks_the_whole_ladder() -> None:
    ladder = [
        "0.0.0-dev",
        "0.0.0",
        "0.1.0-rc.1",
        "0.1.0-rc.2",
        "0.1.0-rc.10",
        "0.1.0",
        "0.2.0",
        "0.10.0",
        "1.0.0",
    ]
    versions = [parse(v) for v in ladder]
    for lower, higher in pairwise(versions):
        assert lower < higher, f"{lower} must precede {higher}"


def test_build_metadata_does_not_participate() -> None:
    # The probe reports `0.3.0+4.g284cb8b` for a build four commits past `v0.3`.
    # For every question this library asks, that is `0.3.0`: it carries the same
    # collectors, and treating it as younger would gate a tag differently from
    # the commit it points at.
    assert parse("0.3.0+4.g284cb8b") == parse("0.3.0")
    assert not parse("0.3.0+4.g284cb8b") < parse("0.3.0")
    assert str(parse("0.3.0+4.g284cb8b")) == "0.3.0+4.g284cb8b"


def test_prerelease_is_older_than_its_release() -> None:
    # The conformance fixture carries `0.0.0-dev`; no `>=` gate may accept it.
    assert parse("0.0.0-dev") < parse("0.0.0")
    assert not satisfies("0.0.0-dev", ">=0.0.0")


@pytest.mark.parametrize(
    "specifier", [">=0.3.0", "==0.3.0", "<=0.3.0", ">0.2.9", "<0.4.0"]
)
def test_satisfies_accepts_the_six_operators(specifier: str) -> None:
    assert satisfies("0.3.0+4.g284cb8b", specifier)


def test_satisfies_rejects_the_other_side() -> None:
    assert not satisfies("0.2.0", ">=0.3.0")
    assert satisfies("0.2.0", "!=0.3.0")
    assert not satisfies("0.3.0", "!=0.3.0")


@pytest.mark.parametrize(
    "text", ["0.3", "v0.3.0", "1.0.0-", "1.0.0+", "1.0.0-01", "1.0.0-a_b", ""]
)
def test_invalid_versions_are_refused_not_coerced(text: str) -> None:
    with pytest.raises(InvalidVersion):
        parse(text)


@pytest.mark.parametrize("specifier", ["~1.0", "^1.0", "1.0.0", ">= 1", ">=1.0.0,<2"])
def test_unsupported_specifiers_are_refused(specifier: str) -> None:
    # Silently ignoring a constraint is a rule that runs on a probe it never
    # asked for; refusing is the only honest answer.
    with pytest.raises(InvalidVersion):
        satisfies("1.0.0", specifier)
