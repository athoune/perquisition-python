"""Semantic version precedence, and nothing else (SPECS.md §2).

A rule gates on the probe version (`requires = {"probe": ">=0.3.0", …}`) and that
gate is enforced once, centrally. This module is where the comparison happens,
which is why it is deliberately small: it answers "is A at least B" and refuses
to answer anything else.

Three decisions worth stating, because each one is a trap avoided:

- **Build metadata is ignored for precedence.** `0.3.0+4.g284cb8b` is the same
  version as `0.3.0` — semver 2.0.0 §10 — and treating it as younger would make
  a gate pass on a build and fail on the tag it came from, or the reverse, for a
  difference that says nothing about the contract. It is kept in `str()` so a
  message can still quote what the probe reported.
- **A prerelease is older than its release.** `0.0.0-dev < 0.0.0 < 0.1.0-rc.1 <
  0.1.0`. The conformance fixture carries `0.0.0-dev`, i.e. "a build that
  predates the first release", and no `>=` gate must ever accept it.
- **One operator is not a range language.** `>=`, `>`, `<=`, `<`, `==`, `!=` and
  nothing else: no `~`, no `^`, no comma-separated conjunctions. An unsupported
  specifier raises instead of being ignored, because a silently ignored
  constraint is a rule that runs on a probe it never asked for.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import total_ordering

_VALID_ID = re.compile(r"^[0-9A-Za-z-]+$")
_OPERATORS = (">=", "<=", "==", "!=", ">", "<")
_SPECIFIER = re.compile(r"^\s*(>=|<=|==|!=|>|<)\s*(\S+)\s*$")


class InvalidVersion(ValueError):
    """A version or a specifier that this module refuses to interpret.

    Refusing beats guessing: `0.3` is not `0.3.0`, `v0.3.0` is not a semver, and
    a comparison against a number nobody can parse would be a verdict about the
    host that came from a typo in a rule.
    """


@total_ordering
@dataclass(frozen=True)
class Version:
    """A semver, ordered by precedence (build metadata does not participate)."""

    major: int
    minor: int
    patch: int
    prerelease: tuple[str, ...] = ()
    build: tuple[str, ...] = ()

    def __str__(self) -> str:
        text = f"{self.major}.{self.minor}.{self.patch}"
        if self.prerelease:
            text += "-" + ".".join(self.prerelease)
        if self.build:
            text += "+" + ".".join(self.build)
        return text

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Version):
            return NotImplemented
        # Build metadata is excluded on purpose: `0.3.0+a` and `0.3.0+b` are the
        # same version for every question this library asks.
        return (self.major, self.minor, self.patch, self.prerelease) == (
            other.major,
            other.minor,
            other.patch,
            other.prerelease,
        )

    def __hash__(self) -> int:
        return hash((self.major, self.minor, self.patch, self.prerelease))

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Version):
            return NotImplemented
        if (self.major, self.minor, self.patch) != (other.major, other.minor, other.patch):
            return (self.major, self.minor, self.patch) < (other.major, other.minor, other.patch)
        return _prerelease_precedes(self.prerelease, other.prerelease)


def _prerelease_precedes(a: tuple[str, ...], b: tuple[str, ...]) -> bool:
    """semver §11: a release is greater than any prerelease; identifiers compare
    as numbers when both are numeric, never as strings ('rc.10' > 'rc.9')."""
    if not a:  # a is a release
        return False
    if not b:
        return True
    for left, right in zip(a, b):
        if left == right:
            continue
        left_num, right_num = left.isdigit(), right.isdigit()
        if left_num and right_num:
            return int(left) < int(right)
        if left_num != right_num:
            # Numeric identifiers always have lower precedence.
            return left_num
        return left < right
    # Equal so far: the shorter set of fields is lower ("1.0.0-rc" < "1.0.0-rc.1").
    return len(a) < len(b)


def parse(text: str) -> Version:
    """Parse a semver, or raise `InvalidVersion` with the reason."""
    if not isinstance(text, str):
        raise InvalidVersion(f"version must be a string, got {type(text).__name__}")
    try:
        core, plus, build = text.partition("+")
        if plus and not build:
            raise InvalidVersion(f"version {text!r}: empty build metadata")
        core, dash, pre = core.partition("-")
        if dash and not pre:
            raise InvalidVersion(f"version {text!r}: empty prerelease")
        parts = core.split(".")
        if len(parts) != 3:
            raise InvalidVersion(f"version {text!r} is not major.minor.patch")
        numbers = []
        for part in parts:
            if not part.isdigit():
                raise InvalidVersion(f"version {text!r}: {part!r} is not a number")
            numbers.append(int(part))
        prerelease = tuple(pre.split(".")) if pre else ()
        for ident in prerelease:
            if not ident or not _VALID_ID.match(ident):
                raise InvalidVersion(f"version {text!r}: bad prerelease identifier {ident!r}")
            if ident.isdigit() and ident != "0" and ident.startswith("0"):
                raise InvalidVersion(
                    f"version {text!r}: numeric prerelease identifier {ident!r} "
                    "must not have leading zeros"
                )
        build_ids = tuple(build.split(".")) if build else ()
        for ident in build_ids:
            if not ident or not _VALID_ID.match(ident):
                raise InvalidVersion(f"version {text!r}: bad build identifier {ident!r}")
    except InvalidVersion:
        raise
    return Version(numbers[0], numbers[1], numbers[2], prerelease, build_ids)


def satisfies(version: str | Version, specifier: str) -> bool:
    """Does `version` satisfy `specifier` (`">=0.3.0"`, `"!=1.0.0"`, …)?"""
    match = _SPECIFIER.match(specifier)
    if not match:
        raise InvalidVersion(
            f"invalid version requirement {specifier!r}: supported operators are "
            + ", ".join(_OPERATORS)
        )
    operator, wanted = match.groups()
    found = parse(version) if not isinstance(version, Version) else version
    target = parse(wanted)
    if operator == ">=":
        return found >= target
    if operator == ">":
        return found > target
    if operator == "<=":
        return found <= target
    if operator == "<":
        return found < target
    if operator == "==":
        return found == target
    return found != target
