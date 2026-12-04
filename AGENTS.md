# Working on perquisition-python

This repository is the reference implementation of the `perquisition` probe's
envelope contract. It parses audits, projects them into SQLite, and defines the
findings document — it judges nothing, and it collects nothing.

It reads exactly two files from the probe, both copied here at a tag:
`schema/envelope.schema.json` (the contract, and its source of truth) and a
sanitised fixture. Everything else it knows about an audit comes from the
**probe's** `SPECS.md` — §3 (the envelope) and §6 (each collector's `data`),
with the probe's `DATA-CHANGELOG.md` versioning the latter.

Two documents are called `SPECS.md` and they share no section numbers. The one
at this repository's root is the **library's** spec: its §3 is the findings
document, its §6 the command line. A bare "§N" in code or a test means that
document; a citation of the probe says so — "probe SPECS §6.18" — because §6.18
exists nowhere else.

The rule that keeps this honest: **never read the probe's Go source to answer a
question about the envelope.** If the schema and the probe's §6 cannot answer
it, the contract is incomplete and the fix is a probe change — which this file
describes. The Go code is one implementation of the contract, never its
definition.

## Where a change belongs

| You need | Change it in |
|---|---|
| a new or corrected fact | the probe: a collector, or a field in its `data` |
| a new envelope field, status, or error shape | the probe: `schema/` + Go + its `SPECS.md` §3 |
| a new accessor, type, or document rule | here, generically, with a test |
| a severity, a threshold, a waiver | neither: that is a consumer's policy |

## Changing the probe

1. Work in the probe repository, following **its** `AGENTS.md`: one agent, one
   collector package, one branch. Do not edit the probe's files from here, and
   do not assume the two checkouts sit side by side.
2. If the envelope *structure* changed, edit `schema/envelope.schema.json` in
   the same change. It is the source of truth, and the schema is closed
   (`additionalProperties: false`): a field emitted without being declared is
   already a failure downstream.
3. If a collector's `data` shape changed, add a row to the probe's
   `DATA-CHANGELOG.md` and bump `VERSION`. Nothing enforces this. A consumer
   cannot trace a field without that row, so it must treat the field as absent —
   forever.
4. `make check && make check-schema` in the probe must be green.
5. Tag the probe: `vX.Y`. **Never move a tag.** Provenance is the product here,
   and a moved tag silently changes what a past report was tested against.
6. Here: `tools/upgrade-upstream vX.Y.Z` — refresh, row, gates and commit in one
   transaction (`--dry-run` writes nothing). It owns exactly five files
   (`README.md`, `SPECS.md`, `UPSTREAM`, the fixture, the schema), refuses a
   dirty tree outside them, an older series, a tag already vendored with its
   row, and a fixture whose identity is a placeholder; on a failed gate it
   restores those five and commits nothing. It commits *only* those files: when
   a fixture moves something in `tests/`, the gate fails on purpose rather than
   half-committing, and the honest path is the manual one the tool automates —
   `tools/refresh-upstream vX.Y.Z`, migrate the test, run the gates, write the
   row in `README.md` and `SPECS.md` from one string, and commit the refresh
   with the migration it forced: a commit that leaves the suite red for one half
   is the half-refresh in another costume. The refresh refuses a half-refresh
   (schema and fixture disagreeing on the envelope major) because that is the
   one mistake that produces a suite passing for the wrong reason.
7. Bump this package's version with `tools/release minor` (or `patch`, or an
   explicit `X.Y.Z`): it keeps the distribution version, `__version__` and the
   tag in agreement, and refuses a dirty tree or an existing tag. Vendoring and
   release are separate commits on purpose — the row promises the release that
   ships it — and a tag is never moved. Pushing that tag is the publish:
   `.github/workflows/publish.yml` runs the gates again, refuses a tag that
   disagrees with the package version, and uploads through Trusted Publishing
   (no token stored). Push one tag — `git push origin vX.Y.Z` — never `--tags`:
   the older release tags are local, and each one would upload its own version.

The vendored copies are generated. Never edit `src/perquisition/schema/` or
`tests/fixtures/audit-offline.json` by hand: a hand-edited copy is a test that
passes against a probe that never existed.

## The refresh token (optional since the probe went public)

`tools/refresh-upstream` goes through the GitHub contents API. While the probe
repository was private, that call needed `GITHUB_TOKEN` or `GH_TOKEN` with
`repo` read scope; it is public now, so the token is optional. Raw URLs are
still not used on purpose: they carry no `Authorization` header, so a private
repository answers 404 — the same answer as "this tag has no schema", and a
tool that cannot tell those apart teaches the wrong lesson. The contents API
keeps the two distinguishable the day the repository is private again.

## Forbidden

- reading the probe's Go source to infer a field, a status or an error code;
- pointing the contract at a branch or a local path (`tag` or nothing);
- adding a fallback for a field the schema does not declare — declare it
  upstream instead;
- encoding a client's policy (severity, tolerance, waiver) in this library. It
  gets forked by the next client, and both forks stop being tested;
- an alias module kept "for compatibility" with a name nobody imports. A second
  name is a second truth with a deprecation clock.
