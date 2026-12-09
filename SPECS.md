# SPECS — perquisition-python

Status: draft v0.1 (2026-11-27). The **official Python library** for audits
produced by the `perquisition` probe. Public, MIT, published as the
`perquisition` distribution (`import perquisition`).

Two projects, two jobs:

| Project | Job | Visibility |
|---|---|---|
| `perquisition` (Go) | collect facts on the host, emit one envelope | public |
| `perquisition-python` (this) | the contract as code: validation, storage, findings, base tooling, reference analyses | public |

This library is the **reference implementation** of a contract whose source of
truth is `perquisition/schema/envelope.schema.json`, with `perquisition/SPECS.md`
§3 as its prose. It is not the truth; it is the implementation that must agree
with it, and disagree loudly when it cannot.

## 0. What it owns, and what it must never become

Owns: envelope parsing and validation, the SQLite projection, the typed view,
the findings document and its validator, the conformance kit, the analyser
protocol, the SBOM/Grype path, and a handful of reference analyses.

Never:

- **a collector.** No fact is derived here, ever. A fact the probe does not
  collect is a probe change — public, versioned, with its own `data` section in
  the probe's SPECS.
- **a policy engine.** No client rule, no severity default, no waiver. Those
  belong to the consumer. A public library that encodes one client's tolerance
  gets forked by the next client, and both forks stop being tested.
- **a second definition of the envelope.** The schema is the definition; this
  library validates against it and must not carry private opinions about it.

## 1. The contract and its versions

Two documents are called `SPECS.md` and they share no section numbers. This one
is the library's: §3 is the findings document, §6 the command line. The
envelope's prose is the **probe's** `SPECS.md` §3, and each collector's `data`
shape its §6, versioned additively by the probe's `DATA-CHANGELOG.md`. A
citation of the probe therefore names it — "probe SPECS §6.18" — and a bare
`§N` means this document; a bare reference to a section this file does not have
(`§6.10`, `§12`) is a defect, not a shorthand.

- **Vendored, pinned, refreshed on purpose.** The schema is copied *inside the
  package* (`perquisition/schema/envelope.schema.json`, so an installed wheel
  carries it) and the sanitised fixture into `tests/fixtures/`, both taken from
  the probe repository at a tag by `tools/refresh-upstream vX.Y`, which writes
  that tag into `tests/fixtures/UPSTREAM`. A branch copy would silently change
  under a test; a copy that is not in the wheel would disappear at install time.
  The fetch goes through the GitHub contents API, never a raw URL: raw URLs
  carry no Authorization header, so a private probe repository answers 404 —
  the same answer as "this tag has no schema", and a tool that cannot tell those
  apart teaches the wrong lesson. The probe is public today, so the token is
  optional; the contents API stays the access path so the distinction survives
  the day it matters again.
- **Fixtures are produced by the real probe**, never hand-written, then
  sanitised (hostname, `machine_id`, `boot_id`, absolute root). A hand-written
  envelope drifts from the schema the day it moves, and then the suite passes
  for the wrong reason.
- **One compatibility table, in the README.** One row per *library* release —
  which is why the probe column repeats: a minor adds a row and the previous
  one keeps its own, so "0.4.x and 0.2.x both ran against v0.3" stays readable
  instead of one claim erasing the other:

  | probe | library | envelope |
  |---|---|---|
  | v0.13 | 0.12.x | 1.0 |
  | v0.12 | 0.11.x | 1.0 |
  | v0.11 | 0.10.x | 1.0 |
  | v0.10 | 0.8.x | 1.0 |
  | v0.9 | 0.7.x | 1.0 |
  | v0.6 | 0.6.x | 1.0 |
  | v0.5 | 0.5.x | 1.0 |
  | v0.3 | 0.4.x | 1.0 |
  | v0.3 | 0.2.x | 1.0 |
  | v0.2 | 0.1.x | 1.0 |

  The pair is chosen together and released together in the sense that matters:
  a row exists only after the combination has been tested. `tests/test_contract_pin.py`
  holds the table, the vendored tag and the vendored envelope's minor in
  agreement, so a refresh that forgets its row fails the suite instead of
  shipping a claim.
- **Versions are independent.** The probe and the library are separate
  projects with separate changelogs; pretending they share a number invites
  someone to assume `0.2 == 0.2` means anything.
- **One contract is authored here, and says so.** Everything else in this
  package is vendored; the observation record (§2.2,
  `perquisition/schema/observation.schema.json`) is not, because it has no
  upstream: its producer is a consumer tool that *depends on this library*, and
  putting the source of truth there would be the private format both projects
  refuse. It carries its own major (`x-observation-major`), which
  `supported_observation_major()` reads **from the schema** — the same
  one-truth rule as the envelope, so a constant cannot drift — and it gets no
  column in the table below: that table pins a vendored artifact to a probe
  tag, and "a table row with no corresponding tag is a claim, not a result". An
  observation-major change is a library **minor** while this package is 0.x.
  The price is stated where it is paid: this package cannot test the producer,
  so a fixture for the record must come from a real run with its provenance,
  never hand-written, for the reason the envelope's fixtures are not.

### 1.1 What is refused, and why

The list below is the schema's job, plus one policy decision the schema cannot
state about itself (which major *this build* supports). There is no
hand-written validation code beyond that: the schema is executed.

| Refused | Why |
|---|---|
| `schema_version` major ≠ the vendored schema's | the field that says which other fields to expect cannot be read loosely |
| a field the schema does not declare | the schema is closed: an undeclared field is a contract bug, not a feature |
| `probe.version` that is not semver | not "old", **unknown**: nothing can be gated on it |
| a status outside the closed list | the loader would branch on a value it does not know |
| `ok` carrying an error | `Result.Validate()` guarantees the opposite probe-side |
| `skipped`/`error` with neither error nor note | an unexplained gap is indistinguishable from a bug |
| `data` missing (as opposed to `null`) | `null` is a published fact, absence is a broken envelope |
| an empty-string version on a package record | the probe contract says absent is `null`; `""` is a parse bug |

An **unknown error code** is *not* refused: the probe's closed list grows
additively, and the loader records what the probe said rather than guessing it
away.

### 1.2 Refusal is a whole-file decision

A load is one transaction: a rejected envelope leaves no half-loaded database.
A validator that writes what it managed to parse before failing produces a
report that looks complete and is not.

## 2. Public API

Stable, documented, tested:

| Module | Content |
|---|---|
| `perquisition.envelope` | `load_envelope`, `parse_envelope`, `validate_envelope`, `EnvelopeError` |
| `perquisition.semver` | `Version`, `parse`, `InvalidVersion` — precedence only, build metadata ignored |
| `perquisition.db` | `connect`, `create_schema`, `load_file`, `DatabaseError`, the schema DDL |
| `perquisition.view` | `AuditView`, `CollectorView`, `NotEvaluable` |
| `perquisition.observation` | `parse_observation`, `validate_observation`, `ObservationView`, `CheckView`, `sha256_of`, `ObservationError`, `supported_observation_major` |
| `perquisition.findings` | `Finding`, `Coverage`, `FindingsDocument`, `validate_document` |
| `perquisition.analyser` | the `Analyser` protocol, `Snapshot` |
| `perquisition.testing` | `assert_contract`, `assert_deterministic` |
| `perquisition.sbom`, `perquisition.grype` | the base tools (§6) |
| `perquisition.reference` | the reference analyses (§4.1) |

Anything else is internal and may move without a changelog. The list above is
the API: adding a name to it is a deliberate decision, not a side effect of a
convenient import.

- **Runtime dependencies: `jsonschema`, and nothing else.** Everything else is
  stdlib (`sqlite3`, `json`). The one dependency is deliberate: the envelope's
  source of truth is a JSON Schema, and a hand-written validator would be a
  second description of the envelope to keep in step — precisely the drift this
  project exists to avoid. The cost is a transitive closure (`referencing`,
  `rpds-py`, …) for a library whose job is reading a JSON file; that is the
  price of executing the contract instead of paraphrasing it. A second
  dependency is argued before it is imported, not after.
- **0.x policy**: a minor may break, but every break appears in the changelog
  with a one-line migration. After 1.0, plain semver.

### 2.1 The view, and the one accessor rule

`AuditView.field(pointer)` **raises** when the path does not exist and returns
`None` when the document holds an explicit `null`:

- a missing key is a contract gap → `NotEvaluable(kind="field")`;
- a `null` is the probe's published "unknown" → a fact the rule must interpret.

The permissive accessor is called `maybe()`, so the choice is visible in review.
If the natural call returned `None` for both, the doctrine would be dead the
first time someone writes `field(...) or 0`.

### 2.2 The observation record (normative)

The file behind `observations[].sha256`: one outside measurement of one host,
from one vantage, per run. Its schema is
`perquisition/schema/observation.schema.json` (§1), authored here rather than
vendored, and the code refuses a major it does not implement before reading any
other field.

`parse_observation(text)` validates and returns an `ObservationView`:

- `checks()` — the checks the record carries, in document order;
- `check(name)` — a `CheckView`, or a typed `observation` cause whose reason
  names the checks the record *does* carry: "the record says nothing about
  `tls`" and "the producer misspelt `tls`" must not look the same in a report;
- `observer`, `subject`, `vantage`, `started_at`, `finished_at` — the header, as
  schema-guaranteed mappings and raw strings. There is no pointer accessor at
  this level: `data` is the only part the schema leaves open, so
  `check(name).field(pointer)` is where the accessor rule lives.

`CheckView` mirrors `CollectorView`: `status`, `error`, `notes`, `data`,
`usable` (`ok`/`partial`), `cause()`, `field(pointer)`, `maybe(pointer)`. Two
differences from a collector, both deliberate:

- **A missing path is an `observation` cause, not a `field` one.** A `field`
  cause points into the envelope (§3.2), and the record is not part of the
  document a report ships: that pointer would resolve nowhere. The cause
  carries the check's name, and the path in its reason.
- **`cause()` folds the producer's code into `reason`.** `cause.kind ==
  "observation"` has no code field (§3.2), and dropping it would lose the only
  machine-readable part of the refusal.

`validate_observation(document)` is the producer's gate: a record the schema
refuses must not be written. `sha256_of(bytes)` is the citation's other half —
the digest is over the bytes **as archived**, never a re-serialization, which is
why it refuses `str`: encoding a string is a decision the caller must make
visibly, and two producers that pretty-print differently would otherwise publish
two digests for one record.

What the schema does not describe is `results[*].data`, exactly as the
envelope's schema does not describe a collector's: a validated record is a
well-formed measurement, not a validated set of facts.

## 3. The findings document (normative)

```jsonc
{
  "contract": 1,
  "audit_id": "5b0c…",
  "analyser": { "id": "acme/audit", "version": "1.4.0" },
  "envelope": { "schema_version": "1.0.0", "probe_version": "0.2.0" },
  "snapshots": [ { "name": "eol", "as_of": "2026-10-01", "sha256": "…" } ],
  "observations": [                                  // optional, may be absent
    { "name": "ports", "at": "2026-11-29T14:02:11Z",
      "sha256": "…", "method": "nmap -Pn -sS", "status": "partial",
      "vantage": { "address": "203.0.113.9", "asn": 64500 } } ],
  "findings": [
    { "rule": "sudo/nopasswd-all", "outcome": "violation",
      "severity": "high", "confidence": "exact",
      "subject": "user:deploy", "message": "…",
      "evidence": ["/results/sudo/data/nopasswd_commands/2"] },
    { "rule": "net/listener-exposed", "outcome": "violation",
      "severity": "high", "confidence": "derived",
      "subject": "tcp/5432", "message": "…",
      "evidence": ["/results/network/data/sockets/9",
                   { "kind": "observation", "name": "ports" }] }
  ],
  "coverage": [
    { "rule": "systemd/should-run", "evaluated": 1, "satisfied": 1,
      "violations": 0, "not_evaluated": 0 },
    { "rule": "distro/eol", "evaluated": 0, "satisfied": 0,
      "violations": 0, "not_evaluated": 1,
      "causes": [ { "kind": "snapshot", "name": "eol",
                    "reason": "no row for debian:13" } ] }
  ]
}
```

- `findings` holds **violations only**. `satisfied` is counted in `coverage`: a
  host with 200 correct units must not produce 200 lines.
- `coverage` has one row per rule that was asked to run, including the ones that
  could not. `violations` must equal the number of findings for that rule — a
  cross-check, in the spirit of the probe cross-checking its package parse
  against the manager's own tally.
- **`evidence[]` holds two kinds of item.** A JSON pointer into the envelope, or
  a reference to something the document itself declares:
  `{"kind": "snapshot", "name": "asn"}` / `{"kind": "observation", "name":
  "ports"}`. The reference carries no pointer into the payload — the library does
  not know a snapshot's shape, and a pointer it cannot resolve would be false
  precision. It carries a *name*, and the validator refuses one the document does
  not declare: a citation to something absent is decoration.
- **`observations[]` is optional and additive.** A rule family that never looks
  from outside produces a document without it, and the contract stays `1`: an
  older document remains valid, and an older *reader* refuses a reference loudly
  instead of reading it as a pointer. The library's minor version carries that.
- **An observation can say from where, and how far it got.** `vantage`
  (`address`, plus optional `asn`/`note`) and `status` (the record's four) are
  optional, so a document written before them stays valid and byte-identical.
  They exist because a citation that cannot name its vantage sends the reader to
  an archive for the one fact that decides whether the measurement means
  anything — and because a `partial` measurement and an `ok` one support
  different confidences.
- **Evidence names; it does not point into a payload.** `{"kind": …, "name": …}`
  is closed. A `pointer` into a snapshot or a record is refused: this library
  does not ship those documents, and a pointer it cannot resolve is the false
  precision §3 refuses everywhere else. What *is* checkable is the name plus the
  recorded `sha256`, which `sha256_of` now lets a consumer verify against the
  archived bytes (§2.2).

### 3.1 Vocabularies (closed)

| Field | Values |
|---|---|
| `outcome` | `violation`, `not_evaluated` (in `findings`); `satisfied` is counted in `coverage` |
| `severity` | `critical`, `high`, `medium`, `low`, `negligible`, `unknown` |
| `confidence` | `exact`, `derived`, `uncertain` |
| `cause.kind` | `collector`, `probe_version`, `snapshot`, `observation`, `field` |
| `evidence[].kind` | `snapshot`, `observation` (a bare string is an envelope pointer) |
| `observations[].status` | `ok`, `partial`, `error`, `skipped` — the record's four, imported from `observation.py`, never copied |

`severity` reuses Grype's scale deliberately: a report that already prints CVE
severities must not carry a second scale, or somebody explains the difference in
every meeting.

`observation` is the cause a rule reports when the fact it needed was a
measurement taken from outside (a port state, a TLS handshake, a DNS answer) and
no observation record for this audit carries it. Its `name` is the *check*
(`ports`, `dns`, `tls`, `path`, `index`), not the tool: a rule asks for a
measurement, and which binary produced it belongs in the record. Before this
kind existed, such a gap had to masquerade as `collector` (naming a collector
the probe never had) or `snapshot` (naming a snapshot that was never involved).

`confidence` is about the **fact**, never the judgment:

- `exact` — read verbatim from a collector that answered `ok`;
- `derived` — inferred from several facts, or from a `partial` collector whose
  missing part does not touch this subject;
- `uncertain` — the probe attached a note, or a budget/privilege limit touches
  the field this rule reads. Still reported: an uncertain violation is not a
  silent one.

### 3.2 Causes live in two namespaces

```jsonc
{ "kind": "collector", "collector": "systemd", "code": "permission_denied" }   // the probe's code, verbatim
{ "kind": "probe_version", "required": "0.2.0", "found": "0.1.0" }
{ "kind": "snapshot", "name": "eol", "reason": "no snapshot as_of <= audit.finished_at" }
{ "kind": "field", "pointer": "/results/systemd/data/units/3/n_restarts" }
```

Only `kind: "collector"` carries a probe code, and it is copied, never minted.
Adding `probe_too_old` to the probe's closed list "for consistency" would make
the probe declare errors it never produces.

### 3.3 Determinism

Findings sorted by `(rule, subject, evidence)`, coverage by `rule`, causes by
their JSON form, `json.dumps(sort_keys=True)`. Timestamps appear only as data
(`snapshot.as_of`), never as generation time.

### 3.4 Refused documents

| Refused | Why |
|---|---|
| a finding without `evidence` | an opinion dressed as a fact |
| an evidence pointer that does not resolve in the named envelope | the analyser read something that is not there |
| `not_evaluated` without a typed `cause` | indistinguishable from "forgot to write the rule" |
| a `severity` outside the vocabulary | sorts nowhere, disappears from every threshold |
| an evidence reference to a snapshot or observation the document does not declare | a citation that cannot be checked is decoration |
| an observation without a timestamp, or with a truncated `sha256` | a measurement nobody can re-fetch must be reproducible from the record |
| a `coverage.violations` count that is not an integer | a boolean has been computed by an accident |
| `coverage.violations` ≠ findings for that rule | one of the two is lying |
| a snapshot with `as_of > audit.finished_at` | judging the past with the future (§5.1) |
| an unknown `contract` | the document shape is versioned too |

## 4. Analysers

```python
class Analyser(Protocol):
    id: str            # "acme/audit" — stable, never reused
    version: str       # bumped when a verdict can change on the same envelope
    requires: dict     # {"probe": ">=0.2.0", "collectors": ["systemd"], "present": ["auditd"]}
    def evaluate(self, view: AuditView, snapshots: dict[str, Snapshot]) -> FindingsDocument
```

- **The library never picks which analyses run.** The caller passes the list.
  No `entry_points`, no discovery, no import by string from an environment
  variable: a library that discovers code makes a run depend on the operator's
  virtualenv, and an audit tool whose verdict depends on a virtualenv is not an
  audit tool.
- **`requires` is enforced once**, centrally, before `evaluate`. No rule
  re-implements a version comparison and gets it wrong.
- **`collectors` asks for an answer, `present` for a presence.** A `skipped` or
  `error` result satisfies `present` and fails `collectors`: a rule whose
  subject *is* the absence the probe published (a `skipped` collector, a
  collector that failed for a reason the rule is about) would otherwise be
  gated out by the very answer it exists to report. A collector the audit never
  carried is a `field` cause under both keys.
- **One rule, one attributable judgment, one stable id** (`<domain>/<slug>`).
- Every rule has three tests — violation, clean, unevaluable. A rule tested only
  on the violation case reports "clean" on a host it could not read.

### 4.1 Reference analyses

Shipped here, because they are the contract's own tests and the only examples a
consumer can copy:

| Rule | What it proves |
|---|---|
| `distro/eol` | dated knowledge, and "no row" ≠ "supported" |
| `sudo/nopasswd-all` | evidence pointers |
| `systemd/should-run` | a `partial` collector yields `not_evaluated`, never "clean" |

The **SBOM/Grype path is a base tool, not a rule** (§5): a scan answers "what is
known about these versions", and turning that into a verdict is policy — which
is the consumer's job. Shipping it as a rule here would put a severity decision
in a public library, and the next client would fork it.

## 5. Base tools

- **SBOM**: CycloneDX from the `package` projection, `--distro` from the
  distribution facts, purl only where the manager maps honestly. A record that
  cannot get an honest purl carries a `purl_omitted` property instead of a guess
  — it will not be matched, and the SBOM says so out loud.
- **Grype**: the local `grype` binary on `sbom:`, with the packaged
  `data/grype.yaml` (`--config` replaces discovery: a `~/.grype.yaml` with
  `ignore:` rules silently deletes matches). Refused rather than reported:

  | Refused | Why |
  |---|---|
  | no distribution facts, or a null `VERSION_ID` | Grype's OS matching is namespaced; scanning blind answers "no vulnerabilities" for every OS package |
  | a database Grype itself calls `valid: false` | "0 findings" from a rejected database is a lie |
  | a report echoing another distro than requested | the matches were namespaced against the wrong OS |
  | unknown report shape, missing `descriptor.version` or `configuration` | the run must be attributable to a tool and a configuration |

- `--fail-on` is **never** passed: exit codes belong to a threshold policy the
  library does not have.
- Runs are history, not overwrites: a re-scan after a database refresh appends
  `run 2`, and yesterday's matches stay queryable.

### 5.1 Snapshots

`Snapshot(name, as_of, sha256, data)` plus a loader that refuses
`as_of > audit.finished_at` unless explicitly told otherwise, in which case the
caller must mark the result `derived` and publish the gap.

The library provides the type and the rule. **The archive is not here**: which
snapshots exist, how stale they may be, and which one an audit is judged against
is the consumer's business, because it encodes a tolerance, not a fact.

## 6. Command line

```
perquisition-analysis load    AUDIT.json [--db FILE] [--force]
perquisition-analysis summary --db FILE
perquisition-analysis grype   --db FILE [--distro x:y] [--out DIR]
perquisition-analysis verify  FINDINGS.json --audit AUDIT.json
```

- **The console script is never named `perquisition`.** It would shadow the
  probe binary on `PATH`, and a shadowed probe is an audit tool replaced by a
  report tool without anyone noticing. `perquisition-analysis` is the name.
- `verify` is the conformance kit exposed as a command, so a document produced
  elsewhere can be checked without trusting its producer.
- Exit codes: `0` produced, `1` refused input (one line on STDERR), `2` usage.
  No JSON on STDOUT except the document.

## 7. Tests

1. Fixtures from the real probe, sanitised, vendored with the schema (§1).
2. The vendored schema and the fixture agree: parsing the schema's declared
   major and the fixture's `schema_version` must match — the half-refresh alarm.
3. The conformance kit's **negative** tests: dangling pointer, missing cause,
   coverage mismatch, future snapshot. Each must fail. An untested validator
   greenlights everything.
4. Determinism: build each document twice, compare bytes.
5. No network: a panicking socket for everything except the explicit snapshot
   refresh.
6. Refusals: a foreign major, a non-semver `probe.version`, an unparsable
   envelope — each refuses and leaves no half-loaded database.
7. Lint and format are `ruff check .` and `ruff format --check .`, both run
   through `uv run` so CI and a developer get the version pinned in the dev
   group rather than whichever one is on PATH. CI
   (`.github/workflows/ci.yml`) runs them on `requires-python`'s floor, before
   the suite: a finding is a red job, not a note somebody reads later. The
   pin *is* the rule set — no `select` list to keep in step with it (§2's one
   source of truth, applied to tooling). One rule is written down as
   disabled — `E501`, line length — because the formatter owns line breaking
   and the lines it cannot break (help text, a message, a docstring
   headline) could only be satisfied by `# noqa`, and a silenced gate is a
   gate nobody reads.

## 8. Confidentiality

An audit carries hostnames, users, ports and package versions. Fixtures are
sanitised before being committed, and the sanitiser is committed with them so
the rule is visible. Vulnerability reports are public data; the audit they
point at is not.

## 9. Out of scope

- Any client rule, severity, waiver, or threshold (§0).
- The snapshot archive and its refresh cadence.
- Reports and their rendering — the library provides the database, not the
  verdicts.
- Remediation. This library says what the probe measured; changing a server is
  somebody else's tool.

## 10. Decisions and open questions

### 10.1 Migration from `perquisition/analysis/` (done 2026-11-27)

The package was **moved**, not rewritten: `perquisition_analysis/*` →
`src/perquisition/*`, tests and fixtures with it, `name = "perquisition"`,
console script `perquisition-analysis` unchanged. No compatibility alias module:
an alias is a second truth with a deprecation clock, and nobody had imported it.

`analysis/` was removed from the probe repository once this suite was green, and
`schema/` took its place there. The two must never exist at once: during a move
there is always a window in which two copies can disagree, and the job is to
keep it shorter than the next change.

### 10.2 Who owns the data changelog

The probe repository, next to the probe's `SPECS.md` §6, because that is where
a `data` shape changes and where the obligation can be enforced. It is **not
vendored here**: `tools/refresh-upstream` copies exactly the two artifacts this
library validates and tests against — the schema and a fixture — and a third
generated copy would be one more document to keep in step for a file nothing
here branches on. A consumer gating a capability on a collector's `data` reads
that changelog in the probe repository; the library keeps `audit.probe_version`
on every stored audit, so which release produced a fact is a column, not a
guess.

### 10.3 Python floor and typing

3.11, as today. `from __future__ import annotations` everywhere, no `typing_extensions`.
