# Commands

The judge and evidence interface are unchanged; these commands gather
evidence, ask the questions a person must decide, and emit the verdicts.

## `check`

```sh
assetcheck check [--sources <command>] [--vulnx <command>] [--at <time>]
```

`check` is a filter (P2.2). It reads JSON Lines on stdin:

- `component`: judged once and replaced in the output by one
  `assetcycle-assessment` record.
- `inventory-component`: the inventory's computed `identity` is used when it
  is present, its `id` is copied to the assessment's `subject_id`, and its
  `asset` context (asset and service IDs, hostname, aliases, addresses) is
  copied to the assessment's `asset`.
- `observation`: scanner evidence; it is used and not echoed back. The
  inventory relates an observation to a component with the `component_id`
  extra, so two hosts with the same product and version cannot share a claim.
- everything else, including `problem`: passed through byte for byte.

`check` never asks a question. A source-platform ambiguous answer becomes `action=review`
with the candidates in the reasons and a message to use `resolve`; a hardware
model that has not been approved is not sent to the source platform (a warning
names it). It
does not contact a service unless its flag names one. `--at` fixes the
evaluation time for reproducible runs; without it the current UTC time is
used.

The output assessment keeps the judge's fields (`outdated`, `unsupported`,
`action`, `latest`, `reasons`) and names the exact component it judged
(`subject`, plus `subject_id` when the input had one). It also carries the
inventory `asset` context and an `evidence` object with the shared
`observation` records it used.

When a lifecycle source answered, the assessment also carries an optional
`support` object with the source's phase and end date, filled from the
`support_status` and `eol_date` facts. The fact vocabulary has no separate
extended-support end yet, so `extended` and `extended_ends` stay absent rather
than inventing them; the raw source payload keeps the extra dates. When vulnx
answered, it carries an optional `vulnx` object
with the source's `checked_at`, `cpe`, `status`, `seen`, `total`,
`undetermined` count, worst severity, known-exploited CVEs, fixed version and
top CVEs. Both are evidence, not a second verdict; the judge's fields remain
the conclusion. A source that was not asked, or could not compare the version,
leaves the member out rather than emitting an empty or invented answer. This
is what gives `assetlist summary` a live producer for its CVE and EoL columns.
`reasons` is never empty; a clean vulnerability answer is `action=review` while
support and the installed version are unproven. The contract is schema version
2; see `schema/assetcycle-assessment.schema.json`. Its `kind` and `$id` keep
the historical `assetcycle` name as stable identifiers: a rename or alias needs
evidence from each consumer (stored assessments, `assetlist import`, `$id`
resolvers) and a tested migration.

### Exit status

- `0`: check did its work, whatever the verdicts are.
- `1`: check found a problem of its own, such as a malformed line or a failed
  vulnx command. The good assessments are still emitted, followed by its
  problem records.
- `2`: usage error.

An upstream `problem` passed through is not check's problem: it never changes
the exit status (P3.3). A lifecycle source lookup failure is a `LookupError` in the judge's
evidence, as the evidence-source interface decides, and produces a reason rather than a problem
record.

## `resolve`

```sh
assetcheck resolve [--sources <command>]
```

`resolve` reads records, asks the questions, and saves the answers in the
output. For an input `inventory-component` it emits one
`assetcheck-resolution` record naming the component by `subject_id` and
carrying only the answers (`product_id`, `release`, `approved_model`). That is
what `assetlist import` persists on the named component; no host or scan is
invented. For a shared `component` it emits the component with the answers in
its fields, as before. A later `check` finds the saved answers and does not ask
again.

- **Product choice.** When the source platform says a software product or
  release is ambiguous, one candidate is saved without asking if it is the
  only one or the only one matching the component's `edition`. Otherwise the
  person chooses; the candidate's `product_id` and `release` are written on the
  component. A candidate without a product id is shown but not saved as one.
- **Hardware approval.** Before a hardware model can be sent to the source
  platform, the person must approve it. A yes saves `approved_model` in the
  component's extra members. A no sends nothing and saves no approval, so the
  question returns next time.

Scanner `observation` records are consumed: they are already assetlist's
evidence, and echoing them would make `import` create a scan. Other
non-component records, including upstream `problem` records, pass through
unchanged. An `assetcheck-resolution` is the record `assetlist import` saves;
assetcheck itself never writes the assetlist file.

### Without a terminal

`resolve` opens `/dev/tty` only when a question is needed. When there is no
terminal and a question is still unanswered, it writes nothing but the
problems (and any upstream problems), explains which component needs an
answer, and exits `1`. It never guesses. Explicit saved answers on the
component (`product_id`, `release`, or `approved_model` when it equals the
model) let a noninteractive run finish successfully.

## Command-backed sources

`--sources` runs:

```sh
<command> query --offline
```

and writes one `sources-subject` query record for each component with an
identity specific enough to ask about. The query carries the inventory id in
`x-subject_id`, the component's identity facets and a unique local id
(`q001`, `q002`, ...). The source platform answers with one `sources-answer`
per query, preserving the id. `--offline` is explicit: the query is a pure
local filter and never fetches.

An answer's status decides the evidence:

| Status | Assetcheck |
| --- | --- |
| `matched` | Uses `eol_date` as the support end and `support_status` as the phase. |
| `stale` | A reason with the assertion date and age; the facts are not support evidence. |
| `offline` | A reason that local data is missing or needs a refresh; not support evidence. |
| `ambiguous` | Candidates become `action=review`; `resolve` may save one. |
| `unmatched` / `not-covered` / `unavailable` | A reason that the source has no answer; unknown, not supported and not clean. |
| `error` | A lookup failure, never a clean result. |

A source that was not asked leaves the evidence absent. `--knowledgebase` is
removed: it now exits 2 with a message naming `--sources`. The knowledgebase
lifecycle command itself is retired.

`--vulnx` runs:

```sh
<command> scan --json --silent --disable-update-check --no-color --list /dev/stdin
```

with at most 50 unique CPEs per run. Only software with both a specific CPE
and a version is asked: chainkit/cpe's key rule accepts CPE 2.2, 2.3 and
`x-cpe` forms, and refuses a wildcard, an address or a malformed name. A
failed batch is reported and never becomes clean evidence.

Both flags are optional and neither is read from the environment. Tests
replace the runner with a fake function, and the command-line tests use a
temporary shell script, so no service or network is needed.

## Not in this step

The source platform owns canonical subjects, aliases and match decisions;
assetcheck sends the identity facets and saves only the answers a person
confirms. `check` does not write to the inventory and no TUI is added.
Reporting and verification remain the inventory's work.
