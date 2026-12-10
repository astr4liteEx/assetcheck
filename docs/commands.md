# Commands

Status: added in step 7.3. The judge and evidence interface are unchanged;
these commands only gather evidence, ask the questions a person must decide,
and emit the verdicts.

## `check`

```sh
assetcheck check [--knowledgebase <command>] [--vulnx <command>] [--at <time>]
```

`check` is a filter (P2.2). It reads JSON Lines on stdin:

- `component`: judged once and replaced in the output by one
  `assetcycle-assessment` record.
- `inventory-component`: the inventory's computed `identity` is used when it
  is present, and its `id` is copied to the assessment's `subject_id`.
- `observation`: scanner evidence; it is used and not echoed back.
- everything else, including `problem`: passed through byte for byte.

`check` never asks a question. A kb ambiguous answer becomes `action=review`
with the candidates in the reasons and a message to use `resolve`; a hardware
model that has not been approved is not sent to kb (a warning names it). It
does not contact a service unless its flag names one. `--at` fixes the
evaluation time for reproducible runs; without it the current UTC time is
used.

The output assessment keeps the judge's fields (`outdated`, `unsupported`,
`action`, `latest`, `reasons`) and names the exact component it judged
(`subject`, plus `subject_id` when the input had one). See
`schema/assetcycle-assessment.schema.json`.

### Exit status

- `0`: check did its work, whatever the verdicts are.
- `1`: check found a problem of its own, such as a malformed line or a failed
  vulnx command. The good assessments are still emitted, followed by its
  problem records.
- `2`: usage error.

An upstream `problem` passed through is not check's problem: it never changes
the exit status (P3.3). A knowledgebase lookup failure is a `LookupError` in the judge's
evidence, as step 7.2 decided, and produces a reason rather than a problem
record.

## `resolve`

```sh
assetcheck resolve [--knowledgebase <command>]
```

`resolve` reads records, asks the questions, and emits the component records
with the answers saved in their fields. A later `check` finds those answers
and does not ask again.

- **Product choice.** When kb says a software product or release is ambiguous,
  one candidate is saved without asking if it is the only one or the only one
  matching the component's `edition`. Otherwise the person chooses; the
  chosen `product_id` and `release` are written on the component.
- **Hardware approval.** Before a hardware model can be sent to kb, the person
  must approve it. A yes saves `approved_model` in the component's extra
  members. A no sends nothing and saves no approval, so the question returns
  next time.

Non-component records pass through unchanged. The emitted components are in
the shared `component` shape, including when the input was an
`inventory-component`; the answers are then saved by `assetlist import`, not
by assetcheck itself.

### Without a terminal

`resolve` opens `/dev/tty` only when a question is needed. When there is no
terminal and a question is still unanswered, it writes nothing but the
problems (and any upstream problems), explains which component needs an
answer, and exits `1`. It never guesses. Explicit saved answers on the
component (`product_id`, `release`, or `approved_model` when it equals the
model) let a noninteractive run finish successfully.

## Command-backed sources

`--knowledgebase` runs:

```sh
<command> lifecycle get --queries-jsonl
```

and writes `kb-lifecycle-query` records for each component. A software
component asks its CPE first and its product name second, so kb can resolve an
alias either way; a saved `product_id` asks once. Every question gets a unique
ID (`q1`, `q2`, ...) across the whole batch; the command rejects a duplicate
ID before running anything. Answers are matched by ID. A `problem` record
names the query line that failed.

A software question names exactly one identity per line: the saved
`product_id`, the scanner's CPE, or its product name. When the first question
is not found or fails, the next is used; a matched or ambiguous answer is
final. kb resolves product and CPE aliases; assetcheck does not carry those
tables.

`--vulnx` runs:

```sh
<command> scan --json --silent --disable-update-check --no-color --list /dev/stdin
```

with at most 50 unique CPEs per run. Only software with both a CPE and a
version is asked. A failed batch is reported and never becomes clean evidence.

Both flags are optional and neither is read from the environment. Tests
replace the runner with a fake function, and the command-line tests use a
temporary shell script, so no service or network is needed.

## Not in this step

kb owns the product and CPE aliases that map scanner names to lifecycle
names. A component with a saved `product_id` asks about that; otherwise a CPE
is asked for first, and a component with only a product name asks by that
name. `check` does not write to the inventory and no TUI is added. Reporting
and verification remain the inventory's work.
