# assetcheck

`assetcheck` checks what a project's components are: outdated, unsupported or
vulnerable, and what to do about them. It reads assetlist component and
observation records; it never opens the assetlist file itself.

It is checkout-only for now: build from this checkout or the sibling workspace;
no published module or `go install` path exists. `scripts/release.sh
--snapshot` builds the local Linux archives and `scripts/install.sh` installs
from the checkout. A release archive stamps the tag so `--version` and
`--describe` agree with its name.

- `check` is a filter. It reads components and scanner observations, emits one
  `assetcycle-assessment` for each component, passes other records and every
  upstream problem through, and never prompts or fetches. It asks the source
  platform and vulnx only when `--sources` and `--vulnx` name them. The
  assessment keeps the inventory's asset context and the observations it used,
  plus the support dates and vulnerability summary the sources answered with,
  so the relation and the summary's CVE/EoL columns survive the round trip.
- `resolve` asks the questions check must never ask: which product a source
  answer meant, and whether a hardware model may be sent to the source
  platform. For an inventory component
  it emits an `assetcheck-resolution` naming the component and its answers;
  `assetlist import` saves them without inventing a host or scan. It needs a
  terminal only when there is a question to answer.

```sh
assetlist component get | assetcheck check --sources sources --vulnx vulnx | assetlist import
assetlist component get | assetcheck resolve --sources sources | assetlist import
```

- [`docs/commands.md`](docs/commands.md) describes both commands, their exit
  codes and their offline test fakes.
- [`docs/evidence-to-verdict-cases.md`](docs/evidence-to-verdict-cases.md) is
  the acceptance table: 30 cases covering the snapshot's verdicts, back-ported
  fixes, extended support, sources that disagree and clean vulnerability answers.
- [`docs/evidence-sources.md`](docs/evidence-sources.md) describes the one
  evidence interface and the scanner, source-platform and vulnx adapters.
- [`internal/judge`](internal/judge/judge.go) takes a `record.Component` and
  gathered `Evidence`, and returns a verdict. It asks nothing, reads nothing
  and writes nothing. A clean vulnerability answer always produces at least
  one reason and a deliberate action (`review` while support is unproven).
- [`schema/assetcycle-assessment.schema.json`](schema/assetcycle-assessment.schema.json)
  is the version 2 assessment contract, including the optional `support` and
  `vulnx` evidence members; the resolution record is described by
  [`schema/assetcheck-resolution.schema.json`](schema/assetcheck-resolution.schema.json).
  The assessment kind `assetcycle-assessment` and its `assetcycle/` schema
  `$id` are stable historical identifiers; they are not renamed to match the
  project. Renaming one, or adding a new alias, needs per-consumer evidence:
  stored assessments, assetlist's import switch and any documented `$id`
  resolver must each show the old name is used and accept a tested migration.
  No global rename is approved (U2/S22).
- [`scripts/check.sh`](scripts/check.sh) runs the case table check, format,
  build, vet and tests.

Fixtures and documentation use invented products only. Never commit client
inventories, scans or evidence.
