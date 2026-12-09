# assetcycle

`assetcycle` checks what a project's components are: outdated, unsupported or
vulnerable, and what to do about them. It reads and writes `inventory` records;
it never opens the inventory file itself.

- `check` is a filter. It reads components and scanner observations, emits one
  `assetcycle-assessment` for each component, passes other records and every
  upstream problem through, and never prompts. It asks kb and vulnx only when
  `--kb` and `--vulnx` name them.
- `resolve` asks the questions check must never ask: which product kb meant,
  and whether a hardware model may be sent to kb. The answers are written on
  the component records it emits, ready for `inventory import` to save. It
  needs a terminal only when there is a question to answer.

```sh
inventory component get | assetcycle check --kb kb --vulnx vulnx | inventory import
inventory component get | assetcycle resolve --kb kb | inventory import
```

- [`docs/commands.md`](docs/commands.md) describes both commands, their exit
  codes and their offline test fakes.
- [`docs/evidence-to-verdict-cases.md`](docs/evidence-to-verdict-cases.md) is
  the acceptance table: 29 cases covering the snapshot's verdicts, back-ported
  fixes, extended support and sources that disagree.
- [`docs/evidence-sources.md`](docs/evidence-sources.md) describes the one
  evidence interface and the scanner, kb and vulnx adapters.
- [`internal/judge`](internal/judge/judge.go) takes a `record.Component` and
  gathered `Evidence`, and returns a verdict. It asks nothing, reads nothing
  and writes nothing.
- [`scripts/check.sh`](scripts/check.sh) runs the case table check, format,
  build, vet and tests.

Fixtures and documentation use invented products only. Never commit client
inventories, scans or evidence.
