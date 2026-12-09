# assetcycle

`assetcycle` checks what a project's components are: outdated, unsupported or
vulnerable, and what to do about it. It reads and writes `inventory` records;
it never opens the inventory file itself.

Step 7.1 implements the judging half as a pure function. Steps 7.2 and 7.3 add
the evidence sources and the `resolve` and `check` commands.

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

The judge does not define a command line yet. `internal/evidence` now feeds
scanner, kb and vulnx evidence into this function; step 7.3 makes `check` a
filter and moves product questions to `resolve`.

Fixtures and documentation use invented products only. Never commit client
inventories, scans or evidence.
