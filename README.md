<div align="center">

# assetcheck

**Judge a project's components: outdated, unsupported or vulnerable, and what to do about them.**

[![CI](https://github.com/astr4liteEx/assetcheck/actions/workflows/ci.yml/badge.svg)](https://github.com/astr4liteEx/assetcheck/actions/workflows/ci.yml)
![Go 1.27](https://img.shields.io/badge/go-1.27-00ADD8?logo=go&logoColor=white)
![Linux amd64/arm64](https://img.shields.io/badge/platform-linux%20amd64%20%7C%20arm64-lightgrey)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)

[Overview](#overview) • [Install](#install) • [Quick start](#quick-start) • [Commands](#commands) • [Records](#records) • [Extensions](#extensions) • [Settings](#settings) • [Exit codes](#exit-codes) • [Recipes](#recipes) • [Development](#development) • [License](#license)

</div>

## Overview

`assetcheck` checks what a project's components are: outdated, unsupported or vulnerable, and what to do about them. It reads assetlist component and observation records; it never opens the assetlist file itself.

- **`check` is a filter.** It emits one `assetcycle-assessment` for each component, passes other records and every upstream problem through, and never prompts or fetches.
- **`resolve` asks the questions `check` must never ask.** Which product a source answer meant, and whether a hardware model may be sent to the source platform. It saves the answers on the component records it emits.
- **Evidence stays with the verdict.** The assessment keeps the inventory's asset context and the observations it used, plus the support dates and vulnerability summary the sources answered with, so the relation and the summary's CVE/EoL columns survive the round trip.
- **Offline by default.** It asks the source platform and vulnx only when `--sources` and `--vulnx` name them.

It is not a scanner, an inventory writer or a report renderer. [assetlist](https://github.com/astr4liteEx/assetlist) owns the inventory and its verification; [sources](https://github.com/astr4liteEx/sources) owns lifecycle facts; vulnx answers vulnerability questions.

## Install

This release is `v0.1.0`. **From a release archive:** download `assetcheck_0.1.0_linux_amd64.tar.gz` (or `assetcheck_0.1.0_linux_arm64.tar.gz`) and `SHA256SUMS`, check the checksum, extract the archive and run its installer:

```sh
sha256sum --check --ignore-missing SHA256SUMS
tar xzf assetcheck_0.1.0_linux_amd64.tar.gz
sh assetcheck_0.1.0_linux_amd64/install.sh --bin-dir "$HOME/.local/bin"
```

`install.sh` copies `bin/assetcheck`; `--prefix DIR` installs into `DIR/bin`. The archive also carries `README.md`, `LICENSE` and `schema/`.

**From a checkout** (Go 1.27 or newer):

```sh
go build ./cmd/assetcheck
install -m 0755 assetcheck "$HOME/.local/bin/assetcheck"
```

The shared `scripts/install.sh --bin-dir "$HOME/.local/bin"` does the same build, and `scripts/release.sh --snapshot` builds the local Linux archives with `SHA256SUMS`. A release archive stamps the tag so `--version` and `--describe` agree with its name.

Part of the [suite](https://github.com/astr4liteEx/suite); once the first release is published, install it with `suite install assetcheck`.

> [!IMPORTANT]
> assetcheck is developed and tested on Linux, and releases are Linux only.

## Quick start

The input is assetlist's component views and observations. A component's assessment follows it on stdout:

```sh
assetlist component get \
  | assetcheck check --sources sources --vulnx vulnx \
  | assetlist import
```

Ask the product and hardware questions first when the source answer is ambiguous:

```sh
assetlist component get | assetcheck resolve --sources sources | assetlist import
```

Run a reproducible check at a fixed time, with no terminal and no source commands:

```sh
assetcheck check --at 2026-12-01 < components.jsonl \
  | jq -c 'select(.kind == "assetcycle-assessment")'
```

`check` never prompts. `resolve` opens `/dev/tty` only when there is a question to answer; without a terminal it writes the problems, names the component that needs an answer and exits 1. It never guesses.

## Commands

| Command | Reads | Emits or does |
| --- | --- | --- |
| `assetcheck check` | `component`, `inventory-component`, `observation` and pass-through records | one `assetcycle-assessment` per component; never prompts or fetches |
| `assetcheck resolve` | the same records | `assetcheck-resolution` for an inventory component, or the component with its saved answers; asks only when a person must decide |

`check` takes `--sources <command>`, `--vulnx <command>` and `--at <time>`; `resolve` takes `--sources <command>`. Both answer `--help` and `--describe`. `--knowledgebase` is removed and exits 2 with a message naming `--sources`.

`--sources` runs `<command> query --offline` with one `sources-subject` per component. `--vulnx` runs `<command> scan --json --silent --disable-update-check --no-color --list /dev/stdin` with at most 50 unique CPEs per run. Only software with both a specific CPE and a version is asked. Neither flag is read from the environment.

## Records

Every record has `kind` and `schema_version`. An assessment is schema version 2 and looks like this (trimmed):

```json
{"kind":"assetcycle-assessment","schema_version":2,"subject_id":"C-001",
 "subject":{"kind":"component","schema_version":1,"type":"software",
            "identity":{"product":"Apache Tomcat","version":"8.5.62"}},
 "asset":{"id":"A-001","hostname":"web01.example.test"},
 "outdated":"yes","unsupported":"no","action":"upgrade","latest":"9.0.0",
 "reasons":["installed version is older than the supported release"],
 "evidence":{"observations":[]},
 "support":{"phase":"supported","ends":"2027-09-30"},
 "vulnx":{"checked_at":"2026-12-01T00:00:00Z","cpe":"cpe:/a:apache:tomcat","status":"ok","total":0},
 "assessed_at":"2026-12-01T00:00:00Z"}
```

- `subject` is the exact component identity judged; `subject_id` is copied from the inventory component, and `asset` keeps its asset and service context.
- `outdated`, `unsupported` and `action` are the verdict. `action` is `replace`, `upgrade`, `update`, `review` or `none`; `reasons` is never empty.
- `evidence.observations` holds the shared `observation` records the judge used. `support` and `vulnx` are evidence, not a second verdict; a source that was not asked or could not compare the version leaves the member out.
- `assetcycle-assessment` and its `assetcycle/` schema `$id` are stable historical identifiers; they are not renamed to match the project. Renaming one, or adding a new alias, needs per-consumer evidence: stored assessments, assetlist's import switch and any documented `$id` resolver must each show the old name is used and accept a tested migration. No global rename is approved (U2/S22).

`resolve` emits `assetcheck-resolution`, naming the component by `subject_id` and carrying only the answers (`product_id`, `release`, `approved_model`). `assetlist import` persists them on the named component; no host or scan is invented. Schemas are in [`schema/`](schema).

## Extensions

assetcheck ships no extensions. chainkit's dispatch still runs an `assetcheck-<verb>` on `PATH` as `assetcheck <verb>`, with the same arguments, stdin, stdout and a `ASSETCHECK_BIN` path. Treat such an extension as trusted code: it runs with your permissions, and no sandbox is claimed.

## Settings

assetcheck reads no settings file and no environment setting for its sources. The command flags name both optional commands, so a run is reproducible from its command line:

```sh
assetcheck check --sources sources --vulnx vulnx --at 2026-12-01 < components.jsonl
```

## Exit codes

- `0`: `check` did its work, whatever the verdicts are
- `1`: check found a problem of its own, such as a malformed line or a failed vulnx command; `resolve` could not get an answer it needs; good assessments and records are still emitted
- `2`: usage error

An upstream `problem` passed through is not assetcheck's problem and never changes the exit status.

## Recipes

Gate a report on a fresh assessment of a verified inventory:

```sh
assetlist component get --todo
assetlist component get | assetcheck check --sources sources --vulnx vulnx | assetlist import
assetlist summary
```

Ask for a verdict with no terminal and no source commands, for a fixture or a test:

```sh
assetcheck check --at 2026-12-01 < components.jsonl \
  | jq -c 'select(.kind == "assetcycle-assessment")'
```

Save source choices once, then check without the questions:

```sh
assetlist component get | assetcheck resolve --sources sources | assetlist import
assetlist component get | assetcheck check --sources sources | assetlist import
```

See [`docs/commands.md`](docs/commands.md) for both commands and their test fakes, [`docs/evidence-to-verdict-cases.md`](docs/evidence-to-verdict-cases.md) for the 30-case verdict table, and [`docs/evidence-sources.md`](docs/evidence-sources.md) for the evidence interface.

## Development

```sh
scripts/check.sh
```

The check runs the case table, format, build, vet, tests and chainkit conformance. Fixtures and documentation use invented products only. Never commit client inventories, scans or evidence.

## License

MIT. See [LICENSE](LICENSE).
