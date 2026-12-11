# Evidence sources

Status: added in step 7.2. This is the interface between the sources and the
judge. It does not define the `check` or `resolve` commands.

## One interface

`internal/evidence` defines one `Source`:

```go
type Source interface {
    Name() string
    Gather(context.Context, Request) (judge.Evidence, error)
}
```

`Request` carries the `record.Component` and the shared `record.Observation`
records the inventory already related to it. `Collect` asks every supplied
source once and merges the answers into the judge's `Evidence`. Omitting a
source means it was not asked.

The adapters are small on purpose:

- `Scanner` reads chainkit `observation` records. It makes no lookup.
- `Sources` takes a `Lookup` function. It turns one `sources-answer` into
  support dates, candidates or a status reason. A matched answer contributes
  `eol_date` and `support_status`; a stale, offline, unmatched, not-covered or
  unavailable answer contributes a reason, never support evidence.
- `Vulnx` takes a `Scan` function. It turns one vulnx report into the matching
  CVE count, fixed version and the source summary the assessment carries.

`Lookup` and `Scan` are functions rather than processes, so the tests use
invented fixtures offline. Step 7.3 wires the commands.

## Provenance

The judge's split is preserved:

| Evidence | Source | Derivation |
| --- | --- | --- |
| `Lifecycle` | source platform | Version-derived support dates and status |
| `Vulnerabilities` | vulnx | Version-derived CVE match |
| `Observations` | scanner | Direct claim about the package on the host |

Back-porting suppresses the first two comparisons. It does not suppress a
scanner observation, which is why a patched package can still have a direct
missing-update or vulnerable finding.

## Scanner claim convention

The shared observation kind has no claim member. A scanner that makes a
lifecycle claim sets the optional `claim` extra member to `unsupported`,
`missing-update` or `vulnerable`; it may set `since` for an ended-support
date. Without a claim, a reported CVE means `vulnerable` and a product
`fixed_version` means `missing-update`. Ordinary check results are ignored:
they are not lifecycle evidence.

## Missing, unknown and failure

- A source not in `Collect`'s list was not asked. Its evidence stays absent.
- A source that answers `unmatched`, `not-covered` or `unavailable`, or an
  ambiguous answer without candidates, contributes no evidence. That is
  unknown, not a claim of support or cleanliness. A stale or offline answer
  contributes a reason with its age; it is not support evidence.
- A vulnx `clean` answer for the exact version contributes a non-nil
  vulnerability answer with zero matches. It is positive evidence that no
  match exists.
- A lifecycle source failure goes into `LookupError`, where the judge already
  treats it as not a contrary support claim. Other failures are `Problem`
  values for the command to report; they never become findings.
- The adapters do not choose between sources. `Collect` passes all evidence on
  and the judge's disagreement rule decides when action must be `review`.

No prompt, product alias or write is part of this package. `resolve` owns the
questions and `check` owns process-backed lookups; both live above this
interface. Canonical subjects, aliases and match decisions belong to the
source platform: assetcheck sends the inventory id and the identity facets in
one query and the platform resolves them. This package carries no alias table
and does not map names itself.
