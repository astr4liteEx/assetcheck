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
- `KB` takes a `Lookup` function. It turns one invented or real
  `kb-lifecycle-answer` object into support dates, latest version, candidates
  or a lookup error.
- `Vulnx` takes a `Scan` function. It turns one vulnx report into the matching
  CVE count, fixed version and the source summary the assessment carries.

`Lookup` and `Scan` are functions rather than processes, so the tests use
invented fixtures offline. Step 7.3 wires the commands.

## Provenance

The judge's split is preserved:

| Evidence | Source | Derivation |
| --- | --- | --- |
| `Lifecycle` | kb | Version-derived support, latest and hardware data |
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
- A source that answers "not found", an unknown vulnx product, or a kb
  `ambiguous` outcome without candidates contributes no evidence. That is
  unknown, not a claim of support or cleanliness.
- A vulnx `clean` answer for the exact version contributes a non-nil
  vulnerability answer with zero matches. It is positive evidence that no
  match exists.
- A kb failure goes into `LookupError`, where the judge already treats it as
  not a contrary support claim. Other failures are `Problem` values for the
  command to report; they never become findings.
- The adapters do not choose between sources. `Collect` passes all evidence on
  and the judge's disagreement rule decides when action must be `review`.

No prompt, product alias or write is part of this package. `resolve` owns the
questions and `check` owns process-backed lookups; both live above this
interface. Product and CPE aliases are kb's reference data: assetcheck sends
the scanner's CPE and product name as separate questions when it has both, and
kb resolves them. This package carries no alias table and does not map names
itself.
