# Evidence-to-verdict cases

This is the acceptance table for the pure judge; case C01 covers the
clean-only vulnerability answer. Every case is a test in
`internal/judge/judge_test.go`, at the fixed evaluation date below. The
table does **not** define the evidence sources or CLI; those are described in
[`evidence-sources.md`](evidence-sources.md) and [`commands.md`](commands.md).

Grounding: `tools/cross-tool-plugins` snapshot commit `3005da9`, especially
`internal/assetcheck/check_test.go` (`TestVerdicts`), `check.go`
(`verdict`/`action`), `internal/nessus/software.go` (back-ported marker),
`internal/model/status.go` (verdict vocabulary), `README.md` ("Checking") and
`docs/adr/0002-assessments-are-evidence.md`. The environmental claims and
requirements come from `ecosystem-review.md`, assetcheck points 2, 5, 6 and 7.

All dates are evaluated at **2026-12-08 12:00 UTC**, as in the snapshot tests.
Every case must produce at least one reason. "Must say" lists facts the reasons
must contain; reasoning may contain more.

## Rules the table holds

1. **Sources are evidence, not truth.** Missing, errored or ambiguous evidence
   is not a negative claim. An unknown answer is not "supported".
2. **Support answers.** The values are `yes`, `no`, `unless-extended` and
   `unknown`. Incompatible affirmative claims from two sources force
   `action=review` (rule 5). The value records the most severe outcome the
   evidence supports: an active extended phase qualifies "support ended" to
   `unless-extended`; otherwise the stronger affirmative answer is kept.
   Missing or unknown evidence does not weaken an affirmative claim.
3. **Back-ported fixes.** A back-ported marker makes version-derived
   comparisons inconclusive: it suppresses both "newer upstream version"
   evidence for `outdated` and version-matched CVE evidence for vulnerability.
   It does not suppress support/EOL dates, nor a scanner's direct observation
   of a missing update or vulnerable package. A suppressed comparison must not
   by itself produce `review`.
4. **Extended support.** General support ended and a paid extended phase that
   runs after the evaluation date means `unsupported=unless-extended`, action
   `review`. If both phases ended, `unsupported=yes`. If an extension is
   mentioned but no usable end date is available, `unsupported=unless-extended`
   and action `review`, not `yes`. An extension does not affect the verdict
   before general support ends.
5. **Disagreement.** Affirmative, incompatible conclusions from two different
   sources force action `review`, with both reasons; the stronger
   `outdated`/`unsupported` value is retained so the finding is not hidden.
   Missing evidence, lookup errors, "not found", and differences that both
   sources can satisfy are not disagreements.
6. **Actions.** `none` when nothing is found; `update` for a patch in the same
   release/cycle; `upgrade` for a newer release or ended support; `replace` for
   unsupported hardware; `review` when a person must decide.
7. **Dates use the snapshot rule.** An end date is past when the evaluation
   date is on or after it. "Today" in an end-date case is therefore ended.
8. **The judge is pure.** It performs no questions, lookups or writes.
   Product-choice and hardware-approval questions belong to `resolve`.

## Version ordering grammar

The judge compares a standard semantic version with `hashicorp/go-version`.
A leading distro epoch (`2:1.0`) is compared first, with a missing epoch read as
zero. A simple numeric version with one vendor letter suffix (`1.0.2f`) uses the
run comparator as the fallback. Any other form is unreadable: the judge leaves
`outdated` unknown, says the versions cannot be compared, and asks for review
instead of guessing an order. The same representative table is in
`testdata/versions/s12.json` and is run by
`TestRepresentativeVersionTable`.

| Left | Right | Order |
| --- | --- | --- |
| `8.5.62` | `8.5.100` | left is older |
| `1.0.0-rc1` | `1.0.0` | left is older |
| `1.0.0+meta` | `1.0.0` | equal; build metadata does not order |
| `2:1.0` | `1.9` | left is newer; the epoch wins |
| `1.0.2f` | `1.0.2` | left is newer; vendor suffix |
| `2024.01` | `2024.02` | left is older; calendar form |
| `not a version` | `1.0` | unreadable; review |

## Baseline cases

These are the snapshot's existing verdict expectations, kept as regression
cases. They are not open to reinterpretation by the new judge.

| ID | Subject | Evidence | Expected verdict | Must say | Provenance |
| --- | --- | --- | --- | --- | --- |
| B01 | Apache Tomcat 8.5.62 (software) | source: release 8.5, general support ended 2024-03-31, latest 8.5.100 | outdated yes; unsupported yes; action upgrade; latest 8.5.100 | support ended 2024-03-31; 8.5.62 is older than 8.5.100 | `TestVerdicts` "end of life with a newer release of it" |
| B02 | Debian 11.6 | source: release 11, general support ended 2026-08-31, extended support ends 2031-06-30, latest 11.11 | outdated yes; unsupported unless-extended; action review; latest 11.11 | general support ended 2026-08-31; extended support runs to 2031-06-30; 11.6 is older than 11.11 | `TestVerdicts` "extended support still runs" |
| B03 | Firefox 115.0 | source: release 115, support ends 2027-03-31, latest 115.47.0 | outdated yes; unsupported no; action update; latest 115.47.0 | supported until 2027-03-31; 115.0 is older than 115.47.0 | `TestVerdicts` "a patch behind, still supported" |
| B04 | Firefox 115.47.0 | source: release 115, support ends 2027-03-31, latest 115.47.0 | outdated no; unsupported no; action none; latest 115.47.0 | supported until 2027-03-31; installed version is latest | `TestVerdicts` "current and supported" |
| B05 | Windows 11, build 10.0.22631 (OS) | source: release 11-23h2-e, support ended 2026-11-10, latest 10.0.22631 | outdated no; unsupported yes; action upgrade; latest 10.0.22631 | build is the latest; support ended 2026-11-10 | `TestVerdicts` "a Windows build that is the latest in its release" |
| B06 | Apache Tomcat 8.5.62 | source: support ends 2030-01-01, latest 8.5.62; scanner: missing update, fixed in 8.5.63 | outdated no; unsupported no; action update; latest 8.5.62 | missing update; highest fix is 8.5.63; the source's latest does not deny a newer fix | `TestVerdicts` "a missing update with no newer release" |
| B07 | Apache Tomcat 8.5.62 | scanner: vendor no longer supports it; source: no answer | outdated unknown; unsupported yes; action upgrade | scanner says vendor support ended; no the source record does not imply support | `TestVerdicts` "Nessus is the only word on support" |
| B08 | Example Reader 1.4.0.0 | source: support ends 2030-01-01, latest 1.4.0.0; vulnx: 3 CVEs match the product and version, fixed in 2.0.0 | outdated no; unsupported no; action upgrade; latest 1.4.0.0 | 3 matching CVEs; fixed version 2.0.0; upgrade crosses a release cycle | `TestVerdicts` "a CVE with a fix, and support is current" |
| B09 | Example Reader 1.4.0.0 | source: support ends 2030-01-01, latest 1.4.0.0; vulnx: 1 matching CVE, no known fix | outdated no; unsupported no; action review; latest 1.4.0.0 | 1 matching CVE; no known fixed version | `TestVerdicts` "a CVE with no fix" |
| B10 | Example Backup Agent 4.1.0 | no lookup evidence at all | outdated unknown; unsupported unknown; action review | there is not enough information to conclude | `TestVerdicts` "nothing was looked up" |
| B11 | Cisco C2960X (hardware) | source: end of sale, vendor support ends 2027-10-31, replacement C9200L | outdated yes; unsupported no; action review; latest C9200L | still supported until 2027-10-31; vendor names C9200L as replacement | `TestVerdicts` "hardware still supported, with a successor" |

## Back-ported fixes

The snapshot sets a `backported` marker when Nessus says the installed package
carries fixes without a version change. Today `check` skips vulnx for those
records but still compares the installed version with the source's latest, which can
report a patched distribution package as outdated. Cases P01-P05 pin the
corrected behavior; P03 keeps direct scanner evidence effective.

| ID | Subject | Evidence | Expected verdict | Must say | Provenance |
| --- | --- | --- | --- | --- | --- |
| P01 | OpenSSL 3.0.11, back-ported fixes | source: release 3.0, support ends 2030-01-01, upstream latest 3.0.13 | outdated unknown; unsupported no; action none; no outdated finding | back-ported fixes make the upstream latest inconclusive; 3.0.11 is not shown outdated by that comparison | ER assetcheck 7; `check.go` compares latest today |
| P02 | OpenSSL 3.0.11, back-ported fixes | source: as P01; vulnx: 4 CVEs match upstream 3.0.11, fixed upstream in 3.0.13 | outdated unknown; unsupported no; action none; no vulnerability finding from the version match | 3.0.11's version does not show the back-ported fixes; version-matched CVEs cannot establish an open vulnerability | ER assetcheck 7; `buildVulnxPlans` skips back-ported records today |
| P03 | OpenSSL 3.0.11, back-ported fixes | source: as P01; scanner: vulnerable, CVEs fixed in 3.0.12 (observed on the host) | outdated unknown; unsupported no; action update; latest is not used to decide | scanner observed the vulnerable package directly; back-porting suppresses only version-derived comparisons; 3.0.12 is the fix | ER assetcheck 7; direct claims are kept in `claims` |
| P04 | OpenSSL 3.0.11, back-ported fixes | source: general support ended 2024-03-31, upstream latest 3.0.13 | outdated unknown; unsupported yes; action upgrade | support ended 2024-03-31; back-porting does not delay a support ending | ER assetcheck 7; B01 for the support rule |
| P05 | OpenSSL 3.0.11, not back-ported | source: support ends 2030-01-01, latest 3.0.13 | outdated yes; unsupported no; action update; latest 3.0.13 | no back-porting; 3.0.11 is older than 3.0.13 | control for P01-P04; B03 behavior |

## Extended support

These cases make the extended-support states explicit, including no end date,
the end-date boundary, and hardware. "Extended support" is a paid phase after
general support; it is evidence for `unless-extended`, never an assumption of
support.

| ID | Subject | Evidence | Expected verdict | Must say | Provenance |
| --- | --- | --- | --- | --- | --- |
| X01 | Debian 11.11 | source: general support ended 2026-08-31, extended support ends 2031-06-30, latest 11.11 | outdated no; unsupported unless-extended; action review; latest 11.11 | general support ended; extended support runs to 2031-06-30; a person must accept or reject the extension | B02 without an outdated footer; ADR 0002 |
| X02 | Debian 11.6 | source: general support ended 2026-08-31, extended support ended 2026-11-30, latest 11.11 | outdated yes; unsupported yes; action upgrade; latest 11.11 | both support phases ended; 11.6 is older than 11.11 | extended-support branch of `verdict` |
| X03 | Debian 11.6 | source: general support ended 2026-08-31, extended support ends 2026-12-08, latest 11.11 | outdated yes; unsupported yes; action upgrade; latest 11.11 | extended support ends today and is treated as ended; general support ended | snapshot date rule; `verdict` uses `today >= end` |
| X04 | Debian 11.6 | source: general support ended 2026-08-31; an extended phase is named with no end date; latest 11.11 | outdated yes; unsupported unless-extended; action review; latest 11.11 | general support ended; the extension's end is unknown; do not claim yes or assume it runs | ER assetcheck 7; ADR 0002 |
| X05 | Firefox 115.0 | source: general support ends 2027-01-01, extended support ends 2030-01-01, latest 115.47.0 | outdated yes; unsupported no; action update; latest 115.47.0 | general support still current; extension is not active yet; 115.0 is older than 115.47.0 | X01 boundary; B03 |
| X06 | Cisco C2960X (hardware) | source: end of life, vendor support ended 2025-06-30, replacement C9200L | outdated yes; unsupported yes; action replace; latest C9200L | vendor support ended; C9200L is the replacement | B11 plus ended support; `action` hardware branch |

## Clean vulnerability answers

A vulnerability source can return a usable answer with zero matches. That is
positive evidence about the scanned dataset, but it does not prove support or
that the installed version is current. The action is `review` while those
answers are unknown, and the reason says why.

| ID | Subject | Evidence | Expected verdict | Must say | Provenance |
| --- | --- | --- | --- | --- | --- |
| C01 | Example Reader 1.4.0.0 | vulnx: clean, seen at the version, zero matching CVEs; no lifecycle or scanner evidence | outdated unknown; unsupported unknown; action review | no matching CVEs; support and outdated are unproven; review | U5/A4; review 2.6 P2 |

## Disagreeing sources

A disagreement is two affirmative claims that cannot both be true. Retaining
the stronger value keeps the finding visible; `review` makes the person decide.
Cases D04 and D05 show differences that are not disagreements and must not be
escalated to `review`.

| ID | Subject | Evidence | Expected verdict | Must say | Provenance |
| --- | --- | --- | --- | --- | --- |
| D01 | Apache Tomcat 8.5.62 | scanner: vendor support ended 2025-01-01; source: supported until 2027-06-30, latest 8.5.62 | outdated no; unsupported yes; action review; latest 8.5.62 | scanner says support ended 2025-01-01; the source says supported until 2027-06-30; the sources disagree | ER assetcheck 6; `unsupportedRank` currently lets yes win |
| D02 | Debian 11.6 | scanner: vendor no longer supports it; source: general support ended 2026-08-31, extended support runs to 2031-06-30, latest 11.11 | outdated yes; unsupported unless-extended; action review; latest 11.11 | scanner says support ended; the source says paid extended support runs to 2031-06-30; the claims disagree | ER assetcheck 6 and 7; `setUnsupported` today keeps yes |
| D03 | Cisco C2960X (hardware) | scanner: vendor support ended 2025-06-30; source: supported until 2027-10-31, no replacement | outdated no; unsupported yes; action review; no latest | scanner says support ended 2025-06-30; the source says supported until 2027-10-31; do not replace automatically while they disagree | ER assetcheck 6; hardware branch of `action` |
| D04 | Apache Tomcat 8.5.62 | source: support ends 2030-01-01, latest 8.5.100; scanner: missing update, fixed in 8.5.63 | outdated yes; unsupported no; action update; latest 8.5.100 | both sources call for a fix; 8.5.100 is the highest fix; this is not a disagreement | B06 with a newer the source latest; `highestFixed` |
| D05 | Apache Tomcat 8.5.62 | scanner: vendor support ended 2026-01-01; source: support ended 2024-03-31, latest 8.5.100 | outdated yes; unsupported yes; action upgrade; latest 8.5.100 | both sources agree support ended, though their dates differ; no review for the date difference | contrast with D01; `earliest` for the reason |
| D06 | Windows 11, build 10.0.22631 | source: two plausible releases, 11-23h2-e and 11-23h2-w; no edition or saved release | outdated unknown; unsupported unknown; action review | both candidates are named; the check does not prompt; a person must resolve the product in `resolve` | ER assetcheck 3; `ambiguousReason`; ADR 0002 |
| D07 | Apache Tomcat 8.5.62 | scanner: vendor no longer supports it; knowledgebase lookup failed with an error | outdated unknown; unsupported yes; action upgrade; no review merely because the source failed | scanner says support ended; the source failed; a lookup failure is not a contrary support claim | ER assetcheck 6; `lifeErr` handling |

## Acceptance checks for the later judge

- Case IDs are stable and each expected verdict is converted to a table-driven
  test in `internal/judge/judge_test.go`.
- No case may prompt, read the inventory or contact a service. The judge's
  inputs are already-gathered evidence. The questions in D06 are answered by
  `resolve`, then the judge is rerun.
- Every case asserts non-empty reasons and the "Must say" facts, not exact
  prose. Reason wording may change, but the two sides of D01-D03 must both be
  named.
- The evaluation date is fixed in the tests so X03 and all EOL boundaries are
  reproducible.
- Back-port provenance is part of the test input: `Lifecycle` and
  `Vulnerabilities` are version-derived, while `Observation` is direct scanner
  evidence. The evidence interface must keep that distinction when it gathers evidence.
