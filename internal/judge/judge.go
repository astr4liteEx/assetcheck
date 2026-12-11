// Package judge turns gathered evidence into one verdict. It is pure: it reads
// no inventory, asks no questions and contacts no service. Step 7.2 gathers the
// evidence; step 7.3 adds the resolve and check commands.
package judge

import (
	"fmt"
	"strings"
	"time"

	"github.com/astr4liteEx/chainkit/record"
)

// Answers to "is it outdated?" and "is it unsupported?".
const (
	Yes            = "yes"
	No             = "no"
	Unknown        = "unknown"
	UnlessExtended = "unless-extended"
)

// Actions a person can take, from the strongest finding.
const (
	ActionReplace = "replace"
	ActionUpgrade = "upgrade"
	ActionUpdate  = "update"
	ActionReview  = "review"
	ActionNone    = "none"
)

// Observation kinds a scanner can report directly about a component.
const (
	ClaimUnsupported   = "unsupported"
	ClaimMissingUpdate = "missing-update"
	ClaimVulnerable    = "vulnerable"
)

// Evidence is everything already gathered about one component. A nil source
// means that source was not asked, not that it found nothing wrong.
type Evidence struct {
	Lifecycle       *Lifecycle
	Observations    []Observation
	Vulnerabilities *Vulnerabilities
	LookupError     string
	Candidates      []string
	// Notes are source status reasons that explain why no lifecycle evidence
	// is available: stale, offline, not covered or unavailable. They are
	// reasons, not findings.
	Notes []string
}

// Lifecycle is the support and release evidence a lifecycle source returned.
// For hardware, SupportEnds is vendor support and Latest is not used;
// Replacement is the successor the vendor names. Phase and ExtendedPhase are
// the source's own names for the general and extended support phases, when it
// names them; they are evidence, not a verdict.
type Lifecycle struct {
	Phase          string
	SupportEnds    string
	Extended       bool
	ExtendedPhase  string
	ExtendedEnds   string
	Latest         string
	HardwareStatus string
	Replacement    string
	EndOfLife      bool
}

// Observation is one scanner claim about the component. Since is the date the
// scanner gives for an ended support claim.
type Observation struct {
	Kind         string
	FixedVersion string
	CVEs         []string
	Since        string
}

// Vulnerabilities is a version-derived match from the vulnerability source.
// It is inconclusive for a component with back-ported fixes. The source
// summary members are kept so the assessment can carry the answer it was
// judged on, not only the count.
type Vulnerabilities struct {
	Matching       int
	FixedVersion   string
	Status         string
	Seen           string
	Undetermined   int
	WorstSeverity  string
	KnownExploited []string
	Top            []CVE
	Error          string
}

// CVE is one vulnerability the source named.
type CVE struct {
	ID             string
	Name           string
	Severity       string
	CVSS           float64
	KnownExploited bool
	PublicExploit  bool
}

// Verdict is one assessment's conclusion. Reasons name the facts that led to
// it; they do not depend on the exact wording of the sources.
type Verdict struct {
	Outdated    string
	Unsupported string
	Action      string
	Latest      string
	Reasons     []string
}

// Judge decides one component at one date. The same evidence and date always
// produce the same verdict.
func Judge(subject record.Component, evidence Evidence, now time.Time) Verdict {
	today := now.UTC().Format(time.DateOnly)
	verdict := Verdict{Outdated: Unknown, Unsupported: Unknown}
	var reasons []string
	add := func(format string, args ...any) {
		reasons = append(reasons, fmt.Sprintf(format, args...))
	}

	if len(evidence.Candidates) > 0 {
		verdict.Action = ActionReview
		add("the lifecycle source found %s (%s); the check does not prompt; a person must resolve the product with resolve",
			count(len(evidence.Candidates), "possible match", "possible matches"), strings.Join(evidence.Candidates, ", "))
		verdict.Reasons = reasons
		return verdict
	}

	hardware := subject.Type == record.ComponentHardware
	installed := subject.Version
	if subject.Build != "" {
		installed = subject.Build
	}
	backported := subject.Backported != nil && *subject.Backported

	var scannerSupport bool
	var scannerDate string
	missingCount := 0
	missingFixed := ""
	vulnerableCount := 0
	vulnerableFixed := ""
	for _, observation := range evidence.Observations {
		switch observation.Kind {
		case ClaimUnsupported:
			scannerSupport = true
			if observation.Since != "" && (scannerDate == "" || observation.Since < scannerDate) {
				scannerDate = observation.Since
			}
		case ClaimMissingUpdate:
			missingCount++
			if observation.FixedVersion != "" {
				missingFixed = highestVersion(missingFixed, observation.FixedVersion)
			}
		case ClaimVulnerable:
			n := len(observation.CVEs)
			if n == 0 {
				n = 1
			}
			vulnerableCount += n
			if observation.FixedVersion != "" {
				vulnerableFixed = highestVersion(vulnerableFixed, observation.FixedVersion)
			}
		}
	}

	if scannerSupport {
		if scannerDate == "" {
			add("scanner says support ended; vendor support ended")
		} else {
			add("scanner says support ended %s; vendor support ended %s", scannerDate, scannerDate)
		}
	}
	if missingCount > 0 {
		why := fmt.Sprintf("scanner reports %s", count(missingCount, "missing update", "missing updates"))
		if missingFixed != "" {
			why += "; the highest fix is " + missingFixed
		}
		add("%s", why)
	}
	if vulnerableCount > 0 {
		why := fmt.Sprintf("scanner observed the vulnerable package directly (%s)", count(vulnerableCount, "CVE", "CVEs"))
		if vulnerableFixed != "" {
			why += "; " + vulnerableFixed + " is the fix"
		}
		if backported {
			why += "; back-porting suppresses only version-derived comparisons; the upstream latest is not used to decide"
		}
		add("%s", why)
	}
	if evidence.LookupError != "" {
		add("the lifecycle source lookup failed: %s", evidence.LookupError)
	}
	for _, note := range evidence.Notes {
		add("%s", note)
	}

	lifeAnswer := ""
	lifeReason := ""
	if evidence.Lifecycle != nil {
		lifecycle := evidence.Lifecycle
		if hardware {
			verdict.Latest = lifecycle.Replacement
			lifeAnswer, lifeReason = hardwareSupport(lifecycle, today)
			if lifeReason != "" {
				add("%s", lifeReason)
			}
			if lifecycle.Replacement != "" {
				add("the vendor names %s as replacement; %s is the replacement", lifecycle.Replacement, lifecycle.Replacement)
				if lifecycle.HardwareStatus == "end_of_sale" || lifecycle.HardwareStatus == "end_of_life" || lifeAnswer == Yes {
					verdict.Outdated = Yes
				} else {
					verdict.Outdated = No
				}
			} else if lifeAnswer == No {
				verdict.Outdated = No
			}
		} else {
			verdict.Latest = lifecycle.Latest
			lifeAnswer, lifeReason = softwareSupport(lifecycle, today)
			if lifeReason != "" {
				add("%s", lifeReason)
			}
			if verdict.Latest != "" {
				switch {
				case backported:
					add("back-ported fixes make the upstream latest inconclusive; %s is not shown outdated by that comparison with %s",
						installed, verdict.Latest)
				case installed == "":
					add("there is no installed version to compare with %s", verdict.Latest)
				default:
					order, ok := compareVersions(installed, verdict.Latest)
					switch {
					case !ok:
						add("the source's latest is %s, which %s cannot be compared with", verdict.Latest, installed)
					case order < 0:
						verdict.Outdated = Yes
						add("%s is older than %s", installed, verdict.Latest)
					default:
						verdict.Outdated = No
						if order > 0 {
							add("%s is newer than the source's latest %s", installed, verdict.Latest)
						} else if subject.Build != "" {
							add("build is the latest (%s)", installed)
						} else {
							add("installed version is latest (%s)", installed)
						}
					}
				}
			}
		}
	}

	disagreement := false
	switch {
	case scannerSupport && lifeAnswer == No:
		verdict.Unsupported = Yes
		disagreement = true
		add("the sources disagree: scanner says support ended; %s", lifeReason)
		if hardware {
			add("do not replace automatically while they disagree")
		}
	case scannerSupport && lifeAnswer == UnlessExtended:
		verdict.Unsupported = UnlessExtended
		disagreement = true
		add("the claims disagree: scanner says support ended; %s", lifeReason)
	case scannerSupport && lifeAnswer == Yes:
		verdict.Unsupported = Yes
		add("both sources agree support ended, though their dates differ")
	case scannerSupport:
		verdict.Unsupported = Yes
		if evidence.Lifecycle == nil && evidence.LookupError == "" {
			add("no lifecycle record does not imply support")
		}
		if evidence.LookupError != "" {
			add("a lookup failure is not a contrary support claim; no review is needed for it")
		}
	case lifeAnswer != "":
		verdict.Unsupported = lifeAnswer
	}

	if backported && verdict.Unsupported == Yes {
		add("back-porting does not delay a support ending")
	}
	if verdict.Unsupported == UnlessExtended {
		add("a person must accept or reject the extension")
	}

	vulnerabilityCount := 0
	vulnerabilityFixed := ""
	if evidence.Vulnerabilities != nil && evidence.Vulnerabilities.Matching > 0 {
		if backported {
			add("back-ported fixes: %s's version does not show the back-ported fixes; version-matched CVEs cannot establish an open vulnerability", installed)
		} else {
			vulnerabilityCount = evidence.Vulnerabilities.Matching
			vulnerabilityFixed = evidence.Vulnerabilities.FixedVersion
			add("%s", count(vulnerabilityCount, "matching CVE", "matching CVEs"))
			if vulnerabilityFixed != "" {
				add("the product names fixed version %s", vulnerabilityFixed)
			} else {
				add("no known fixed version")
			}
		}
	}

	vulnerabilityClean := evidence.Vulnerabilities != nil && evidence.Vulnerabilities.Matching == 0
	if vulnerabilityClean {
		target := installed
		if target == "" {
			target = "the installed version"
		}
		add("the vulnerability source reports no matching CVEs for %s; support and outdated are unproven, so a person must review", target)
	}

	if missingCount > 0 && evidence.Lifecycle != nil && evidence.Lifecycle.Latest != "" {
		add("the lifecycle source's latest %s does not deny a newer fix", evidence.Lifecycle.Latest)
	}

	fixed := highestVersion(highestVersion(missingFixed, vulnerableFixed), vulnerabilityFixed)
	if verdict.Outdated == Yes && verdict.Latest != "" && !hardware {
		fixed = highestVersion(fixed, verdict.Latest)
	}
	if missingCount > 0 && verdict.Outdated == Yes && verdict.Latest != "" {
		add("both sources call for a fix; %s is the highest fix; this is not a disagreement", fixed)
	}
	hasFix := missingCount > 0 || vulnerableFixed != "" || vulnerabilityFixed != "" ||
		verdict.Outdated == Yes && verdict.Latest != ""

	noEvidence := evidence.Lifecycle == nil && len(evidence.Observations) == 0 && evidence.Vulnerabilities == nil
	if noEvidence {
		add("there is not enough information to conclude")
	}

	suppressedLatest := backported && evidence.Lifecycle != nil && evidence.Lifecycle.Latest != ""
	action := ActionNone
	switch {
	case disagreement:
		action = ActionReview
	case verdict.Unsupported == Yes:
		if hardware {
			action = ActionReplace
		} else {
			action = ActionUpgrade
		}
	case verdict.Unsupported == UnlessExtended:
		action = ActionReview
	case verdict.Outdated == Yes && verdict.Latest != "":
		if hardware {
			action = ActionReview
		} else {
			action = ActionUpdate
		}
	case hasFix && fixed != "":
		if sameCycle(installed, fixed) {
			action = ActionUpdate
		} else {
			action = ActionUpgrade
		}
	case hasFix:
		action = ActionUpdate
	case vulnerableCount > 0 || vulnerabilityCount > 0:
		action = ActionReview
	case vulnerabilityClean && verdict.Outdated == Unknown && verdict.Unsupported == Unknown:
		action = ActionReview
	case noEvidence:
		action = ActionReview
	case verdict.Outdated == Unknown && verdict.Latest != "" && !hardware && !suppressedLatest:
		action = ActionReview
	}
	if action == ActionUpgrade && fixed != "" && !sameCycle(installed, fixed) &&
		(vulnerableCount > 0 || vulnerabilityCount > 0) {
		add("the upgrade crosses a release cycle")
	}

	if len(reasons) == 0 {
		// The record contract requires at least one reason. Keep a future
		// evidence branch from emitting an empty, unexplained assessment.
		add("there is not enough information to conclude")
	}
	verdict.Action = action
	verdict.Reasons = reasons
	return verdict
}

func softwareSupport(lifecycle *Lifecycle, today string) (string, string) {
	if lifecycle.SupportEnds == "" {
		if lifecycle.EndOfLife {
			return Yes, "the lifecycle source says the product is end of life"
		}
		return "", ""
	}
	ended, ok := endedBy(today, lifecycle.SupportEnds)
	if !ok {
		return "", fmt.Sprintf("the lifecycle source's support end %s cannot be read", lifecycle.SupportEnds)
	}
	if !ended {
		if lifecycle.Extended {
			return No, fmt.Sprintf("the lifecycle source says general support is still current until %s; the extension is not active yet", lifecycle.SupportEnds)
		}
		return No, "the lifecycle source says supported until " + lifecycle.SupportEnds
	}
	if !lifecycle.Extended {
		return Yes, "the lifecycle source says support ended " + lifecycle.SupportEnds
	}
	if lifecycle.ExtendedEnds == "" {
		return UnlessExtended, fmt.Sprintf("the lifecycle source says general support ended %s; the extension's end is unknown; do not claim yes or assume it runs", lifecycle.SupportEnds)
	}
	extensionEnded, ok := endedBy(today, lifecycle.ExtendedEnds)
	if !ok {
		return UnlessExtended, fmt.Sprintf("the lifecycle source says general support ended %s; the extension's end cannot be read; do not claim yes or assume it runs", lifecycle.SupportEnds)
	}
	if extensionEnded {
		if lifecycle.ExtendedEnds == today {
			return Yes, fmt.Sprintf("the lifecycle source says general support ended %s; extended support ends today and is treated as ended; both support phases ended", lifecycle.SupportEnds)
		}
		return Yes, fmt.Sprintf("the lifecycle source says general support ended %s; extended support ended %s; both support phases ended", lifecycle.SupportEnds, lifecycle.ExtendedEnds)
	}
	return UnlessExtended, fmt.Sprintf("the lifecycle source says general support ended %s; paid extended support runs to %s; a person must accept or reject the extension", lifecycle.SupportEnds, lifecycle.ExtendedEnds)
}

func hardwareSupport(lifecycle *Lifecycle, today string) (string, string) {
	if lifecycle.SupportEnds != "" {
		ended, ok := endedBy(today, lifecycle.SupportEnds)
		if !ok {
			return "", fmt.Sprintf("the lifecycle source's vendor support end %s cannot be read", lifecycle.SupportEnds)
		}
		if ended {
			return Yes, "the lifecycle source says vendor support ended " + lifecycle.SupportEnds
		}
		return No, fmt.Sprintf("the lifecycle source says supported until %s; still supported until %s", lifecycle.SupportEnds, lifecycle.SupportEnds)
	}
	switch lifecycle.HardwareStatus {
	case "end_of_life":
		return Yes, "the lifecycle source says the vendor lists it as end of life"
	case "supported", "announced":
		return No, "the lifecycle source says supported; the vendor still supports it"
	}
	if lifecycle.EndOfLife {
		return Yes, "the lifecycle source says the vendor lists it as end of life"
	}
	return "", ""
}

func endedBy(today, end string) (bool, bool) {
	parsed, err := time.Parse(time.DateOnly, end)
	if err != nil {
		return false, false
	}
	now, err := time.Parse(time.DateOnly, today)
	if err != nil {
		return false, false
	}
	return !now.Before(parsed), true
}

func count(n int, singular, plural string) string {
	if n == 1 {
		return "1 " + singular
	}
	return fmt.Sprintf("%d %s", n, plural)
}
