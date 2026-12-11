package judge_test

import (
	"strings"
	"testing"
	"time"

	"github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/assetcheck/internal/judge"
)

type testCase struct {
	id              string
	subject         record.Component
	evidence        judge.Evidence
	wantOutdated    string
	wantUnsupported string
	wantAction      string
	wantLatest      string
	checkLatest     bool
	mustSay         []string
}

func software(product, version string) record.Component {
	return record.Component{Kind: record.KindComponent, SchemaVersion: 1, Type: record.ComponentSoftware, Product: product, Version: version}
}

func operatingSystem(product, version, build string) record.Component {
	return record.Component{Kind: record.KindComponent, SchemaVersion: 1, Type: record.ComponentOS, Product: product, Version: version, Build: build}
}

func hardware(model string) record.Component {
	return record.Component{Kind: record.KindComponent, SchemaVersion: 1, Type: record.ComponentHardware, Manufacturer: "Cisco", Model: model}
}

func backported(subject record.Component) record.Component {
	yes := true
	subject.Backported = &yes
	return subject
}

func support(ends, latest string) *judge.Lifecycle {
	return &judge.Lifecycle{SupportEnds: ends, Latest: latest}
}

func extendedSupport(ends, extendedEnds, latest string) *judge.Lifecycle {
	return &judge.Lifecycle{SupportEnds: ends, Extended: true, ExtendedEnds: extendedEnds, Latest: latest}
}

func hardwareSupport(status, ends, replacement string) *judge.Lifecycle {
	return &judge.Lifecycle{SupportEnds: ends, HardwareStatus: status, Replacement: replacement}
}

func unsupported(since string) judge.Observation {
	return judge.Observation{Kind: judge.ClaimUnsupported, Since: since}
}

func missingUpdate(fixed string) judge.Observation {
	return judge.Observation{Kind: judge.ClaimMissingUpdate, FixedVersion: fixed}
}

func vulnerable(fixed string, cves ...string) judge.Observation {
	return judge.Observation{Kind: judge.ClaimVulnerable, FixedVersion: fixed, CVEs: cves}
}

func vulnerabilities(matching int, fixed string) *judge.Vulnerabilities {
	return &judge.Vulnerabilities{Matching: matching, FixedVersion: fixed}
}

func cases() []testCase {
	return []testCase{
		{
			id: "B01", subject: software("Apache Tomcat", "8.5.62"),
			evidence:     judge.Evidence{Lifecycle: support("2024-03-31", "8.5.100")},
			wantOutdated: judge.Yes, wantUnsupported: judge.Yes, wantAction: judge.ActionUpgrade,
			wantLatest: "8.5.100", checkLatest: true,
			mustSay: []string{"support ended 2024-03-31", "8.5.62 is older than 8.5.100"},
		},
		{
			id: "B02", subject: software("Debian", "11.6"),
			evidence:     judge.Evidence{Lifecycle: extendedSupport("2026-08-31", "2031-06-30", "11.11")},
			wantOutdated: judge.Yes, wantUnsupported: judge.UnlessExtended, wantAction: judge.ActionReview,
			wantLatest: "11.11", checkLatest: true,
			mustSay: []string{"general support ended 2026-08-31", "extended support runs to 2031-06-30", "11.6 is older than 11.11"},
		},
		{
			id: "B03", subject: software("Firefox", "115.0"),
			evidence:     judge.Evidence{Lifecycle: support("2027-03-31", "115.47.0")},
			wantOutdated: judge.Yes, wantUnsupported: judge.No, wantAction: judge.ActionUpdate,
			wantLatest: "115.47.0", checkLatest: true,
			mustSay: []string{"supported until 2027-03-31", "115.0 is older than 115.47.0"},
		},
		{
			id: "B04", subject: software("Firefox", "115.47.0"),
			evidence:     judge.Evidence{Lifecycle: support("2027-03-31", "115.47.0")},
			wantOutdated: judge.No, wantUnsupported: judge.No, wantAction: judge.ActionNone,
			wantLatest: "115.47.0", checkLatest: true,
			mustSay: []string{"supported until 2027-03-31", "installed version is latest"},
		},
		{
			id: "B05", subject: operatingSystem("Microsoft Windows", "11", "10.0.22631"),
			evidence:     judge.Evidence{Lifecycle: support("2026-11-10", "10.0.22631")},
			wantOutdated: judge.No, wantUnsupported: judge.Yes, wantAction: judge.ActionUpgrade,
			wantLatest: "10.0.22631", checkLatest: true,
			mustSay: []string{"build is the latest", "support ended 2026-11-10"},
		},
		{
			id: "B06", subject: software("Apache Tomcat", "8.5.62"),
			evidence: judge.Evidence{
				Lifecycle:    support("2030-01-01", "8.5.62"),
				Observations: []judge.Observation{missingUpdate("8.5.63")},
			},
			wantOutdated: judge.No, wantUnsupported: judge.No, wantAction: judge.ActionUpdate,
			wantLatest: "8.5.62", checkLatest: true,
			mustSay: []string{"missing update", "highest fix is 8.5.63", "does not deny a newer fix"},
		},
		{
			id: "B07", subject: software("Apache Tomcat", "8.5.62"),
			evidence:     judge.Evidence{Observations: []judge.Observation{unsupported("")}},
			wantOutdated: judge.Unknown, wantUnsupported: judge.Yes, wantAction: judge.ActionUpgrade,
			wantLatest: "", checkLatest: true,
			mustSay: []string{"scanner says", "vendor support ended", "no lifecycle record does not imply support"},
		},
		{
			id: "B08", subject: software("Example Reader", "1.4.0.0"),
			evidence: judge.Evidence{
				Lifecycle:       support("2030-01-01", "1.4.0.0"),
				Vulnerabilities: vulnerabilities(3, "2.0.0"),
			},
			wantOutdated: judge.No, wantUnsupported: judge.No, wantAction: judge.ActionUpgrade,
			wantLatest: "1.4.0.0", checkLatest: true,
			mustSay: []string{"3 matching CVEs", "fixed version 2.0.0", "upgrade crosses a release cycle"},
		},
		{
			id: "B09", subject: software("Example Reader", "1.4.0.0"),
			evidence: judge.Evidence{
				Lifecycle:       support("2030-01-01", "1.4.0.0"),
				Vulnerabilities: vulnerabilities(1, ""),
			},
			wantOutdated: judge.No, wantUnsupported: judge.No, wantAction: judge.ActionReview,
			wantLatest: "1.4.0.0", checkLatest: true,
			mustSay: []string{"1 matching CVE", "no known fixed version"},
		},
		{
			id: "B10", subject: software("Example Backup Agent", "4.1.0"),
			evidence:     judge.Evidence{},
			wantOutdated: judge.Unknown, wantUnsupported: judge.Unknown, wantAction: judge.ActionReview,
			wantLatest: "", checkLatest: true,
			mustSay: []string{"not enough information to conclude"},
		},
		{
			id: "B11", subject: hardware("C2960X"),
			evidence:     judge.Evidence{Lifecycle: hardwareSupport("end_of_sale", "2027-10-31", "C9200L")},
			wantOutdated: judge.Yes, wantUnsupported: judge.No, wantAction: judge.ActionReview,
			wantLatest: "C9200L", checkLatest: true,
			mustSay: []string{"still supported until 2027-10-31", "vendor names C9200L as replacement"},
		},
		{
			id: "P01", subject: backported(software("OpenSSL", "3.0.11")),
			evidence:     judge.Evidence{Lifecycle: support("2030-01-01", "3.0.13")},
			wantOutdated: judge.Unknown, wantUnsupported: judge.No, wantAction: judge.ActionNone,
			mustSay: []string{"back-ported fixes make the upstream latest inconclusive", "3.0.11 is not shown outdated by that comparison"},
		},
		{
			id: "P02", subject: backported(software("OpenSSL", "3.0.11")),
			evidence: judge.Evidence{
				Lifecycle:       support("2030-01-01", "3.0.13"),
				Vulnerabilities: vulnerabilities(4, "3.0.13"),
			},
			wantOutdated: judge.Unknown, wantUnsupported: judge.No, wantAction: judge.ActionNone,
			mustSay: []string{"3.0.11's version does not show the back-ported fixes", "version-matched CVEs cannot establish an open vulnerability"},
		},
		{
			id: "P03", subject: backported(software("OpenSSL", "3.0.11")),
			evidence: judge.Evidence{
				Lifecycle:    support("2030-01-01", "3.0.13"),
				Observations: []judge.Observation{vulnerable("3.0.12", "CVE-2099-0001")},
			},
			wantOutdated: judge.Unknown, wantUnsupported: judge.No, wantAction: judge.ActionUpdate,
			mustSay: []string{"scanner observed the vulnerable package directly", "back-porting suppresses only version-derived comparisons", "3.0.12 is the fix", "latest is not used to decide"},
		},
		{
			id: "P04", subject: backported(software("OpenSSL", "3.0.11")),
			evidence:     judge.Evidence{Lifecycle: support("2024-03-31", "3.0.13")},
			wantOutdated: judge.Unknown, wantUnsupported: judge.Yes, wantAction: judge.ActionUpgrade,
			mustSay: []string{"support ended 2024-03-31", "back-porting does not delay a support ending"},
		},
		{
			id: "P05", subject: software("OpenSSL", "3.0.11"),
			evidence:     judge.Evidence{Lifecycle: support("2030-01-01", "3.0.13")},
			wantOutdated: judge.Yes, wantUnsupported: judge.No, wantAction: judge.ActionUpdate,
			wantLatest: "3.0.13", checkLatest: true,
			mustSay: []string{"3.0.11 is older than 3.0.13"},
		},
		{
			id: "X01", subject: software("Debian", "11.11"),
			evidence:     judge.Evidence{Lifecycle: extendedSupport("2026-08-31", "2031-06-30", "11.11")},
			wantOutdated: judge.No, wantUnsupported: judge.UnlessExtended, wantAction: judge.ActionReview,
			wantLatest: "11.11", checkLatest: true,
			mustSay: []string{"general support ended", "extended support runs to 2031-06-30", "a person must accept or reject the extension"},
		},
		{
			id: "X02", subject: software("Debian", "11.6"),
			evidence:     judge.Evidence{Lifecycle: extendedSupport("2026-08-31", "2026-11-30", "11.11")},
			wantOutdated: judge.Yes, wantUnsupported: judge.Yes, wantAction: judge.ActionUpgrade,
			wantLatest: "11.11", checkLatest: true,
			mustSay: []string{"both support phases ended", "11.6 is older than 11.11"},
		},
		{
			id: "X03", subject: software("Debian", "11.6"),
			evidence:     judge.Evidence{Lifecycle: extendedSupport("2026-08-31", "2026-12-08", "11.11")},
			wantOutdated: judge.Yes, wantUnsupported: judge.Yes, wantAction: judge.ActionUpgrade,
			wantLatest: "11.11", checkLatest: true,
			mustSay: []string{"extended support ends today and is treated as ended", "general support ended"},
		},
		{
			id: "X04", subject: software("Debian", "11.6"),
			evidence:     judge.Evidence{Lifecycle: extendedSupport("2026-08-31", "", "11.11")},
			wantOutdated: judge.Yes, wantUnsupported: judge.UnlessExtended, wantAction: judge.ActionReview,
			wantLatest: "11.11", checkLatest: true,
			mustSay: []string{"the extension's end is unknown", "do not claim yes or assume it runs"},
		},
		{
			id: "X05", subject: software("Firefox", "115.0"),
			evidence:     judge.Evidence{Lifecycle: extendedSupport("2027-01-01", "2030-01-01", "115.47.0")},
			wantOutdated: judge.Yes, wantUnsupported: judge.No, wantAction: judge.ActionUpdate,
			wantLatest: "115.47.0", checkLatest: true,
			mustSay: []string{"general support is still current", "extension is not active yet", "115.0 is older than 115.47.0"},
		},
		{
			id: "X06", subject: hardware("C2960X"),
			evidence:     judge.Evidence{Lifecycle: hardwareSupport("end_of_life", "2025-06-30", "C9200L")},
			wantOutdated: judge.Yes, wantUnsupported: judge.Yes, wantAction: judge.ActionReplace,
			wantLatest: "C9200L", checkLatest: true,
			mustSay: []string{"vendor support ended 2025-06-30", "C9200L is the replacement"},
		},
		{
			id: "D01", subject: software("Apache Tomcat", "8.5.62"),
			evidence: judge.Evidence{
				Lifecycle:    support("2027-06-30", "8.5.62"),
				Observations: []judge.Observation{unsupported("2025-01-01")},
			},
			wantOutdated: judge.No, wantUnsupported: judge.Yes, wantAction: judge.ActionReview,
			wantLatest: "8.5.62", checkLatest: true,
			mustSay: []string{"scanner says support ended 2025-01-01", "the lifecycle source says supported until 2027-06-30", "the sources disagree"},
		},
		{
			id: "D02", subject: software("Debian", "11.6"),
			evidence: judge.Evidence{
				Lifecycle:    extendedSupport("2026-08-31", "2031-06-30", "11.11"),
				Observations: []judge.Observation{unsupported("")},
			},
			wantOutdated: judge.Yes, wantUnsupported: judge.UnlessExtended, wantAction: judge.ActionReview,
			wantLatest: "11.11", checkLatest: true,
			mustSay: []string{"scanner says support ended", "paid extended support runs to 2031-06-30", "the claims disagree"},
		},
		{
			id: "D03", subject: hardware("C2960X"),
			evidence: judge.Evidence{
				Lifecycle:    hardwareSupport("supported", "2027-10-31", ""),
				Observations: []judge.Observation{unsupported("2025-06-30")},
			},
			wantOutdated: judge.No, wantUnsupported: judge.Yes, wantAction: judge.ActionReview,
			wantLatest: "", checkLatest: true,
			mustSay: []string{"scanner says support ended 2025-06-30", "the lifecycle source says supported until 2027-10-31", "do not replace automatically while they disagree"},
		},
		{
			id: "D04", subject: software("Apache Tomcat", "8.5.62"),
			evidence: judge.Evidence{
				Lifecycle:    support("2030-01-01", "8.5.100"),
				Observations: []judge.Observation{missingUpdate("8.5.63")},
			},
			wantOutdated: judge.Yes, wantUnsupported: judge.No, wantAction: judge.ActionUpdate,
			wantLatest: "8.5.100", checkLatest: true,
			mustSay: []string{"both sources call for a fix", "8.5.100 is the highest fix", "this is not a disagreement"},
		},
		{
			id: "D05", subject: software("Apache Tomcat", "8.5.62"),
			evidence: judge.Evidence{
				Lifecycle:    support("2024-03-31", "8.5.100"),
				Observations: []judge.Observation{unsupported("2026-01-01")},
			},
			wantOutdated: judge.Yes, wantUnsupported: judge.Yes, wantAction: judge.ActionUpgrade,
			wantLatest: "8.5.100", checkLatest: true,
			mustSay: []string{"both sources agree support ended", "dates differ"},
		},
		{
			id: "D06", subject: operatingSystem("Microsoft Windows", "11", "10.0.22631"),
			evidence:     judge.Evidence{Candidates: []string{"windows/11-23h2-e", "windows/11-23h2-w"}},
			wantOutdated: judge.Unknown, wantUnsupported: judge.Unknown, wantAction: judge.ActionReview,
			wantLatest: "", checkLatest: true,
			mustSay: []string{"windows/11-23h2-e", "windows/11-23h2-w", "check does not prompt"},
		},
		{
			id: "C01", subject: software("Example Reader", "1.4.0.0"),
			evidence:     judge.Evidence{Vulnerabilities: vulnerabilities(0, "")},
			wantOutdated: judge.Unknown, wantUnsupported: judge.Unknown, wantAction: judge.ActionReview,
			mustSay: []string{"no matching CVEs", "support and outdated are unproven", "review"},
		},
		{
			id: "D07", subject: software("Apache Tomcat", "8.5.62"),
			evidence: judge.Evidence{
				Observations: []judge.Observation{unsupported("")},
				LookupError:  "the lifecycle source did not answer",
			},
			wantOutdated: judge.Unknown, wantUnsupported: judge.Yes, wantAction: judge.ActionUpgrade,
			wantLatest: "", checkLatest: true,
			mustSay: []string{"scanner says support ended", "the lifecycle source lookup failed", "lookup failure is not a contrary support claim"},
		},
	}
}

func TestEvidenceToVerdictCases(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	for _, test := range cases() {
		t.Run(test.id, func(t *testing.T) {
			got := judge.Judge(test.subject, test.evidence, now)
			if got.Outdated != test.wantOutdated || got.Unsupported != test.wantUnsupported || got.Action != test.wantAction {
				t.Errorf("verdict = outdated %q unsupported %q action %q; want %q %q %q\nreasons: %v",
					got.Outdated, got.Unsupported, got.Action,
					test.wantOutdated, test.wantUnsupported, test.wantAction, got.Reasons)
			}
			if test.checkLatest && got.Latest != test.wantLatest {
				t.Errorf("latest = %q, want %q", got.Latest, test.wantLatest)
			}
			if len(got.Reasons) == 0 {
				t.Error("no reasons were kept")
			}
			reasons := strings.Join(got.Reasons, "\n")
			for _, fact := range test.mustSay {
				if !strings.Contains(reasons, fact) {
					t.Errorf("reasons do not contain %q:\n%s", fact, reasons)
				}
			}
		})
	}
}

func TestJudgeIsDeterministic(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	subject := software("Apache Tomcat", "8.5.62")
	evidence := judge.Evidence{
		Lifecycle:    support("2030-01-01", "8.5.100"),
		Observations: []judge.Observation{missingUpdate("8.5.63")},
	}
	first := judge.Judge(subject, evidence, now)
	second := judge.Judge(subject, evidence, now)
	if first.Action != second.Action || first.Outdated != second.Outdated ||
		first.Unsupported != second.Unsupported || first.Latest != second.Latest ||
		strings.Join(first.Reasons, "\n") != strings.Join(second.Reasons, "\n") {
		t.Fatalf("the same evidence produced different verdicts:\n%+v\n%+v", first, second)
	}
}
