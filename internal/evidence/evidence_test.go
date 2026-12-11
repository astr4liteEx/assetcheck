package evidence_test

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/assetcheck/internal/evidence"
	"github.com/astr4liteEx/assetcheck/internal/judge"
)

var evalTime = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return raw
}

func software(product, version string) record.Component {
	return record.Component{Kind: record.KindComponent, SchemaVersion: 1, Type: record.ComponentSoftware, Product: product, Version: version}
}

func operatingSystem(product, version, build string) record.Component {
	return record.Component{Kind: record.KindComponent, SchemaVersion: 1, Type: record.ComponentOS, Product: product, Version: version, Build: build}
}

func hardware(model string) record.Component {
	return record.Component{Kind: record.KindComponent, SchemaVersion: 1, Type: record.ComponentHardware, Manufacturer: "Example Networks", Model: model}
}

func withCPE(subject record.Component, cpe string) record.Component {
	subject.CPE = cpe
	return subject
}

func backported(subject record.Component) record.Component {
	yes := true
	subject.Backported = &yes
	return subject
}

// kbLookup is a fake kb that returns one fixture and checks the question.
func kbLookup(t *testing.T, name string, want evidence.KBQuery) evidence.KB {
	t.Helper()
	return evidence.KB{Lookup: func(_ context.Context, got evidence.KBQuery) ([]byte, error) {
		t.Helper()
		if got != want {
			t.Errorf("kb query = %#v, want %#v", got, want)
		}
		return fixture(t, name), nil
	}}
}

// vulnxScan is a fake vulnx that returns one fixture and checks the CPEs.
func vulnxScan(t *testing.T, name string, wantCPEs ...string) evidence.Vulnx {
	t.Helper()
	return evidence.Vulnx{Scan: func(_ context.Context, got []string) ([]byte, error) {
		t.Helper()
		if !reflect.DeepEqual(got, wantCPEs) {
			t.Errorf("vulnx CPEs = %v, want %v", got, wantCPEs)
		}
		return fixture(t, name), nil
	}}
}

func observations(t *testing.T) []record.Observation {
	t.Helper()
	var out []record.Observation
	for rec, err := range record.Records(bytes.NewReader(fixture(t, "observations.jsonl"))) {
		if err != nil {
			t.Fatalf("read observation fixture: %v", err)
		}
		if rec.Kind != record.KindObservation {
			t.Fatalf("fixture record kind = %q, want observation", rec.Kind)
		}
		var observation record.Observation
		if err := rec.Decode(&observation, 1); err != nil {
			t.Fatalf("decode observation: %v", err)
		}
		out = append(out, observation)
	}
	return out
}

func observationsFor(all []record.Observation, product string) []record.Observation {
	var out []record.Observation
	for _, observation := range all {
		if observation.Product != nil && observation.Product.Name == product {
			out = append(out, observation)
		}
	}
	return out
}

func verdict(t *testing.T, subject record.Component, result evidence.Result) judge.Verdict {
	t.Helper()
	return judge.Judge(subject, result.Evidence, evalTime)
}

func wantVerdict(t *testing.T, got judge.Verdict, outdated, unsupported, action string) {
	t.Helper()
	if got.Outdated != outdated || got.Unsupported != unsupported || got.Action != action {
		t.Fatalf("verdict = outdated %q unsupported %q action %q; want %q %q %q\nreasons: %v",
			got.Outdated, got.Unsupported, got.Action, outdated, unsupported, action, got.Reasons)
	}
}

func wantReasons(t *testing.T, got judge.Verdict, facts ...string) {
	t.Helper()
	reasons := strings.Join(got.Reasons, "\n")
	for _, fact := range facts {
		if !strings.Contains(reasons, fact) {
			t.Errorf("reasons do not contain %q:\n%s", fact, reasons)
		}
	}
}

func TestNoSourcesMeansUnknown(t *testing.T) {
	subject := software("Example Backup Agent", "4.1.0")
	result := evidence.Collect(context.Background(), evidence.Request{Subject: subject})
	if !reflect.DeepEqual(result, evidence.Result{}) {
		t.Fatalf("result = %#v, want zero", result)
	}
	got := verdict(t, subject, result)
	wantVerdict(t, got, judge.Unknown, judge.Unknown, judge.ActionReview)
	wantReasons(t, got, "not enough information to conclude")
}

func TestScannerReadsSharedObservationRecords(t *testing.T) {
	all := observations(t)
	if len(all) != 5 {
		t.Fatalf("fixture has %d observations, want 5", len(all))
	}
	subject := software("Example Server", "8.5.62")
	result := evidence.Collect(context.Background(), evidence.Request{
		Subject:      subject,
		Observations: observationsFor(all, "Example Server"),
	}, evidence.Scanner{})
	if len(result.Problems) != 0 {
		t.Fatalf("problems = %#v, want none", result.Problems)
	}
	if len(result.Evidence.Observations) != 2 {
		t.Fatalf("observations = %#v, want unsupported and missing-update", result.Evidence.Observations)
	}
	if got := result.Evidence.Observations[0]; got.Kind != judge.ClaimUnsupported || got.Since != "2025-01-01" {
		t.Errorf("first observation = %#v, want unsupported since 2025-01-01", got)
	}
	if got := result.Evidence.Observations[1]; got.Kind != judge.ClaimMissingUpdate || got.FixedVersion != "8.5.63" {
		t.Errorf("second observation = %#v, want missing update fixed in 8.5.63", got)
	}
	got := verdict(t, subject, result)
	wantVerdict(t, got, judge.Unknown, judge.Yes, judge.ActionUpgrade)
	wantReasons(t, got, "scanner says support ended 2025-01-01", "scanner reports 1 missing update; the highest fix is 8.5.63")
}

func TestScannerClassifiesCVEsAndFixedVersions(t *testing.T) {
	all := observations(t)
	subject := software("Example Reader", "1.4.0.0")
	result := evidence.Collect(context.Background(), evidence.Request{
		Subject:      subject,
		Observations: observationsFor(all, "Example Reader"),
	}, evidence.Scanner{})
	if len(result.Evidence.Observations) != 1 {
		t.Fatalf("observations = %#v, want one", result.Evidence.Observations)
	}
	got := result.Evidence.Observations[0]
	if got.Kind != judge.ClaimVulnerable || got.FixedVersion != "1.4.0.1" || !reflect.DeepEqual(got.CVEs, []string{"CVE-2099-0001"}) {
		t.Fatalf("observation = %#v, want direct vulnerable package", got)
	}
}

func TestScannerIgnoresOrdinaryChecksAndUnknownClaims(t *testing.T) {
	all := observations(t)
	var ordinary []record.Observation
	for _, observation := range all {
		if observation.CheckID == "100004" {
			ordinary = append(ordinary, observation)
		}
	}
	result := evidence.Collect(context.Background(), evidence.Request{
		Subject:      software("Example Server", "8.5.62"),
		Observations: ordinary,
	}, evidence.Scanner{})
	if !reflect.DeepEqual(result, evidence.Result{}) {
		t.Fatalf("ordinary check produced evidence: %#v", result)
	}

	rawClaim, err := json.Marshal("advisory")
	if err != nil {
		t.Fatalf("marshal claim: %v", err)
	}
	unknown := record.Observation{
		Kind: record.KindObservation, Scanner: "nessus", CheckID: "100099", Title: "an unknown future claim",
		Target: record.ObservationTarget{Host: "web01.example.test"},
		CVE:    []string{"CVE-2099-0099"},
		Extra:  map[string]jsontext.Value{"claim": rawClaim},
	}
	result = evidence.Collect(context.Background(), evidence.Request{
		Subject:      software("Example Server", "8.5.62"),
		Observations: []record.Observation{unknown},
	}, evidence.Scanner{})
	if !reflect.DeepEqual(result, evidence.Result{}) {
		t.Fatalf("unknown claim produced evidence: %#v", result)
	}
}

func TestScannerWithoutObservationsIsUnknown(t *testing.T) {
	result := evidence.Collect(context.Background(), evidence.Request{Subject: software("Example Server", "8.5.62")}, evidence.Scanner{})
	if !reflect.DeepEqual(result, evidence.Result{}) {
		t.Fatalf("result = %#v, want zero", result)
	}
}

func TestKBSoftwareLifecycle(t *testing.T) {
	subject := software("Example Server", "8.5.62")
	query := evidence.KBQuery{ID: "subject", Type: "software", Product: "Example Server", Version: "8.5.62"}
	result := evidence.Collect(context.Background(), evidence.Request{Subject: subject}, kbLookup(t, "kb-server-eol.json", query))
	if len(result.Problems) != 0 {
		t.Fatalf("problems = %#v", result.Problems)
	}
	if result.Evidence.Lifecycle == nil {
		t.Fatal("no lifecycle evidence")
	}
	lifecycle := result.Evidence.Lifecycle
	if lifecycle.SupportEnds != "2024-03-31" || lifecycle.Latest != "8.5.100" || !lifecycle.EndOfLife {
		t.Fatalf("lifecycle = %#v", lifecycle)
	}
	got := verdict(t, subject, result)
	wantVerdict(t, got, judge.Yes, judge.Yes, judge.ActionUpgrade)
	if got.Latest != "8.5.100" {
		t.Errorf("latest = %q, want 8.5.100", got.Latest)
	}
	wantReasons(t, got, "support ended 2024-03-31", "8.5.62 is older than 8.5.100")
}

func TestKBExtendedSupport(t *testing.T) {
	subject := operatingSystem("Example OS", "11.6", "")
	query := evidence.KBQuery{ID: "subject", Type: "software", Product: "Example OS", Version: "11.6"}
	result := evidence.Collect(context.Background(), evidence.Request{Subject: subject}, kbLookup(t, "kb-extended.json", query))
	got := verdict(t, subject, result)
	wantVerdict(t, got, judge.Yes, judge.UnlessExtended, judge.ActionReview)
	if got.Latest != "11.11" {
		t.Errorf("latest = %q, want 11.11", got.Latest)
	}
	wantReasons(t, got, "general support ended 2026-08-31", "extended support runs to 2031-06-30")

	// A named extension without an end date is not evidence that the
	// extension ended, and it is not evidence that it runs.
	result = evidence.Collect(context.Background(), evidence.Request{Subject: subject}, kbLookup(t, "kb-extended-no-end.json", query))
	if result.Evidence.Lifecycle == nil || !result.Evidence.Lifecycle.Extended || result.Evidence.Lifecycle.ExtendedEnds != "" {
		t.Fatalf("lifecycle = %#v, want a named extension without an end", result.Evidence.Lifecycle)
	}
	got = verdict(t, subject, result)
	wantVerdict(t, got, judge.Yes, judge.UnlessExtended, judge.ActionReview)
	wantReasons(t, got, "the extension's end is unknown")
}

func TestKBHardwareLifecycle(t *testing.T) {
	subject := hardware("Example Switch 2960")
	query := evidence.KBQuery{ID: "subject", Type: "hardware", Model: "Example Switch 2960"}
	result := evidence.Collect(context.Background(), evidence.Request{Subject: subject}, kbLookup(t, "kb-hardware.json", query))
	if result.Evidence.Lifecycle == nil {
		t.Fatal("no lifecycle evidence")
	}
	lifecycle := result.Evidence.Lifecycle
	if lifecycle.SupportEnds != "2027-10-31" || lifecycle.HardwareStatus != "end_of_sale" || lifecycle.Replacement != "Example Switch 9200" {
		t.Fatalf("lifecycle = %#v", lifecycle)
	}
	got := verdict(t, subject, result)
	wantVerdict(t, got, judge.Yes, judge.No, judge.ActionReview)
	if got.Latest != "Example Switch 9200" {
		t.Errorf("latest = %q, want the replacement", got.Latest)
	}
	wantReasons(t, got, "still supported until 2027-10-31", "vendor names Example Switch 9200 as replacement")
}

func TestKBAmbiguousCandidatesDoNotPrompt(t *testing.T) {
	subject := operatingSystem("Example OS", "11", "10.0.22631")
	query := evidence.KBQuery{ID: "subject", Type: "software", Product: "Example OS", Version: "11"}
	result := evidence.Collect(context.Background(), evidence.Request{Subject: subject}, kbLookup(t, "kb-ambiguous.json", query))
	want := []string{"Example OS/11-23h2-e", "Example OS/11-23h2-w"}
	if !reflect.DeepEqual(result.Evidence.Candidates, want) {
		t.Fatalf("candidates = %v, want %v", result.Evidence.Candidates, want)
	}
	got := verdict(t, subject, result)
	wantVerdict(t, got, judge.Unknown, judge.Unknown, judge.ActionReview)
	wantReasons(t, got, "Example OS/11-23h2-e", "Example OS/11-23h2-w", "check does not prompt")
}

func TestKBUnknownAndMissingAreNotNegative(t *testing.T) {
	subject := software("Example Backup Agent", "4.1.0")
	query := evidence.KBQuery{ID: "subject", Type: "software", Product: "Example Backup Agent", Version: "4.1.0"}

	result := evidence.Collect(context.Background(), evidence.Request{Subject: subject}, kbLookup(t, "kb-not-found.json", query))
	if !reflect.DeepEqual(result, evidence.Result{}) {
		t.Fatalf("not-found produced evidence: %#v", result)
	}
	got := verdict(t, subject, result)
	wantVerdict(t, got, judge.Unknown, judge.Unknown, judge.ActionReview)

	result = evidence.Collect(context.Background(), evidence.Request{Subject: subject}, evidence.KB{})
	if !reflect.DeepEqual(result, evidence.Result{}) {
		t.Fatalf("a source that was not asked produced evidence: %#v", result)
	}
}

func TestKBFailuresAreLookupErrorsOnly(t *testing.T) {
	subject := software("Example Server", "8.5.62")
	query := evidence.KBQuery{ID: "subject", Type: "software", Product: "Example Server", Version: "8.5.62"}

	result := evidence.Collect(context.Background(), evidence.Request{Subject: subject}, kbLookup(t, "kb-error.json", query))
	if result.Evidence.LookupError != "kb could not answer" {
		t.Fatalf("lookup error = %q", result.Evidence.LookupError)
	}
	if len(result.Problems) != 0 {
		t.Fatalf("problems = %#v, want none", result.Problems)
	}
	if result.Evidence.Lifecycle != nil {
		t.Fatalf("failed lookup produced lifecycle evidence: %#v", result.Evidence.Lifecycle)
	}

	broken := evidence.KB{Lookup: func(context.Context, evidence.KBQuery) ([]byte, error) {
		return []byte(`{"outcome":"future"}`), nil
	}}
	result = evidence.Collect(context.Background(), evidence.Request{Subject: subject}, broken)
	if !strings.Contains(result.Evidence.LookupError, `unknown outcome "future"`) {
		t.Fatalf("lookup error = %q", result.Evidence.LookupError)
	}
}

func TestVulnxMatchCleanAndNoFix(t *testing.T) {
	subject := withCPE(software("Example Reader", "1.4.0.0"), "cpe:/a:example:reader:1.4.0")
	query := evidence.KBQuery{ID: "subject", Type: "software", CPE: "cpe:/a:example:reader:1.4.0", Version: "1.4.0.0"}
	kb := kbLookup(t, "kb-reader.json", query)

	result := evidence.Collect(context.Background(), evidence.Request{Subject: subject}, kb, vulnxScan(t, "vulnx-match.json", "cpe:/a:example:reader:1.4.0"))
	if result.Evidence.Vulnerabilities == nil || result.Evidence.Vulnerabilities.Matching != 3 || result.Evidence.Vulnerabilities.FixedVersion != "2.0.0" {
		t.Fatalf("vulnerabilities = %#v", result.Evidence.Vulnerabilities)
	}
	got := verdict(t, subject, result)
	wantVerdict(t, got, judge.No, judge.No, judge.ActionUpgrade)
	wantReasons(t, got, "3 matching CVEs", "the product names fixed version 2.0.0", "upgrade crosses a release cycle")

	result = evidence.Collect(context.Background(), evidence.Request{Subject: subject}, kb, vulnxScan(t, "vulnx-clean.json", "cpe:/a:example:reader:1.4.0"))
	if result.Evidence.Vulnerabilities == nil || result.Evidence.Vulnerabilities.Matching != 0 {
		t.Fatalf("clean answer = %#v, want matching 0", result.Evidence.Vulnerabilities)
	}
	got = verdict(t, subject, result)
	wantVerdict(t, got, judge.No, judge.No, judge.ActionNone)

	result = evidence.Collect(context.Background(), evidence.Request{Subject: subject}, kb, vulnxScan(t, "vulnx-no-fix.json", "cpe:/a:example:reader:1.4.0"))
	if result.Evidence.Vulnerabilities == nil || result.Evidence.Vulnerabilities.Matching != 1 || result.Evidence.Vulnerabilities.FixedVersion != "" {
		t.Fatalf("vulnerabilities = %#v", result.Evidence.Vulnerabilities)
	}
	got = verdict(t, subject, result)
	wantVerdict(t, got, judge.No, judge.No, judge.ActionReview)
	wantReasons(t, got, "1 matching CVE", "no known fixed version")
}

// TestVulnxEvidenceKeepsTheSourceSummary keeps the exact answer the source
// gave, so check can carry it into the assessment and assetlist summary has a
// producer for its CVE column instead of hand-written fixtures.
func TestVulnxEvidenceKeepsTheSourceSummary(t *testing.T) {
	subject := withCPE(software("Example Reader", "1.4.0.0"), "cpe:/a:example:reader:1.4.0")
	result := evidence.Collect(context.Background(), evidence.Request{Subject: subject}, vulnxScan(t, "vulnx-match.json", "cpe:/a:example:reader:1.4.0"))
	got := result.Evidence.Vulnerabilities
	if got == nil {
		t.Fatal("no vulnerability evidence")
	}
	if got.Matching != 3 || got.FixedVersion != "2.0.0" || got.Status != "affected" ||
		got.Seen != "version" || got.Undetermined != 1 || got.WorstSeverity != "high" {
		t.Fatalf("vulnerability summary = %#v", got)
	}
	if !reflect.DeepEqual(got.KnownExploited, []string{"CVE-2099-0002"}) {
		t.Fatalf("known exploited = %#v", got.KnownExploited)
	}
	if len(got.Top) != 2 || got.Top[0].ID != "CVE-2099-0001" || got.Top[1].ID != "CVE-2099-0002" ||
		got.Top[1].CVSS != 9.8 || !got.Top[1].KnownExploited || !got.Top[1].PublicExploit {
		t.Fatalf("top CVEs = %#v", got.Top)
	}

	clean := evidence.Collect(context.Background(), evidence.Request{Subject: subject}, vulnxScan(t, "vulnx-clean.json", "cpe:/a:example:reader:1.4.0"))
	if clean.Evidence.Vulnerabilities == nil || clean.Evidence.Vulnerabilities.Status != "clean" ||
		clean.Evidence.Vulnerabilities.Seen != "version" || clean.Evidence.Vulnerabilities.Matching != 0 {
		t.Fatalf("clean summary = %#v", clean.Evidence.Vulnerabilities)
	}
}

func TestVulnxUnknownIsNotClean(t *testing.T) {
	subject := withCPE(software("Example Reader", "1.4.0.0"), "cpe:/a:example:reader:1.4.0")
	result := evidence.Collect(context.Background(), evidence.Request{Subject: subject}, vulnxScan(t, "vulnx-unknown.json", "cpe:/a:example:reader:1.4.0"))
	if result.Evidence.Vulnerabilities != nil {
		t.Fatalf("unknown answer produced vulnerabilities: %#v", result.Evidence.Vulnerabilities)
	}
	got := verdict(t, subject, result)
	wantVerdict(t, got, judge.Unknown, judge.Unknown, judge.ActionReview)
}

func TestVulnxSkipsWhatItCannotScan(t *testing.T) {
	called := false
	source := evidence.Vulnx{Scan: func(context.Context, []string) ([]byte, error) {
		called = true
		return nil, errors.New("should not be called")
	}}
	subjects := []record.Component{
		hardware("Example Switch 2960"),
		software("Example Reader", "1.4.0.0"),
		withCPE(software("Example Reader", ""), "cpe:/a:example:reader"),
	}
	for _, subject := range subjects {
		result := evidence.Collect(context.Background(), evidence.Request{Subject: subject}, source)
		if !reflect.DeepEqual(result, evidence.Result{}) {
			t.Fatalf("%s produced evidence: %#v", subject.Product+subject.Model, result)
		}
	}
	if called {
		t.Fatal("vulnx was called for a subject it cannot scan")
	}
}

func TestVulnxMissingReportIsAProblem(t *testing.T) {
	subject := withCPE(software("Example Reader", "1.4.0.0"), "cpe:/a:example:reader:1.4.0")
	source := evidence.Vulnx{Scan: func(context.Context, []string) ([]byte, error) {
		return []byte(`{"items":[]}`), nil
	}}
	result := evidence.Collect(context.Background(), evidence.Request{Subject: subject}, source)
	if len(result.Problems) != 1 || result.Problems[0].Source != "vulnx" || !strings.Contains(result.Problems[0].Message, "did not report") {
		t.Fatalf("problems = %#v", result.Problems)
	}
	if result.Evidence.Vulnerabilities != nil {
		t.Fatalf("missing report produced vulnerabilities: %#v", result.Evidence.Vulnerabilities)
	}
}

func TestBackPortingSuppressesDerivedButNotDirectEvidence(t *testing.T) {
	subject := withCPE(backported(software("Example Crypto", "3.0.11")), "cpe:/a:example:crypto:3.0.11")
	query := evidence.KBQuery{ID: "subject", Type: "software", CPE: "cpe:/a:example:crypto:3.0.11", Version: "3.0.11"}
	all := observations(t)
	request := evidence.Request{Subject: subject, Observations: observationsFor(all, "Example Crypto")}
	kb := kbLookup(t, "kb-crypto.json", query)
	vulnx := vulnxScan(t, "vulnx-crypto.json", "cpe:/a:example:crypto:3.0.11")

	// Version-matched CVEs and kb's upstream latest are both inconclusive.
	result := evidence.Collect(context.Background(), request, kb, vulnx)
	got := verdict(t, subject, result)
	wantVerdict(t, got, judge.Unknown, judge.No, judge.ActionNone)
	wantReasons(t, got, "version-matched CVEs cannot establish an open vulnerability", "upstream latest inconclusive")

	// The scanner observed the vulnerable package itself.
	result = evidence.Collect(context.Background(), request, evidence.Scanner{}, kb, vulnx)
	got = verdict(t, subject, result)
	wantVerdict(t, got, judge.Unknown, judge.No, judge.ActionUpdate)
	wantReasons(t, got, "scanner observed the vulnerable package directly", "3.0.12 is the fix")
}

func TestSourcesDisagreeAndReview(t *testing.T) {
	subject := software("Example Server", "8.5.62")
	query := evidence.KBQuery{ID: "subject", Type: "software", Product: "Example Server", Version: "8.5.62"}
	all := observations(t)
	request := evidence.Request{Subject: subject, Observations: observationsFor(all, "Example Server")}
	result := evidence.Collect(context.Background(), request, kbLookup(t, "kb-server-supported.json", query), evidence.Scanner{})
	got := verdict(t, subject, result)
	wantVerdict(t, got, judge.No, judge.Yes, judge.ActionReview)
	wantReasons(t, got, "scanner says support ended 2025-01-01", "the lifecycle source says supported until 2027-06-30", "the sources disagree")
}

func TestKBLookupFailureIsNotAContraryClaim(t *testing.T) {
	subject := software("Example Server", "8.5.62")
	all := observations(t)
	failed := evidence.KB{Lookup: func(context.Context, evidence.KBQuery) ([]byte, error) {
		return nil, errors.New("kb did not answer")
	}}
	result := evidence.Collect(context.Background(), evidence.Request{
		Subject:      subject,
		Observations: observationsFor(all, "Example Server"),
	}, failed, evidence.Scanner{})
	if result.Evidence.LookupError != "kb did not answer" {
		t.Fatalf("lookup error = %q", result.Evidence.LookupError)
	}
	if len(result.Problems) != 0 {
		t.Fatalf("problems = %#v, want none", result.Problems)
	}
	got := verdict(t, subject, result)
	wantVerdict(t, got, judge.Unknown, judge.Yes, judge.ActionUpgrade)
	wantReasons(t, got, "the lifecycle source lookup failed: kb did not answer", "lookup failure is not a contrary support claim")
}

func TestScannerCombinesWithNewerKBLatest(t *testing.T) {
	subject := software("Example Server", "8.5.62")
	observation := record.Observation{
		Kind: record.KindObservation, Scanner: "nessus", CheckID: "100003", Title: "Example Server missing update",
		Target:  record.ObservationTarget{Host: "web01.example.test"},
		Product: &record.ObservationProduct{Name: "Example Server", Version: "8.5.62", FixedVersion: "8.5.63"},
	}
	query := evidence.KBQuery{ID: "subject", Type: "software", Product: "Example Server", Version: "8.5.62"}
	result := evidence.Collect(context.Background(), evidence.Request{
		Subject:      subject,
		Observations: []record.Observation{observation},
	}, evidence.Scanner{}, kbLookup(t, "kb-supported-newer.json", query))
	got := verdict(t, subject, result)
	wantVerdict(t, got, judge.Yes, judge.No, judge.ActionUpdate)
	if got.Latest != "8.5.100" {
		t.Errorf("latest = %q, want 8.5.100", got.Latest)
	}
	wantReasons(t, got, "both sources call for a fix", "8.5.100 is the highest fix", "this is not a disagreement")
}

func TestAdaptersAreDeterministic(t *testing.T) {
	subject := withCPE(software("Example Reader", "1.4.0.0"), "cpe:/a:example:reader:1.4.0")
	request := evidence.Request{
		Subject:      subject,
		Observations: observationsFor(observations(t), "Example Reader"),
	}
	query := evidence.KBQuery{ID: "subject", Type: "software", CPE: "cpe:/a:example:reader:1.4.0", Version: "1.4.0.0"}
	sources := []evidence.Source{
		evidence.Scanner{},
		kbLookup(t, "kb-reader.json", query),
		vulnxScan(t, "vulnx-match.json", "cpe:/a:example:reader:1.4.0"),
	}
	first := evidence.Collect(context.Background(), request, sources...)
	second := evidence.Collect(context.Background(), request, sources...)
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("adapters are not deterministic:\n%#v\n%#v", first, second)
	}
}

type fakeSource struct {
	name     string
	evidence judge.Evidence
	err      error
}

func (fake fakeSource) Name() string { return fake.name }

func (fake fakeSource) Gather(context.Context, evidence.Request) (judge.Evidence, error) {
	return fake.evidence, fake.err
}

func TestCollectMergesDeterministicallyAndReportsFailures(t *testing.T) {
	subject := software("Example Server", "8.5.62")
	first := fakeSource{name: "one", evidence: judge.Evidence{
		Observations: []judge.Observation{{Kind: judge.ClaimMissingUpdate, FixedVersion: "8.5.63"}},
		Candidates:   []string{"b", "a", "a"},
	}}
	second := fakeSource{name: "two", evidence: judge.Evidence{
		Lifecycle: &judge.Lifecycle{SupportEnds: "2030-01-01", Latest: "8.5.100"},
	}}
	third := fakeSource{name: "three", evidence: judge.Evidence{
		Lifecycle: &judge.Lifecycle{SupportEnds: "2040-01-01"},
	}}
	failed := fakeSource{name: "four", err: errors.New("timed out")}

	result := evidence.Collect(context.Background(), evidence.Request{Subject: subject}, first, second, third, failed)
	if !reflect.DeepEqual(result.Evidence.Candidates, []string{"a", "b"}) {
		t.Fatalf("candidates = %v, want sorted and unique", result.Evidence.Candidates)
	}
	if result.Evidence.Lifecycle == nil || result.Evidence.Lifecycle.SupportEnds != "2030-01-01" {
		t.Fatalf("lifecycle = %#v, want the first answer", result.Evidence.Lifecycle)
	}
	if len(result.Problems) != 2 {
		t.Fatalf("problems = %#v, want duplicate lifecycle and failure", result.Problems)
	}

	again := evidence.Collect(context.Background(), evidence.Request{Subject: subject}, first, second, third, failed)
	if !reflect.DeepEqual(result, again) {
		t.Fatalf("collect is not deterministic:\n%#v\n%#v", result, again)
	}
}

func TestQueryForIDKeepsSavedAnswers(t *testing.T) {
	subject := withCPE(software("Example OS", "11"), "cpe:/o:example:os:11")
	subject.ProductID = "example-os"
	subject.Edition = "Enterprise"
	subject.Release = "11-23h2-e"
	query := evidence.QueryForID(subject, "q7")
	if query.ID != "q7" || query.Product != "example-os" || query.Version != "11-23h2-e" || query.CPE != "" {
		t.Fatalf("query = %#v", query)
	}

	hardware := hardware("Example Switch 2960")
	hardware.ProductID = "HW-2960"
	query = evidence.QueryForID(hardware, "q8")
	if query.Type != "hardware" || query.Model != "HW-2960" || query.ID != "q8" {
		t.Fatalf("hardware query = %#v", query)
	}
}

func TestQueryForSendsOneIdentifier(t *testing.T) {
	for _, tc := range []struct {
		name    string
		subject record.Component
		product string
		cpe     string
	}{
		{"scanner CPE wins over its product name", withCPE(software("Example Reader", "1.4.0"), "cpe:/a:example:reader:1.4.0"), "", "cpe:/a:example:reader:1.4.0"},
		{"product name alone is an alias question", software("Example Reader Suite", "1.4.0"), "Example Reader Suite", ""},
		{"saved product ID wins over both", func() record.Component {
			c := withCPE(software("Example Reader", "1.4.0"), "cpe:/a:example:reader:1.4.0")
			c.ProductID = "example-reader"
			return c
		}(), "example-reader", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			query := evidence.QueryFor(tc.subject)
			if query.Product != tc.product || query.CPE != tc.cpe || query.Version != tc.subject.Version {
				t.Fatalf("query = %#v, want product %q and CPE %q", query, tc.product, tc.cpe)
			}
		})
	}
}

func TestKBCandidateChoices(t *testing.T) {
	choices, err := evidence.ParseCandidates(fixture(t, "kb-ambiguous.json"))
	if err != nil {
		t.Fatalf("ParseCandidates: %v", err)
	}
	if len(choices) != 2 {
		t.Fatalf("choices = %#v", choices)
	}
	if choices[0].ProductID != "example-os" || choices[0].Release != "11-23h2-w" {
		t.Errorf("first choice = %#v", choices[0])
	}
	if choices[0].Display() != "example-os/11-23h2-w" {
		t.Errorf("display = %q", choices[0].Display())
	}
	if choices, err := evidence.ParseCandidates(fixture(t, "kb-supported.json")); err != nil || len(choices) != 0 {
		t.Fatalf("matched answer produced choices %#v, %v", choices, err)
	}
	if _, err := evidence.ParseCandidates([]byte(`{`)); err == nil {
		t.Fatal("unreadable answer was accepted")
	}
}

func TestKBQueryOverrideKeepsTheID(t *testing.T) {
	subject := software("Example Server", "8.5.62")
	kb := evidence.KB{
		Query: func(record.Component) evidence.KBQuery {
			return evidence.QueryForID(subject, "batch-1")
		},
		Lookup: func(_ context.Context, got evidence.KBQuery) ([]byte, error) {
			if got.ID != "batch-1" {
				t.Errorf("query ID = %q, want batch-1", got.ID)
			}
			return fixture(t, "kb-supported.json"), nil
		},
	}
	if _, err := kb.Gather(context.Background(), evidence.Request{Subject: subject}); err != nil {
		t.Fatalf("Gather: %v", err)
	}
}
