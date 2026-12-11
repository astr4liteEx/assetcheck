package app_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/astr4liteEx/assetcheck/internal/app"
	"github.com/astr4liteEx/assetcheck/internal/command"
)

var fixedNow = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

const serverComponent = `{"kind":"component","schema_version":1,"type":"software","product":"Example Server","version":"8.5.62","hostname":"web01.example.test"}`
const serverObservation = `{"kind":"observation","schema_version":1,"scanner":"nessus","check_id":"100003","title":"Example Server missing update","target":{"host":"web01.example.test"},"product":{"name":"Example Server","version":"8.5.62","fixed_version":"8.5.63"}}`
const upstreamProblem = `{"kind":"problem","schema_version":1,"line":9,"rule":"upstream","level":"error","message":"earlier failed","command":"scanparse"}`

func runCheck(t *testing.T, input string, opts app.CheckOptions) (string, string, int) {
	t.Helper()
	opts.Now = fixedNow
	var stdout, stderr bytes.Buffer
	code := app.Check(context.Background(), strings.NewReader(input), &stdout, &stderr, opts)
	return stdout.String(), stderr.String(), code
}

func output(t *testing.T, text string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		if line == "" {
			continue
		}
		var object map[string]any
		if err := json.Unmarshal([]byte(line), &object); err != nil {
			t.Fatalf("output line is not JSON: %v: %s", err, line)
		}
		out = append(out, object)
	}
	return out
}

func fakeSources(t *testing.T, answer func(id string) string, seen *[]string) *command.Sources {
	t.Helper()
	return &command.Sources{Command: "fake-sources", Run: func(_ context.Context, _ string, _ []string, stdin []byte) ([]byte, []byte, int, error) {
		var out strings.Builder
		for _, line := range strings.Split(strings.TrimSpace(string(stdin)), "\n") {
			var query struct {
				ID       string `json:"id"`
				Identity struct {
					Product   string `json:"product"`
					Version   string `json:"version"`
					Model     string `json:"model"`
					CPE       string `json:"cpe"`
					ProductID string `json:"product_id"`
					Release   string `json:"release"`
				} `json:"identity"`
				SubjectID string `json:"x-subject_id"`
			}
			if err := json.Unmarshal([]byte(line), &query); err != nil {
				t.Fatalf("query is not readable: %v: %s", err, line)
			}
			if seen != nil {
				*seen = append(*seen, fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s", query.ID, query.Identity.Product, query.Identity.Version, query.Identity.Model, query.Identity.CPE, query.Identity.ProductID, query.SubjectID))
			}
			if text := answer(query.ID); text != "" {
				out.WriteString(text)
				out.WriteByte('\n')
			}
		}
		return []byte(out.String()), nil, 0, nil
	}}
}

func matchedSources(id string) string {
	return fmt.Sprintf(`{"kind":"sources-answer","schema_version":1,"id":%q,"status":"matched","checked_at":"2026-12-08T12:00:00Z","facts":[{"kind":"sources-fact","schema_version":1,"id":"fact-1","subject_id":"sub-test","predicate":"eol_date","value":"2030-01-01","unit":"date","as_of":"2026-12-01","status":"current"},{"kind":"sources-fact","schema_version":1,"id":"fact-2","subject_id":"sub-test","predicate":"support_status","value":"supported","unit":"status","as_of":"2026-12-01","status":"current"}]}`, id)
}

func ambiguousSources(id string) string {
	return fmt.Sprintf(`{"kind":"sources-answer","schema_version":1,"id":%q,"status":"ambiguous","checked_at":"2026-12-08T12:00:00Z","reason":"more than one source entity is tied","candidates":[{"entity_id":"sent-os-w","name":"Example OS","release":"11-23h2-w","product_id":"example-os"},{"entity_id":"sent-os-e","name":"Example OS","release":"11-23h2-e","product_id":"example-os"}]}`, id)
}

func TestCheckNeverPromptsAndPassesUpstreamProblems(t *testing.T) {
	stdout, stderr, code := runCheck(t, serverComponent+"\n"+serverObservation+"\n"+upstreamProblem+"\n", app.CheckOptions{})
	if code != 0 {
		t.Fatalf("exit = %d, want 0\nstderr: %s", code, stderr)
	}
	if stderr != "" {
		t.Errorf("check wrote to stderr: %s", stderr)
	}
	lines := output(t, stdout)
	if len(lines) != 2 || lines[0]["kind"] != "assetcycle-assessment" || lines[1]["kind"] != "problem" {
		t.Fatalf("output = %#v", lines)
	}
	if lines[1]["message"] != "earlier failed" || lines[1]["command"] != "scanparse" {
		t.Errorf("upstream problem changed: %#v", lines[1])
	}
	assessment := lines[0]
	if assessment["outdated"] != "unknown" || assessment["unsupported"] != "unknown" || assessment["action"] != "update" {
		t.Errorf("verdict = %#v", assessment)
	}
	reasons := fmt.Sprint(assessment["reasons"])
	if !strings.Contains(reasons, "missing update") || !strings.Contains(reasons, "8.5.63") {
		t.Errorf("reasons = %s", reasons)
	}
	if assessment["assessed_at"] != "2026-12-08T12:00:00Z" {
		t.Errorf("assessed_at = %v", assessment["assessed_at"])
	}
}

func TestCheckAmbiguousIsReviewAndDoesNotBlock(t *testing.T) {
	input := `{"kind":"component","schema_version":1,"type":"software","product":"Example OS","version":"11"}`
	stdout, _, code := runCheck(t, input, app.CheckOptions{Sources: fakeSources(t, ambiguousSources, nil)})
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	lines := output(t, stdout)
	if len(lines) != 1 || lines[0]["action"] != "review" {
		t.Fatalf("output = %#v", lines)
	}
	reasons := fmt.Sprint(lines[0]["reasons"])
	if !strings.Contains(reasons, "does not prompt") || !strings.Contains(reasons, "resolve") {
		t.Errorf("reasons = %s", reasons)
	}
}

func TestCheckBatchesUniqueIDsAndUsesSavedAnswers(t *testing.T) {
	var seen []string
	input := `{"kind":"component","schema_version":1,"type":"software","product":"Example OS","version":"11","product_id":"example-os","release":"11-23h2-e"}` + "\n" +
		serverComponent
	opts := app.CheckOptions{Sources: fakeSources(t, matchedSources, &seen)}
	if _, _, code := runCheck(t, input, opts); code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if len(seen) != 2 {
		t.Fatalf("queries = %#v, want two", seen)
	}
	if !strings.HasPrefix(seen[0], "q001||11-23h2-e|||example-os|") {
		t.Errorf("first query = %s, want saved product and release", seen[0])
	}
	if !strings.HasPrefix(seen[1], "q002|Example Server|8.5.62|||") {
		t.Errorf("second query = %s", seen[1])
	}
	ids := map[string]bool{}
	for _, query := range seen {
		id := strings.SplitN(query, "|", 2)[0]
		if ids[id] {
			t.Fatalf("duplicate query ID %s", id)
		}
		ids[id] = true
	}
}

func TestCheckSendsTheWholeIdentityToSources(t *testing.T) {
	var queries []map[string]any
	sources := &command.Sources{Command: "fake-sources", Run: func(_ context.Context, _ string, _ []string, stdin []byte) ([]byte, []byte, int, error) {
		var out strings.Builder
		for _, line := range strings.Split(strings.TrimSpace(string(stdin)), "\n") {
			var query map[string]any
			if err := json.Unmarshal([]byte(line), &query); err != nil {
				t.Fatalf("query is not readable: %v", err)
			}
			queries = append(queries, query)
			out.WriteString(matchedSources(query["id"].(string)))
			out.WriteByte('\n')
		}
		return []byte(out.String()), nil, 0, nil
	}}
	input := `{"kind":"component","schema_version":1,"type":"software","product":"Example Reader Suite","version":"1.4.0","cpe":"cpe:/a:example:reader-old:1.4.0"}` + "\n" +
		`{"kind":"component","schema_version":1,"type":"software","product":"Example Reader Suite","version":"1.4.0"}`
	stdout, _, code := runCheck(t, input, app.CheckOptions{Sources: sources})
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if len(queries) != 2 {
		t.Fatalf("queries = %#v", queries)
	}
	first, _ := queries[0]["identity"].(map[string]any)
	if first == nil || first["cpe"] != "cpe:/a:example:reader-old:1.4.0" || first["product"] != "Example Reader Suite" {
		t.Errorf("first identity = %#v, want the scanner's CPE and product", first)
	}
	second, _ := queries[1]["identity"].(map[string]any)
	if second == nil || second["product"] != "Example Reader Suite" {
		t.Errorf("second identity = %#v, want the scanner's product name", second)
	}
	lines := output(t, stdout)
	if len(lines) != 2 || lines[0]["unsupported"] != "no" || lines[1]["unsupported"] != "no" {
		t.Fatalf("both components should use the source answer: %#v", lines)
	}
}

func TestCheckSourceProblemFailsItsOwnResultButKeepsAssessment(t *testing.T) {
	component := `{"kind":"component","schema_version":1,"type":"software","product":"Example Reader","version":"1.4.0.0","cpe":"cpe:/a:example:reader:1.4.0"}`
	vulnx := &command.Vulnx{Command: "fake-vulnx", Run: func(context.Context, string, []string, []byte) ([]byte, []byte, int, error) {
		return nil, nil, 0, fmt.Errorf("exec: not found")
	}}
	stdout, _, code := runCheck(t, component, app.CheckOptions{Vulnx: vulnx})
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	lines := output(t, stdout)
	if len(lines) != 2 || lines[0]["kind"] != "assetcycle-assessment" || lines[1]["kind"] != "problem" {
		t.Fatalf("output = %#v", lines)
	}
	if lines[1]["level"] != "error" || !strings.Contains(fmt.Sprint(lines[1]["message"]), "vulnx") {
		t.Errorf("problem = %#v", lines[1])
	}
}

func TestCheckMalformedLineAndInventoryComponent(t *testing.T) {
	input := "not json\n" +
		`{"kind":"inventory-component","schema_version":1,"id":"C-001","type":"software","product":"Example Server","version":"8.5.62","identity":{"product":"Example Server","version":"8.5.63"}}`
	stdout, _, code := runCheck(t, input, app.CheckOptions{})
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	lines := output(t, stdout)
	if len(lines) != 2 || lines[0]["kind"] != "assetcycle-assessment" || lines[1]["kind"] != "problem" {
		t.Fatalf("output = %#v", lines)
	}
	if lines[0]["subject_id"] != "C-001" {
		t.Errorf("subject_id = %v", lines[0]["subject_id"])
	}
	subject, _ := lines[0]["subject"].(map[string]any)
	if subject == nil || subject["version"] != "8.5.63" {
		t.Errorf("subject did not use the computed identity: %#v", subject)
	}
	if lines[1]["line"] != float64(1) {
		t.Errorf("problem line = %v", lines[1]["line"])
	}
}

func TestCheckIsDeterministic(t *testing.T) {
	input := serverComponent + "\n" + serverObservation + "\n" + upstreamProblem + "\n"
	first, _, _ := runCheck(t, input, app.CheckOptions{Sources: fakeSources(t, ambiguousSources, nil)})
	for i := 0; i < 3; i++ {
		again, _, _ := runCheck(t, input, app.CheckOptions{Sources: fakeSources(t, ambiguousSources, nil)})
		if again != first {
			t.Fatalf("check is not deterministic:\n%s\n%s", first, again)
		}
	}
}

func TestCheckDoesNotAskVulnxWithoutTheFlag(t *testing.T) {
	component := `{"kind":"component","schema_version":1,"type":"software","product":"Example Reader","version":"1.4.0.0","cpe":"cpe:/a:example:reader:1.4.0"}`
	_, _, code := runCheck(t, component, app.CheckOptions{})
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
}

func TestCheckOnlyUpstreamProblemPassesAndExitsZero(t *testing.T) {
	stdout, _, code := runCheck(t, upstreamProblem+"\n", app.CheckOptions{})
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if stdout != upstreamProblem+"\n" {
		t.Fatalf("output = %q, want the problem unchanged", stdout)
	}
}

func TestCheckDoesNotSendUnapprovedHardware(t *testing.T) {
	input := `{"kind":"component","schema_version":1,"type":"hardware","manufacturer":"Example Networks","model":"Example Switch 2960"}`
	called := false
	sources := &command.Sources{Command: "fake-sources", Run: func(context.Context, string, []string, []byte) ([]byte, []byte, int, error) {
		called = true
		return nil, nil, 0, nil
	}}
	stdout, _, code := runCheck(t, input, app.CheckOptions{Sources: sources})
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if called {
		t.Fatal("check sent an unapproved hardware model to sources")
	}
	lines := output(t, stdout)
	if len(lines) != 2 || lines[0]["kind"] != "assetcycle-assessment" || lines[1]["kind"] != "problem" {
		t.Fatalf("output = %#v", lines)
	}
	if lines[1]["level"] != "warning" || !strings.Contains(fmt.Sprint(lines[1]["message"]), "not approved") {
		t.Errorf("warning = %#v", lines[1])
	}
}

func TestCheckSendsApprovedHardware(t *testing.T) {
	input := `{"kind":"component","schema_version":1,"type":"hardware","manufacturer":"Example Networks","model":"Example Switch 2960","approved_model":"Example Switch 2960"}`
	seen := []string{}
	if _, _, code := runCheck(t, input, app.CheckOptions{Sources: fakeSources(t, matchedSources, &seen)}); code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if len(seen) != 1 || !strings.Contains(seen[0], "|Example Switch 2960|") {
		t.Fatalf("queries = %#v", seen)
	}
}

func TestCheckSourceFailureIsALookupErrorNotAProblem(t *testing.T) {
	sources := &command.Sources{Command: "fake-sources", Run: func(context.Context, string, []string, []byte) ([]byte, []byte, int, error) {
		return nil, nil, 0, fmt.Errorf("exec: not found")
	}}
	stdout, _, code := runCheck(t, serverComponent, app.CheckOptions{Sources: sources})
	if code != 0 {
		t.Fatalf("exit = %d, want 0: the lookup failure is evidence, not check's failure", code)
	}
	lines := output(t, stdout)
	if len(lines) != 1 || lines[0]["kind"] != "assetcycle-assessment" {
		t.Fatalf("output = %#v", lines)
	}
	if reasons := fmt.Sprint(lines[0]["reasons"]); !strings.Contains(reasons, "lifecycle source lookup failed") {
		t.Errorf("reasons = %s", reasons)
	}
}

func TestCheckUsesVulnxEvidence(t *testing.T) {
	component := `{"kind":"component","schema_version":1,"type":"software","product":"Example Reader","version":"1.4.0.0","cpe":"cpe:/a:example:reader:1.4.0"}`
	var asked []string
	vulnx := &command.Vulnx{Command: "fake-vulnx", Run: func(_ context.Context, _ string, _ []string, stdin []byte) ([]byte, []byte, int, error) {
		asked = strings.Fields(string(stdin))
		return []byte(`{"items":[{"input":"cpe:/a:example:reader:1.4.0","status":"affected","seen":"version","advisories":3,"fixed_version":"2.0.0"}]}`), nil, 0, nil
	}}
	stdout, _, code := runCheck(t, component, app.CheckOptions{Vulnx: vulnx})
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if len(asked) != 1 || asked[0] != "cpe:/a:example:reader:1.4.0" {
		t.Fatalf("asked = %#v", asked)
	}
	lines := output(t, stdout)
	if len(lines) != 1 || lines[0]["action"] != "upgrade" {
		t.Fatalf("output = %#v", lines[0])
	}
	reasons := fmt.Sprint(lines[0]["reasons"])
	if !strings.Contains(reasons, "3 matching CVEs") || !strings.Contains(reasons, "2.0.0") {
		t.Errorf("reasons = %s", reasons)
	}
}

// TestCheckEmitsSupportAndVulnxEvidence is the producer side of the summary
// contract: the support dates and the vulnx summary the sources answered with
// are carried in the assessment, exactly as assetlist import maps them.
func TestCheckEmitsSupportAndVulnxEvidence(t *testing.T) {
	component := `{"kind":"component","schema_version":1,"type":"software","product":"Apache Tomcat","version":"8.5.63","cpe":"cpe:/a:apache:tomcat"}`
	sources := fakeSources(t, func(string) string {
		return `{"kind":"sources-answer","schema_version":1,"id":"q001","status":"matched","checked_at":"2026-12-08T12:00:00Z","facts":[{"kind":"sources-fact","schema_version":1,"id":"fact-eol","predicate":"eol_date","value":"2027-06-30","unit":"date","as_of":"2026-12-01","status":"current"},{"kind":"sources-fact","schema_version":1,"id":"fact-status","predicate":"support_status","value":"supported","unit":"status","as_of":"2026-12-01","status":"current"}]}`
	}, nil)
	vulnx := &command.Vulnx{Command: "fake-vulnx", Run: func(context.Context, string, []string, []byte) ([]byte, []byte, int, error) {
		return []byte(`{"items":[{"input":"cpe:/a:apache:tomcat","status":"affected","seen":"version","worst_severity":"high","advisories":3,"fixed_version":"8.5.64","known_exploited":["CVE-2099-0002"],"undetermined_total":1,"advisory_rows":[{"advisory_id":"ADV-1","cve":"CVE-2099-0001","severity":"high","cvss_score":7.5},{"advisory_id":"ADV-2","cve":"CVE-2099-0002","severity":"critical","cvss_score":9.8,"exploitation":{"known_exploited":true,"public_exploit":true}}]}]}`), nil, 0, nil
	}}
	stdout, stderr, code := runCheck(t, component, app.CheckOptions{Sources: sources, Vulnx: vulnx})
	if code != 0 {
		t.Fatalf("exit = %d, want 0\nstderr: %s", code, stderr)
	}
	lines := output(t, stdout)
	if len(lines) != 1 || lines[0]["schema_version"] != float64(2) {
		t.Fatalf("output = %#v, want one version 2 assessment", lines)
	}
	support, _ := lines[0]["support"].(map[string]any)
	if support == nil || support["phase"] != "supported" || support["ends"] != "2027-06-30" {
		t.Errorf("support = %#v", support)
	}
	if _, ok := support["extended_ends"]; ok {
		t.Errorf("support invented an extended end the fact vocabulary does not carry: %#v", support)
		t.Errorf("support = %#v", support)
	}
	vuln, _ := lines[0]["vulnx"].(map[string]any)
	if vuln == nil {
		t.Fatalf("assessment has no vulnx summary: %#v", lines[0])
	}
	if vuln["checked_at"] != "2026-12-08T12:00:00Z" || vuln["cpe"] != "cpe:/a:apache:tomcat" ||
		vuln["status"] != "affected" || vuln["seen"] != "version" ||
		vuln["total"] != float64(3) || vuln["undetermined"] != float64(1) ||
		vuln["worst_severity"] != "high" || vuln["fixed_version"] != "8.5.64" {
		t.Errorf("vulnx summary = %#v", vuln)
	}
	top, _ := vuln["top"].([]any)
	if len(top) != 2 {
		t.Fatalf("top CVEs = %#v", vuln["top"])
	}
	first, _ := top[0].(map[string]any)
	second, _ := top[1].(map[string]any)
	if first["id"] != "CVE-2099-0001" || first["cvss"] != float64(7.5) ||
		second["id"] != "CVE-2099-0002" || second["known_exploited"] != true ||
		second["public_exploit"] != true {
		t.Errorf("top CVEs = %#v", top)
	}
	known := fmt.Sprint(vuln["known_exploited"])
	if !strings.Contains(known, "CVE-2099-0002") {
		t.Errorf("known exploited = %s", known)
	}
}

// TestCheckOmitsEvidenceMembersWhenNoSourceWasAsked keeps the old verdict-only
// shape readable: no support or vulnx member means no producer answered, and
// the summary shows "not checked"/no EoL rather than a made-up answer.
func TestCheckOmitsEvidenceMembersWhenNoSourceWasAsked(t *testing.T) {
	stdout, _, code := runCheck(t, serverComponent, app.CheckOptions{})
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	lines := output(t, stdout)
	if len(lines) != 1 {
		t.Fatalf("output = %#v", lines)
	}
	if lines[0]["schema_version"] != float64(2) {
		t.Errorf("schema_version = %v, want 2", lines[0]["schema_version"])
	}
	if _, ok := lines[0]["support"]; ok {
		t.Errorf("support without a source: %#v", lines[0]["support"])
	}
	if _, ok := lines[0]["vulnx"]; ok {
		t.Errorf("vulnx without a source: %#v", lines[0]["vulnx"])
	}
}

// inventoryComponentA is one `assetlist component get` record with the asset
// context and the computed identity on host A.
const inventoryComponentA = `{"kind":"inventory-component","schema_version":1,"id":"C-002","type":"software","asset_id":"A-001","service_id":"SVC-001","asset":{"id":"A-001","service_id":"SVC-001","hostname":"web01.example.test","ips":["192.0.2.10"],"macs":["00:00:5e:00:53:10"],"site":"hq","type":"server"},"identity":{"asset_id":"A-001","service_id":"SVC-001","product":"Apache Tomcat","version":"8.5.63","cpe":"cpe:/a:apache:tomcat","path":"/opt/tomcat","port":8080,"protocol":"tcp"}}`
const inventoryComponentB = `{"kind":"inventory-component","schema_version":1,"id":"C-003","type":"software","asset_id":"A-002","asset":{"id":"A-002","hostname":"web02.example.test","ips":["192.0.2.11"],"type":"server"},"identity":{"asset_id":"A-002","product":"Apache Tomcat","version":"8.5.63","cpe":"cpe:/a:apache:tomcat","path":"/opt/tomcat","port":8080,"protocol":"tcp"}}`
const inventoryObservationA = `{"kind":"observation","schema_version":1,"scanner":"nessus","check_id":"plugin-1234","title":"Tomcat version is vulnerable","target":{"host":"web01.example.test","ip":"192.0.2.10","port":8080,"protocol":"tcp"},"severity":"high","cve":["CVE-2026-0001"],"product":{"name":"Apache Tomcat","cpe":"cpe:/a:apache:tomcat","version":"8.5.63","fixed_version":"8.5.64"},"component_id":"C-002","observation_id":"O-003"}`

// TestCheckPreservesAssetContextAndRelatedEvidence is the C2 hand-off case:
// two components share a product and version, but only host A's observation
// concerns host A's component. The assessment must keep the asset context and
// the exact observation it used, and host B must not inherit A's evidence.
func TestCheckPreservesAssetContextAndRelatedEvidence(t *testing.T) {
	input := inventoryComponentA + "\n" + inventoryObservationA + "\n" + inventoryComponentB + "\n"
	stdout, stderr, code := runCheck(t, input, app.CheckOptions{})
	if code != 0 {
		t.Fatalf("exit = %d, want 0\nstderr: %s", code, stderr)
	}
	lines := output(t, stdout)
	if len(lines) != 2 {
		t.Fatalf("output = %#v", lines)
	}
	byID := map[string]map[string]any{}
	for _, line := range lines {
		id, _ := line["subject_id"].(string)
		byID[id] = line
	}
	a := byID["C-002"]
	if a == nil || a["schema_version"] != float64(2) {
		t.Fatalf("assessment A = %#v", a)
	}
	asset, _ := a["asset"].(map[string]any)
	if asset == nil || asset["id"] != "A-001" || asset["service_id"] != "SVC-001" ||
		asset["hostname"] != "web01.example.test" {
		t.Errorf("asset context = %#v", asset)
	}
	evidence, _ := a["evidence"].(map[string]any)
	observations, _ := evidence["observations"].([]any)
	if len(observations) != 1 {
		t.Fatalf("evidence = %#v, want one observation", evidence)
	}
	observation, _ := observations[0].(map[string]any)
	if observation["check_id"] != "plugin-1234" || observation["component_id"] != "C-002" ||
		observation["observation_id"] != "O-003" {
		t.Errorf("evidence observation = %#v", observation)
	}
	product, _ := observation["product"].(map[string]any)
	if product == nil || product["name"] != "Apache Tomcat" {
		t.Errorf("evidence product = %#v", product)
	}
	b := byID["C-003"]
	if b == nil {
		t.Fatalf("no assessment for host B: %#v", lines)
	}
	evidenceB, _ := b["evidence"].(map[string]any)
	observationsB, _ := evidenceB["observations"].([]any)
	if len(observationsB) != 0 {
		t.Errorf("host B inherited host A's evidence: %#v", evidenceB)
	}
}

func TestCheckCleanVulnerabilityIsACompleteReview(t *testing.T) {
	component := `{"kind":"component","schema_version":1,"type":"software","product":"Example Reader","version":"1.4.0.0","cpe":"cpe:/a:example:reader:1.4.0"}`
	vulnx := &command.Vulnx{Command: "fake-vulnx", Run: func(context.Context, string, []string, []byte) ([]byte, []byte, int, error) {
		return []byte(`{"items":[{"input":"cpe:/a:example:reader:1.4.0","status":"clean","seen":"version","advisories":0}]}`), nil, 0, nil
	}}
	stdout, stderr, code := runCheck(t, component, app.CheckOptions{Vulnx: vulnx})
	if code != 0 {
		t.Fatalf("exit = %d, want 0\nstderr: %s", code, stderr)
	}
	lines := output(t, stdout)
	if len(lines) != 1 {
		t.Fatalf("output = %#v", lines)
	}
	assessment := lines[0]
	if assessment["schema_version"] != float64(2) {
		t.Errorf("schema_version = %v, want 2", assessment["schema_version"])
	}
	if assessment["action"] != "review" {
		t.Errorf("action = %v, want review", assessment["action"])
	}
	reasons, _ := assessment["reasons"].([]any)
	if len(reasons) == 0 {
		t.Fatalf("reasons = %#v, want at least one", assessment["reasons"])
	}
	text := fmt.Sprint(reasons)
	if !strings.Contains(text, "no matching CVEs") || !strings.Contains(text, "unproven") {
		t.Errorf("reasons = %s", text)
	}
}

func TestCheckRefusesAnUnknownComponentViewVersion(t *testing.T) {
	input := `{"kind":"inventory-component","schema_version":1,"view_version":2,"id":"C-001","type":"software","product":"Example Reader","version":"1.4.0"}`
	stdout, _, code := runCheck(t, input, app.CheckOptions{})
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	lines := output(t, stdout)
	if len(lines) != 1 || lines[0]["kind"] != "problem" ||
		!strings.Contains(fmt.Sprint(lines[0]["message"]), "view version 2") {
		t.Fatalf("output = %#v, want one unknown view version problem", lines)
	}
}

// TestCheckSourceStatusesAreReasons covers the stale, offline, not-covered
// and unavailable answers: none may become a support claim or a clean result.
func TestCheckSourceStatusesAreReasons(t *testing.T) {
	component := `{"kind":"component","schema_version":1,"type":"software","product":"WidgetApp","version":"1.0"}`
	cases := []struct {
		status string
		want   []string
	}{
		{"stale", []string{"stale", "2020-01-01"}},
		{"offline", []string{"offline", "refresh is disabled"}},
		{"not-covered", []string{"no enabled source covers"}},
		{"unavailable", []string{"no local fact"}},
		{"unmatched", []string{"no stored subject"}},
	}
	for _, tc := range cases {
		t.Run(tc.status, func(t *testing.T) {
			answer := fmt.Sprintf(`{"kind":"sources-answer","schema_version":1,"id":"q001","status":%q,"checked_at":"2026-12-08T12:00:00Z","reason":"the local facts are stale: asserted 2020-01-01 (2000 days old)","facts":[{"kind":"sources-fact","schema_version":1,"id":"f1","predicate":"eol_date","value":"2030-01-01","as_of":"2020-01-01","status":"current"}]}`, tc.status)
			if tc.status == "offline" {
				answer = `{"kind":"sources-answer","schema_version":1,"id":"q001","status":"offline","checked_at":"2026-12-08T12:00:00Z","reason":"offline: no local facts are stored; refresh is disabled"}`
			}
			if tc.status == "not-covered" || tc.status == "unavailable" || tc.status == "unmatched" {
				answer = fmt.Sprintf(`{"kind":"sources-answer","schema_version":1,"id":"q001","status":%q,"checked_at":"2026-12-08T12:00:00Z"}`, tc.status)
			}
			stdout, _, code := runCheck(t, component, app.CheckOptions{Sources: fakeSources(t, func(string) string { return answer }, nil)})
			if code != 0 {
				t.Fatalf("exit = %d, want 0", code)
			}
			lines := output(t, stdout)
			if len(lines) != 1 || lines[0]["action"] != "review" {
				t.Fatalf("output = %#v", lines)
			}
			if _, ok := lines[0]["support"]; ok {
				t.Errorf("%s became support evidence: %#v", tc.status, lines[0]["support"])
			}
			reasons := fmt.Sprint(lines[0]["reasons"])
			for _, want := range tc.want {
				if !strings.Contains(reasons, want) {
					t.Errorf("%s reasons do not contain %q: %s", tc.status, want, reasons)
				}
			}
		})
	}
}
