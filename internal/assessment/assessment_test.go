package assessment_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/assetcheck/internal/assessment"
)

func TestSchemaHasTheFieldsTheRecordEmits(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "schema", "assetcycle-assessment.schema.json"))
	if err != nil {
		t.Fatalf("read schema: %v", err)
	}
	var schema struct {
		Required   []string `json:"required"`
		Properties map[string]struct {
			Const any `json:"const"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatalf("schema is not JSON: %v", err)
	}
	for _, name := range []string{"kind", "schema_version", "subject", "evidence", "outdated", "unsupported", "action", "reasons", "assessed_at"} {
		found := false
		for _, required := range schema.Required {
			found = found || required == name
		}
		if !found {
			t.Errorf("schema does not require %q", name)
		}
	}
	if schema.Properties["kind"].Const != assessment.Kind {
		t.Errorf("schema kind = %v, want %q", schema.Properties["kind"].Const, assessment.Kind)
	}
	if schema.Properties["schema_version"].Const != float64(assessment.SchemaVersion) {
		t.Errorf("schema version = %v", schema.Properties["schema_version"].Const)
	}
	for _, name := range []string{"support", "vulnx"} {
		if _, ok := schema.Properties[name]; !ok {
			t.Errorf("schema does not describe the optional %q evidence member", name)
		}
	}
}

// TestValidateCarriesTheEvidenceSummary checks the optional evidence members:
// the support dates and the vulnx summary are part of the emitted contract,
// and a half-filled summary is refused at the boundary rather than imported
// later.
func TestValidateCarriesTheEvidenceSummary(t *testing.T) {
	base := assessment.Assessment{
		Kind: assessment.Kind, SchemaVersion: assessment.SchemaVersion,
		Subject:  record.Component{Kind: record.KindComponent, SchemaVersion: 1, Type: record.ComponentSoftware},
		Evidence: &assessment.Evidence{}, Outdated: "no", Unsupported: "no",
		Action: "none", Reasons: []string{"invented"}, AssessedAt: "2026-12-08T12:00:00Z",
	}
	base.Support = &assessment.Support{
		Phase: "general support", Ends: "2027-06-30",
		Extended: "extended support", ExtendedEnds: "2031-06-30",
	}
	base.Vulnx = &assessment.VulnerabilitySummary{
		CheckedAt: "2026-12-08T12:00:00Z", CPE: "cpe:/a:example:reader:1.4.0",
		Status: "affected", Seen: "version", Total: 3, Undetermined: 1, WorstSeverity: "high",
		KnownExploited: []string{"CVE-2099-0002"}, FixedVersion: "2.0.0",
		Top: []assessment.CVE{{ID: "CVE-2099-0001", Severity: "high", CVSS: 7.5}},
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("complete assessment = %v", err)
	}

	empty := base
	empty.Support = &assessment.Support{}
	if err := empty.Validate(); err == nil {
		t.Fatal("an empty support object was accepted")
	}

	noSource := base
	noSource.Vulnx = &assessment.VulnerabilitySummary{Status: "affected"}
	if err := noSource.Validate(); err == nil {
		t.Fatal("a vulnx summary without its source identity was accepted")
	}
}
