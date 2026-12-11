package assessment_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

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
}
