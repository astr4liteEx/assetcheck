package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/astr4liteEx/chainkit/record"
)

type cpeForm struct {
	Input string `json:"input"`
	OK    bool   `json:"ok"`
	Key   string `json:"key"`
}

// TestCPEFormTable runs the shared CPE form table through assetcheck's lookup
// policy: only a specific product key reaches vulnx or sources.
func TestCPEFormTable(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "cpe", "forms.json"))
	if err != nil {
		t.Fatalf("read form table: %v", err)
	}
	var cases []cpeForm
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatalf("decode form table: %v", err)
	}
	for _, tc := range cases {
		s := subject{id: "C-001", component: record.Component{
			Type: record.ComponentSoftware, Product: "", Version: "1.0", CPE: tc.Input,
		}}
		cpes, eligible := planVulnx([]subject{s})
		if eligible[0] != tc.OK {
			t.Errorf("planVulnx(%q) eligible = %v, want %v", tc.Input, eligible[0], tc.OK)
		}
		if tc.OK {
			if len(cpes) != 1 || cpes[0] != tc.Input {
				t.Errorf("planVulnx(%q) cpes = %v, want the input", tc.Input, cpes)
			}
		} else if len(cpes) != 0 {
			t.Errorf("planVulnx(%q) cpes = %v, want none", tc.Input, cpes)
		}
		if got := lookupable(s.component); got != tc.OK {
			t.Errorf("lookupable(%q) = %v, want %v", tc.Input, got, tc.OK)
		}
		query := sourcesQueryFor(s, "Q-001")
		if tc.OK && query.CPE != tc.Input {
			t.Errorf("sourcesQueryFor(%q) cpe = %q, want the input", tc.Input, query.CPE)
		}
		if !tc.OK && query.CPE != "" {
			t.Errorf("sourcesQueryFor(%q) sent cpe %q for an invalid product key", tc.Input, query.CPE)
		}
	}
}
