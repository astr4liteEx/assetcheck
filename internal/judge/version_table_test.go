package judge

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/astr4liteEx/chainkit/record"
)

type versionTable struct {
	Compare []struct {
		A    string `json:"a"`
		B    string `json:"b"`
		Want int    `json:"want"`
		OK   *bool  `json:"ok"`
	} `json:"compare"`
}

func TestRepresentativeVersionTable(t *testing.T) {
	data, err := os.ReadFile("../../testdata/versions/s12.json")
	if err != nil {
		t.Fatal(err)
	}
	var table versionTable
	if err := json.Unmarshal(data, &table); err != nil {
		t.Fatal(err)
	}
	if len(table.Compare) == 0 {
		t.Fatal("the version table has no compare cases")
	}
	for _, test := range table.Compare {
		wantOK := true
		if test.OK != nil {
			wantOK = *test.OK
		}
		got, ok := compareVersions(test.A, test.B)
		if ok != wantOK {
			t.Errorf("compareVersions(%q, %q) ok = %v, want %v", test.A, test.B, ok, wantOK)
			continue
		}
		if ok && got != test.Want {
			t.Errorf("compareVersions(%q, %q) = %d, want %d", test.A, test.B, got, test.Want)
		}
	}
}

func TestUnsupportedVersionIsReview(t *testing.T) {
	subject := record.Component{
		Kind: record.KindComponent, SchemaVersion: 1, Type: record.ComponentSoftware,
		Product: "Example Reader", Version: "not a version",
	}
	verdict := Judge(subject, Evidence{Lifecycle: &Lifecycle{Latest: "1.0.0"}}, time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
	if verdict.Outdated != Unknown || verdict.Action != ActionReview {
		t.Fatalf("verdict = %+v, want unknown/review", verdict)
	}
	if !strings.Contains(strings.Join(verdict.Reasons, "; "), "cannot be compared") {
		t.Fatalf("reasons = %v, want a comparison reason", verdict.Reasons)
	}
}
