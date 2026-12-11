package evidence

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/assetcheck/internal/judge"
)

var sourceEvalTime = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

func sourcesAnswer(t *testing.T, raw string) judge.Evidence {
	t.Helper()
	source := Sources{Lookup: func(context.Context, SourcesQuery) ([]byte, error) {
		return []byte(raw), nil
	}}
	result := Collect(context.Background(), Request{Subject: record.Component{
		Kind: record.KindComponent, SchemaVersion: 1, Type: record.ComponentSoftware,
		Product: "WidgetApp", Version: "1.0",
	}}, source)
	if len(result.Problems) != 0 {
		t.Fatalf("problems = %#v", result.Problems)
	}
	return result.Evidence
}

func TestSourcesMatchedFactsBecomeLifecycleEvidence(t *testing.T) {
	answer := sourcesAnswer(t, `{"kind":"sources-answer","schema_version":1,"id":"q001","status":"matched","checked_at":"2026-12-08T12:00:00Z","facts":[{"kind":"sources-fact","schema_version":1,"id":"f1","predicate":"eol_date","value":"2030-01-01","unit":"date","as_of":"2026-12-01","status":"current"},{"kind":"sources-fact","schema_version":1,"id":"f2","predicate":"support_status","value":"supported","unit":"status","as_of":"2026-12-01","status":"current"}]}`)
	if answer.Lifecycle == nil || answer.Lifecycle.SupportEnds != "2030-01-01" ||
		answer.Lifecycle.Phase != "supported" || answer.Lifecycle.EndOfLife {
		t.Fatalf("lifecycle = %#v", answer.Lifecycle)
	}
	verdict := judge.Judge(record.Component{Kind: record.KindComponent, SchemaVersion: 1,
		Type: record.ComponentSoftware, Product: "WidgetApp", Version: "1.0"}, answer, sourceEvalTime)
	if verdict.Unsupported != judge.No || verdict.Action != judge.ActionNone {
		t.Fatalf("verdict = %#v", verdict)
	}
}

func TestSourcesEndOfLifeFact(t *testing.T) {
	answer := sourcesAnswer(t, `{"kind":"sources-answer","schema_version":1,"id":"q001","status":"matched","checked_at":"2026-12-08T12:00:00Z","facts":[{"kind":"sources-fact","schema_version":1,"id":"f1","predicate":"support_status","value":"end_of_life","unit":"status","as_of":"2026-12-01","status":"current"}]}`)
	verdict := judge.Judge(record.Component{Kind: record.KindComponent, SchemaVersion: 1,
		Type: record.ComponentSoftware, Product: "WidgetApp", Version: "1.0"}, answer, sourceEvalTime)
	if verdict.Unsupported != judge.Yes || verdict.Action != judge.ActionUpgrade {
		t.Fatalf("verdict = %#v", verdict)
	}
}

func TestSourcesStaleAndOfflineAreReasonsNotSupport(t *testing.T) {
	for _, status := range []string{"stale", "offline"} {
		answer := sourcesAnswer(t, `{"kind":"sources-answer","schema_version":1,"id":"q001","status":"`+status+`","checked_at":"2026-12-08T12:00:00Z","reason":"the local facts are stale: asserted 2020-01-01 (2000 days old)","facts":[{"kind":"sources-fact","schema_version":1,"id":"f1","predicate":"eol_date","value":"2030-01-01"}]}`)
		if answer.Lifecycle != nil {
			t.Fatalf("%s facts became support evidence", status)
		}
		verdict := judge.Judge(record.Component{Kind: record.KindComponent, SchemaVersion: 1,
			Type: record.ComponentSoftware, Product: "WidgetApp", Version: "1.0"}, answer, sourceEvalTime)
		reasons := strings.Join(verdict.Reasons, "\n")
		if !strings.Contains(reasons, status) || !strings.Contains(reasons, "2020-01-01") {
			t.Errorf("%s reasons = %s", status, reasons)
		}
	}
}

func TestSourcesAmbiguousNamesCandidates(t *testing.T) {
	answer := sourcesAnswer(t, `{"kind":"sources-answer","schema_version":1,"id":"q001","status":"ambiguous","checked_at":"2026-12-08T12:00:00Z","candidates":[{"entity_id":"sent-w","name":"WidgetApp","release":"1.0-w","product_id":"widgetapp"},{"entity_id":"sent-e","name":"WidgetApp","release":"1.0-e","product_id":"widgetapp"}]}`)
	if len(answer.Candidates) != 2 {
		t.Fatalf("candidates = %#v", answer.Candidates)
	}
	choices, err := ParseSourceCandidates([]byte(`{"kind":"sources-answer","schema_version":1,"id":"q001","status":"ambiguous","checked_at":"2026-12-08T12:00:00Z","candidates":[{"entity_id":"sent-w","name":"WidgetApp","release":"1.0-w","product_id":"widgetapp"}]}`))
	if err != nil || len(choices) != 1 || choices[0].ProductID != "widgetapp" || choices[0].Display() != "widgetapp/1.0-w" {
		t.Fatalf("choices = %#v, %v", choices, err)
	}
}

func TestSourcesUnknownStatusesBecomeNotes(t *testing.T) {
	for status, want := range map[string]string{
		"unmatched":   "no stored subject",
		"not-covered": "no enabled source",
		"unavailable": "no local fact",
	} {
		answer := sourcesAnswer(t, `{"kind":"sources-answer","schema_version":1,"id":"q001","status":"`+status+`","checked_at":"2026-12-08T12:00:00Z"}`)
		if answer.Lifecycle != nil || len(answer.Notes) != 1 || !strings.Contains(answer.Notes[0], want) {
			t.Errorf("%s = %#v", status, answer)
		}
	}
}

func TestSourcesErrorIsAFailure(t *testing.T) {
	source := Sources{Lookup: func(context.Context, SourcesQuery) ([]byte, error) {
		return []byte(`{"kind":"sources-answer","schema_version":1,"id":"q001","status":"error","checked_at":"2026-12-08T12:00:00Z","reason":"query is not valid"}`), nil
	}}
	_, err := source.Gather(context.Background(), Request{Subject: record.Component{
		Kind: record.KindComponent, SchemaVersion: 1, Type: record.ComponentSoftware,
		Product: "WidgetApp", Version: "1.0",
	}})
	if err == nil || !strings.Contains(err.Error(), "query is not valid") {
		t.Fatalf("err = %v", err)
	}
}
