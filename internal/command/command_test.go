package command_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/astr4liteEx/assetcheck/internal/command"
	"github.com/astr4liteEx/assetcheck/internal/evidence"
)

func TestKBAskBatchesUniqueIDs(t *testing.T) {
	var gotArgs []string
	var gotInput string
	run := func(_ context.Context, _ string, args []string, stdin []byte) ([]byte, []byte, int, error) {
		gotArgs, gotInput = args, string(stdin)
		var out strings.Builder
		ids := queryIDs(gotInput)
		for _, id := range ids {
			fmt.Fprintf(&out, `{"kind":"kb-lifecycle-answer","schema_version":1,"id":%q,"outcome":"matched","product":{"id":"p","name":"Example Server"},"release":{"id":"8.5","evidence":{"latest":{"name":"8.5.100"}}}}`+"\n", id)
		}
		return []byte(out.String()), nil, 0, nil
	}
	kb := command.KB{Command: "fake-kb", Run: run}
	answers, err := kb.Ask(context.Background(), []evidence.KBQuery{
		{ID: "q1", Type: "software", Product: "Example Server", Version: "8.5.62"},
		{ID: "q2", Type: "software", Product: "Example Server", Version: "8.5.100"},
	})
	if err != nil {
		t.Fatalf("Ask: %v", err)
	}
	if len(gotArgs) != 3 || gotArgs[0] != "lifecycle" || gotArgs[2] != "--queries-jsonl" {
		t.Errorf("args = %v", gotArgs)
	}
	if strings.Join(gotArgs, " ") != "lifecycle get --queries-jsonl" {
		t.Errorf("bad command line: %v", gotArgs)
	}
	ids := queryIDs(gotInput)
	if len(ids) != 2 || ids[0] != "q1" || ids[1] != "q2" {
		t.Fatalf("ids = %v", ids)
	}
	if raw := gotInput; !strings.Contains(raw, `"kind":"kb-lifecycle-query"`) || !strings.Contains(raw, `"schema_version":1`) {
		t.Errorf("queries are not shared records: %s", raw)
	}
	for _, id := range ids {
		if answers[id].Err != "" || answers[id].Raw == nil {
			t.Errorf("answer %s = %#v", id, answers[id])
		}
	}
}

func TestKBAskRejectsDuplicateIDs(t *testing.T) {
	_, err := command.KB{Command: "fake-kb", Run: func(context.Context, string, []string, []byte) ([]byte, []byte, int, error) {
		t.Fatal("the command must not run with duplicate IDs")
		return nil, nil, 0, nil
	}}.Ask(context.Background(), []evidence.KBQuery{{ID: "q1"}, {ID: "q1"}})
	if err == nil || !strings.Contains(err.Error(), "duplicate ID") {
		t.Fatalf("error = %v, want a duplicate-ID error", err)
	}
}

func TestKBMapsProblemsToQueries(t *testing.T) {
	run := func(context.Context, string, []string, []byte) ([]byte, []byte, int, error) {
		return []byte("{\"kind\":\"problem\",\"schema_version\":1,\"line\":1,\"rule\":\"query\",\"level\":\"error\",\"message\":\"no such product\",\"command\":\"kb\"}\n" +
			"{\"kind\":\"kb-lifecycle-answer\",\"schema_version\":1,\"id\":\"q2\",\"outcome\":\"not-found\"}\n"), nil, 1, nil
	}
	answers, err := command.KB{Command: "fake-kb", Run: run}.Ask(context.Background(), []evidence.KBQuery{{ID: "q1"}, {ID: "q2"}})
	if err != nil {
		t.Fatalf("Ask: %v", err)
	}
	if answers["q1"].Err != "no such product" {
		t.Errorf("q1 = %#v, want its problem message", answers["q1"])
	}
	if answers["q2"].Err != "" || answers["q2"].Raw == nil {
		t.Errorf("q2 = %#v", answers["q2"])
	}
}

func TestKBStartFailureIsTheWholeCall(t *testing.T) {
	_, err := command.KB{Command: "/missing/kb", Run: func(context.Context, string, []string, []byte) ([]byte, []byte, int, error) {
		return nil, nil, 0, fmt.Errorf("exec: not found")
	}}.Ask(context.Background(), []evidence.KBQuery{{ID: "q1", Type: "software"}})
	if err == nil || !strings.Contains(err.Error(), "could not run") {
		t.Fatalf("error = %v", err)
	}
}

func TestVulnxBatchesDeduplicatesAndParses(t *testing.T) {
	calls := 0
	var inputs [][]string
	run := func(_ context.Context, _ string, args []string, stdin []byte) ([]byte, []byte, int, error) {
		if strings.Join(args, " ") != "scan --json --silent --disable-update-check --no-color --list /dev/stdin" {
			t.Errorf("args = %v", args)
		}
		calls++
		cpes := strings.Fields(string(stdin))
		inputs = append(inputs, cpes)
		var out strings.Builder
		out.WriteString(`{"items":[`)
		for i, cpe := range cpes {
			if i > 0 {
				out.WriteByte(',')
			}
			fmt.Fprintf(&out, `{"input":%q,"status":"clean","seen":"version","advisories":0}`, cpe)
		}
		out.WriteString(`]}`)
		return []byte(out.String()), nil, 0, nil
	}
	var cpes []string
	for i := 0; i < 51; i++ {
		cpes = append(cpes, fmt.Sprintf("cpe:/a:example:product%d:1.0", i))
	}
	cpes = append(cpes, cpes[0])
	items, err := command.Vulnx{Command: "fake-vulnx", Run: run, Batch: 50}.Scan(context.Background(), cpes)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if calls != 2 {
		t.Fatalf("calls = %d, want 2 batches", calls)
	}
	if len(inputs[0]) != 50 || len(inputs[1]) != 1 {
		t.Fatalf("batch sizes = %d and %d", len(inputs[0]), len(inputs[1]))
	}
	if len(items) != 51 {
		t.Fatalf("items = %d, want 51 (the duplicate asked once)", len(items))
	}
	for cpe, item := range items {
		if item.Raw == nil || !strings.Contains(string(item.Raw), cpe) {
			t.Fatalf("item for %s = %s", cpe, item.Raw)
		}
	}
}

func TestVulnxFailureAndReportFor(t *testing.T) {
	_, err := command.Vulnx{Command: "fake", Run: func(context.Context, string, []string, []byte) ([]byte, []byte, int, error) {
		return nil, []byte("rate limited\n"), 3, nil
	}}.Scan(context.Background(), []string{"cpe:/a:example:reader:1.0"})
	if err == nil || !strings.Contains(err.Error(), "vulnx exited 3: rate limited") {
		t.Fatalf("error = %v", err)
	}
	if _, err := command.ReportFor(command.VulnxItem{}); err == nil {
		t.Fatal("an empty item produced a report")
	}
	raw, err := command.ReportFor(command.VulnxItem{Raw: json.RawMessage(`{"input":"cpe:/a:example:reader:1.0","advisories":2}`)})
	if err != nil {
		t.Fatalf("ReportFor: %v", err)
	}
	if string(raw) != `{"items":[{"input":"cpe:/a:example:reader:1.0","advisories":2}]}` {
		t.Fatalf("report = %s", raw)
	}
}

func queryIDs(input string) []string {
	var ids []string
	for _, line := range strings.Split(strings.TrimSpace(input), "\n") {
		var query struct {
			ID string `json:"id"`
		}
		if json.Unmarshal([]byte(line), &query) == nil && query.ID != "" {
			ids = append(ids, query.ID)
		}
	}
	return ids
}
