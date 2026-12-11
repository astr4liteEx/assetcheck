package app_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/astr4liteEx/assetcheck/internal/app"
	"github.com/astr4liteEx/assetcheck/internal/command"
	"github.com/astr4liteEx/assetcheck/internal/prompt"
)

type scriptedPrompt struct {
	choices   []int
	answered  []bool
	yes       []bool
	questions []string
}

func (p *scriptedPrompt) Choose(question string, options []string) (int, bool, error) {
	p.questions = append(p.questions, question+" | "+strings.Join(options, ", "))
	if len(p.choices) == 0 {
		return 0, false, errors.New("unexpected product question")
	}
	index := p.choices[0]
	p.choices = p.choices[1:]
	answered := true
	if len(p.answered) > 0 {
		answered = p.answered[0]
		p.answered = p.answered[1:]
	}
	return index, answered, nil
}

func (p *scriptedPrompt) Yes(question string) (bool, error) {
	p.questions = append(p.questions, question)
	if len(p.yes) == 0 {
		return false, errors.New("unexpected yes/no question")
	}
	answer := p.yes[0]
	p.yes = p.yes[1:]
	return answer, nil
}

var _ prompt.Prompter = (*scriptedPrompt)(nil)

func runResolve(t *testing.T, input string, opts app.ResolveOptions) (string, string, int) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := app.Resolve(context.Background(), strings.NewReader(input), &stdout, &stderr, opts)
	return stdout.String(), stderr.String(), code
}

func TestResolveFailsClearlyWithoutTTY(t *testing.T) {
	input := `{"kind":"component","schema_version":1,"type":"software","product":"Example OS","version":"11"}` + "\n" + upstreamProblem
	sources := fakeSources(t, ambiguousSources, nil)
	opts := app.ResolveOptions{
		Sources: sources,
		OpenPrompt: func() (prompt.Prompter, error) {
			return nil, errors.New("no controlling terminal")
		},
	}
	stdout, stderr, code := runResolve(t, input, opts)
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if !strings.Contains(stderr, "no terminal") {
		t.Errorf("stderr does not explain the failure: %s", stderr)
	}
	lines := output(t, stdout)
	if len(lines) != 2 || lines[0]["kind"] != "problem" || lines[1]["kind"] != "problem" {
		t.Fatalf("output = %#v, want upstream and own problems only", lines)
	}
	if lines[0]["command"] != "scanparse" {
		t.Errorf("upstream problem changed: %#v", lines[0])
	}
	if !strings.Contains(fmt.Sprint(lines[1]["message"]), "no terminal") {
		t.Errorf("own problem = %#v", lines[1])
	}
}

func TestResolveSavesChosenProduct(t *testing.T) {
	input := `{"kind":"component","schema_version":1,"type":"software","product":"Example OS","version":"11"}`
	script := &scriptedPrompt{choices: []int{1}}
	stdout, _, code := runResolve(t, input, app.ResolveOptions{
		Sources:    fakeSources(t, ambiguousSources, nil),
		OpenPrompt: func() (prompt.Prompter, error) { return script, nil },
	})
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if len(script.questions) != 1 || !strings.Contains(script.questions[0], "11-23h2-e") {
		t.Errorf("questions = %#v", script.questions)
	}
	lines := output(t, stdout)
	if len(lines) != 1 || lines[0]["kind"] != "component" {
		t.Fatalf("output = %#v", lines)
	}
	if lines[0]["product_id"] != "example-os" || lines[0]["release"] != "11-23h2-e" {
		t.Errorf("saved answer = %#v", lines[0])
	}
}

func TestResolveUsesSavedAnswersWithoutPrompting(t *testing.T) {
	input := `{"kind":"component","schema_version":1,"type":"software","product":"Example OS","version":"11","product_id":"example-os","release":"11-23h2-e"}`
	called := false
	sources := &command.Sources{Command: "fake-sources", Run: func(context.Context, string, []string, []byte) ([]byte, []byte, int, error) {
		called = true
		return nil, nil, 0, errors.New("sources must not be asked")
	}}
	stdout, _, code := runResolve(t, input, app.ResolveOptions{
		Sources: sources,
		OpenPrompt: func() (prompt.Prompter, error) {
			return nil, errors.New("must not prompt")
		},
	})
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if called {
		t.Error("resolve asked sources although the product was saved")
	}
	if !strings.Contains(stdout, `"product_id":"example-os"`) || !strings.Contains(stdout, `"release":"11-23h2-e"`) {
		t.Errorf("output lost the saved answers: %s", stdout)
	}
}

func TestResolveNarrowsByEditionWithoutAsking(t *testing.T) {
	input := `{"kind":"component","schema_version":1,"type":"software","product":"Example OS","version":"11","edition":"Enterprise"}`
	stdout, _, code := runResolve(t, input, app.ResolveOptions{
		Sources: fakeSources(t, ambiguousSources, nil),
		OpenPrompt: func() (prompt.Prompter, error) {
			return nil, errors.New("must not prompt")
		},
	})
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if !strings.Contains(stdout, `"release":"11-23h2-e"`) {
		t.Errorf("edition narrowing did not save the enterprise release: %s", stdout)
	}
}

func TestResolveApprovesHardwareModel(t *testing.T) {
	input := `{"kind":"component","schema_version":1,"type":"hardware","manufacturer":"Example Networks","model":"Example Switch 2960"}`
	script := &scriptedPrompt{yes: []bool{true}}
	seen := []string{}
	stdout, _, code := runResolve(t, input, app.ResolveOptions{
		Sources:    fakeSources(t, matchedSources, &seen),
		OpenPrompt: func() (prompt.Prompter, error) { return script, nil },
	})
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if len(script.questions) != 1 || !strings.Contains(script.questions[0], "Example Switch 2960") {
		t.Errorf("questions = %#v", script.questions)
	}
	lines := output(t, stdout)
	if len(lines) != 1 || lines[0]["approved_model"] != "Example Switch 2960" {
		t.Fatalf("approval was not saved: %#v", lines[0])
	}
	if len(seen) != 1 || !strings.Contains(seen[0], "|Example Switch 2960|") {
		t.Errorf("kb query = %#v, want the approved model", seen)
	}
}

func TestResolveDoesNotAskWithoutSources(t *testing.T) {
	input := `{"kind":"component","schema_version":1,"type":"hardware","manufacturer":"Example Networks","model":"Example Switch 2960"}`
	stdout, _, code := runResolve(t, input, app.ResolveOptions{
		OpenPrompt: func() (prompt.Prompter, error) {
			return nil, errors.New("must not prompt")
		},
	})
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if strings.Contains(stdout, "approved_model") {
		t.Errorf("a model was approved although sources was not asked: %s", stdout)
	}
}

func TestResolveSingleCandidateSavesWithoutAsking(t *testing.T) {
	single := func(id string) string {
		return fmt.Sprintf(`{"kind":"sources-answer","schema_version":1,"id":%q,"status":"ambiguous","checked_at":"2026-12-08T12:00:00Z","candidates":[{"entity_id":"sent-os","name":"Example OS","release":"11","product_id":"example-os"}]}`, id)
	}
	input := `{"kind":"component","schema_version":1,"type":"software","product":"Example OS","version":"11"}`
	stdout, _, code := runResolve(t, input, app.ResolveOptions{
		Sources: fakeSources(t, single, nil),
		OpenPrompt: func() (prompt.Prompter, error) {
			return nil, errors.New("must not prompt")
		},
	})
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if !strings.Contains(stdout, `"product_id":"example-os"`) || !strings.Contains(stdout, `"release":"11"`) {
		t.Errorf("single candidate was not saved: %s", stdout)
	}
}

func TestResolveDeclinedChoiceLeavesTheComponentUnresolved(t *testing.T) {
	input := `{"kind":"component","schema_version":1,"type":"software","product":"Example OS","version":"11"}`
	script := &scriptedPrompt{choices: []int{0}, answered: []bool{false}}
	stdout, _, code := runResolve(t, input, app.ResolveOptions{
		Sources:    fakeSources(t, ambiguousSources, nil),
		OpenPrompt: func() (prompt.Prompter, error) { return script, nil },
	})
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if strings.Contains(stdout, `"product_id"`) {
		t.Errorf("a declined choice was saved: %s", stdout)
	}
}

func TestResolveSourceQueryHasAUniqueID(t *testing.T) {
	input := `{"kind":"component","schema_version":1,"type":"software","product":"Example OS","version":"11"}`
	var query map[string]any
	sources := &command.Sources{Command: "fake-sources", Run: func(_ context.Context, _ string, _ []string, stdin []byte) ([]byte, []byte, int, error) {
		if err := json.Unmarshal(bytes.SplitN(stdin, []byte("\n"), 2)[0], &query); err != nil {
			t.Fatalf("query: %v", err)
		}
		return []byte(ambiguousSources("q001")), nil, 0, nil
	}}
	script := &scriptedPrompt{choices: []int{0}}
	if _, _, code := runResolve(t, input, app.ResolveOptions{
		Sources:    sources,
		OpenPrompt: func() (prompt.Prompter, error) { return script, nil },
	}); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	if query["id"] != "q001" {
		t.Errorf("query = %#v", query)
	}
}

func TestResolveConsumesObservationsAndPassesProblems(t *testing.T) {
	input := `{"kind":"component","schema_version":1,"type":"software","product":"Example OS","version":"11","product_id":"example-os","release":"11-23h2-e"}` + "\n" +
		serverObservation + "\n" + upstreamProblem
	stdout, _, code := runResolve(t, input, app.ResolveOptions{
		OpenPrompt: func() (prompt.Prompter, error) {
			return nil, errors.New("must not prompt")
		},
	})
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	lines := output(t, stdout)
	if len(lines) != 2 || lines[0]["kind"] != "component" || lines[1]["kind"] != "problem" {
		t.Fatalf("output = %#v, want the component and the upstream problem only", lines)
	}
}

func TestResolveReportsBadLinesAndStillResolvesTheRest(t *testing.T) {
	input := "not json\n" +
		`{"kind":"component","schema_version":1,"type":"software","product":"Example OS","version":"11","product_id":"example-os","release":"11-23h2-e"}`
	stdout, _, code := runResolve(t, input, app.ResolveOptions{
		OpenPrompt: func() (prompt.Prompter, error) {
			return nil, errors.New("must not prompt")
		},
	})
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	lines := output(t, stdout)
	if len(lines) != 2 || lines[0]["kind"] != "component" || lines[1]["kind"] != "problem" {
		t.Fatalf("output = %#v", lines)
	}
	if !strings.Contains(fmt.Sprint(lines[1]["message"]), "not a record") {
		t.Errorf("problem = %#v", lines[1])
	}
}

// TestResolveEmitsAnAssetlistResolutionForAnInventoryComponent is the C2
// resolve round trip: the output names the inventory component and carries
// the saved answers only, not a shared component with an invented host or a
// scan.
func TestResolveEmitsAnAssetlistResolutionForAnInventoryComponent(t *testing.T) {
	input := `{"kind":"inventory-component","schema_version":1,"id":"C-002","type":"software","asset_id":"A-001","asset":{"id":"A-001","hostname":"web01.example.test"},"identity":{"asset_id":"A-001","product":"Example OS","version":"11"}}`
	script := &scriptedPrompt{choices: []int{1}}
	stdout, stderr, code := runResolve(t, input, app.ResolveOptions{
		Sources:    fakeSources(t, ambiguousSources, nil),
		OpenPrompt: func() (prompt.Prompter, error) { return script, nil },
	})
	if code != 0 {
		t.Fatalf("exit = %d, want 0\nstderr: %s", code, stderr)
	}
	lines := output(t, stdout)
	if len(lines) != 1 {
		t.Fatalf("output = %#v, want one resolution", lines)
	}
	resolution := lines[0]
	if resolution["kind"] != "assetcheck-resolution" || resolution["schema_version"] != float64(1) {
		t.Fatalf("kind = %#v", resolution)
	}
	if resolution["subject_id"] != "C-002" || resolution["product_id"] != "example-os" ||
		resolution["release"] != "11-23h2-e" {
		t.Errorf("saved answers = %#v", resolution)
	}
	for _, absent := range []string{"hostname", "ip", "scan", "asset"} {
		if _, ok := resolution[absent]; ok {
			t.Errorf("resolution invented %q: %#v", absent, resolution)
		}
	}
}

// TestResolveEmitsHardwareApprovalInResolution checks the approved_model
// decision travels in the same named record.
func TestResolveEmitsHardwareApprovalInResolution(t *testing.T) {
	input := `{"kind":"inventory-component","schema_version":1,"id":"C-002","type":"hardware","asset_id":"A-001","identity":{"asset_id":"A-001","manufacturer":"Example Networks","model":"Example Switch 2960"},"asset":{"id":"A-001","hostname":"sw01.example.test","type":"network-device"}}`
	script := &scriptedPrompt{yes: []bool{true}}
	stdout, _, code := runResolve(t, input, app.ResolveOptions{
		Sources:    fakeSources(t, matchedSources, nil),
		OpenPrompt: func() (prompt.Prompter, error) { return script, nil },
	})
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	lines := output(t, stdout)
	if len(lines) != 1 || lines[0]["kind"] != "assetcheck-resolution" ||
		lines[0]["subject_id"] != "C-002" || lines[0]["approved_model"] != "Example Switch 2960" {
		t.Fatalf("hardware resolution = %#v", lines)
	}
	if _, ok := lines[0]["hostname"]; ok {
		t.Errorf("hardware resolution invented a host: %#v", lines[0])
	}
}

// TestResolutionSchemaMatchesTheEmittedRecord keeps the published contract and
// the record from drifting while the C2 hand-off is versioned.
func TestResolutionSchemaMatchesTheEmittedRecord(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "schema", "assetcheck-resolution.schema.json"))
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
	for _, name := range []string{"kind", "schema_version", "subject_id"} {
		found := false
		for _, required := range schema.Required {
			found = found || required == name
		}
		if !found {
			t.Errorf("schema does not require %q", name)
		}
	}
	if schema.Properties["kind"].Const != "assetcheck-resolution" {
		t.Errorf("schema kind = %v", schema.Properties["kind"].Const)
	}
	if schema.Properties["schema_version"].Const != float64(1) {
		t.Errorf("schema version = %v", schema.Properties["schema_version"].Const)
	}
}

// TestResolveSendsTheInventorySubjectID checks the source query keeps the
// assetlist component id, so ambiguity is resolved against that subject.
func TestResolveSendsTheInventorySubjectID(t *testing.T) {
	var query map[string]any
	sources := &command.Sources{Command: "fake-sources", Run: func(_ context.Context, _ string, _ []string, stdin []byte) ([]byte, []byte, int, error) {
		if err := json.Unmarshal(bytes.SplitN(stdin, []byte("\n"), 2)[0], &query); err != nil {
			t.Fatalf("query: %v", err)
		}
		return []byte(ambiguousSources("q001")), nil, 0, nil
	}}
	input := `{"kind":"inventory-component","schema_version":1,"id":"C-002","type":"software","identity":{"product":"Example OS","version":"11"}}`
	script := &scriptedPrompt{choices: []int{1}}
	if _, _, code := runResolve(t, input, app.ResolveOptions{
		Sources:    sources,
		OpenPrompt: func() (prompt.Prompter, error) { return script, nil },
	}); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	if query["x-subject_id"] != "C-002" {
		t.Errorf("query = %#v, want the inventory subject id", query)
	}
}
