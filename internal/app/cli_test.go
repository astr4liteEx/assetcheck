package app_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/astr4liteEx/assetcheck/internal/app"
)

func fakeKBCommand(t *testing.T, idsFile string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fake-kb.sh")
	script := `#!/bin/sh
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":"\([^"]*\)".*/\1/p')
  printf '{"kind":"kb-lifecycle-answer","schema_version":1,"id":"%s","outcome":"matched","product":{"id":"p","name":"Example Server"},"release":{"id":"8.5","evidence":{"eolFrom":"2030-01-01","latest":{"name":"8.5.63"}}}}\n' "$id"
  printf '%s\n' "$id" >> "$IDS_FILE"
done
`
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake kb: %v", err)
	}
	t.Setenv("IDS_FILE", idsFile)
	return path
}

func TestCLICheckWithAFakeCommand(t *testing.T) {
	idsFile := filepath.Join(t.TempDir(), "ids")
	kb := fakeKBCommand(t, idsFile)
	input := serverComponent + "\n" + serverComponent + "\n" + upstreamProblem + "\n"
	var stdout, stderr bytes.Buffer
	code := app.Run(context.Background(),
		[]string{"check", "--knowledgebase", kb, "--at", "2026-12-08T12:00:00Z"},
		strings.NewReader(input), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit = %d, want 0\nstderr: %s", code, stderr.String())
	}
	lines := output(t, stdout.String())
	if len(lines) != 3 || lines[0]["kind"] != "assetcycle-assessment" || lines[2]["kind"] != "problem" {
		t.Fatalf("output = %#v", lines)
	}
	ids, err := os.ReadFile(idsFile)
	if err != nil {
		t.Fatalf("read ids: %v", err)
	}
	unique := map[string]bool{}
	for _, id := range strings.Fields(string(ids)) {
		if id == "" || unique[id] {
			t.Fatalf("query IDs are not unique: %q", ids)
		}
		unique[id] = true
	}
	if len(unique) != 2 {
		t.Fatalf("ids = %q, want two", ids)
	}
}

func TestCLIResolveUsesSavedAnswers(t *testing.T) {
	input := `{"kind":"component","schema_version":1,"type":"software","product":"Example OS","version":"11","product_id":"example-os","release":"11-23h2-e"}`
	var stdout, stderr bytes.Buffer
	code := app.Run(context.Background(), []string{"resolve"},
		strings.NewReader(input), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit = %d, want 0\nstderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"product_id":"example-os"`) {
		t.Errorf("output = %s", stdout.String())
	}
}

func TestCLICheckRejectsArguments(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := app.Run(context.Background(), []string{"check", "extra"},
		strings.NewReader(""), &stdout, &stderr)
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
}

func TestCLICheckDescribeNamesItsRole(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := app.Run(context.Background(), []string{"check", "--describe"},
		strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit = %d\nstderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"roles":["filter"]`) ||
		!strings.Contains(stdout.String(), `"assetcycle-assessment"`) {
		t.Errorf("description = %s", stdout.String())
	}
}
