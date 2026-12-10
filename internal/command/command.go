// Package command runs another program as an evidence source. The runner is
// a function so tests inject a fake command; the real runner uses os/exec and
// asks kb or vulnx in batches, never one process per component.
package command

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/assetcheck/internal/evidence"
)

// Runner runs one program. err is only for failing to start or wait; a
// non-zero exit is returned in code, with the streams. Tests replace it with
// a fake command.
type Runner func(ctx context.Context, name string, args []string, stdin []byte) (stdout, stderr []byte, code int, err error)

// Start runs the named program. It is the real Runner.
func Start(ctx context.Context, name string, args []string, stdin []byte) ([]byte, []byte, int, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		return stdout.Bytes(), stderr.Bytes(), 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return stdout.Bytes(), stderr.Bytes(), exitErr.ExitCode(), nil
	}
	return stdout.Bytes(), stderr.Bytes(), 0, err
}

// KB is the kb command as another program. It asks every question in one run,
// so a page of components is one process rather than one per component.
type KB struct {
	Command string
	Run     Runner
	Timeout time.Duration
}

// KBAnswer is kb's answer to one question, or why there is not one. Outcome
// is empty when Err says the question failed.
type KBAnswer struct {
	Raw     []byte
	Outcome string
	Err     string
}

type wireQuery struct {
	Kind          string `json:"kind"`
	SchemaVersion int    `json:"schema_version"`
	evidence.KBQuery
}

// Ask asks every question in one run. IDs must be unique; an answer is
// present for every query, and Err says why a question has no usable answer.
// Only failing to run the command at all is an error for the whole call.
func (kb KB) Ask(ctx context.Context, queries []evidence.KBQuery) (map[string]KBAnswer, error) {
	if kb.Command == "" {
		return nil, errors.New("no kb command was named")
	}
	if len(queries) == 0 {
		return map[string]KBAnswer{}, nil
	}
	seen := map[string]bool{}
	var in bytes.Buffer
	for i, query := range queries {
		if query.ID == "" || seen[query.ID] {
			return nil, fmt.Errorf("kb query %d has an empty or duplicate ID %q", i+1, query.ID)
		}
		seen[query.ID] = true
		line, err := json.Marshal(wireQuery{Kind: "kb-lifecycle-query", SchemaVersion: 1, KBQuery: query})
		if err != nil {
			return nil, err
		}
		in.Write(line)
		in.WriteByte('\n')
	}
	timeout := kb.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	askCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	run := kb.Run
	if run == nil {
		run = Start
	}
	stdout, stderr, code, err := run(askCtx, kb.Command, []string{"lifecycle", "get", "--queries-jsonl"}, in.Bytes())
	if err != nil {
		return nil, fmt.Errorf("the kb command %q could not run: %v", kb.Command, err)
	}

	answers := map[string]KBAnswer{}
	message := map[int]string{}
	for rec, readErr := range record.Records(bytes.NewReader(stdout)) {
		if readErr != nil {
			continue
		}
		switch rec.Kind {
		case "kb-lifecycle-answer":
			var head struct {
				ID      string `json:"id"`
				Outcome string `json:"outcome"`
			}
			if json.Unmarshal(rec.Raw, &head) != nil || head.ID == "" {
				continue
			}
			answers[head.ID] = KBAnswer{Raw: append([]byte(nil), rec.Raw...), Outcome: head.Outcome}
		case record.KindProblem:
			var problem struct {
				Line    int    `json:"line"`
				Message string `json:"message"`
			}
			if json.Unmarshal(rec.Raw, &problem) == nil && problem.Message != "" {
				message[problem.Line] = problem.Message
			}
		}
	}
	for i := range queries {
		query := queries[i]
		if _, ok := answers[query.ID]; ok {
			continue
		}
		why := message[i+1]
		if why == "" {
			why = "kb gave no answer"
		}
		answers[query.ID] = KBAnswer{Err: why}
	}
	if len(answers) == 0 && code != 0 {
		return nil, fmt.Errorf("kb exited %d: %s", code, firstLine(string(stderr)))
	}
	return answers, nil
}

func firstLine(text string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(text), "\n")
	line = strings.TrimSpace(line)
	if line == "" {
		return "it failed without saying why"
	}
	return line
}

// Vulnx is the vulnx command as another program. It asks about every CPE in
// batches of at most fifty, which is the service's limit without --full.
type Vulnx struct {
	Command string
	Run     Runner
	Timeout time.Duration
	Batch   int
}

// VulnxItem is one report item, kept as JSON so the evidence adapter reads
// the real wire shape.
type VulnxItem struct {
	Raw []byte
}

type vulnxReport struct {
	Items []json.RawMessage `json:"items"`
}

type vulnxHead struct {
	Input string `json:"input"`
}

// Scan asks about every CPE and returns the report item for each one it
// answered. Duplicates are asked once. A failed batch is the whole call's
// error; the caller reports it, and no partial answer becomes clean evidence.
func (v Vulnx) Scan(ctx context.Context, cpes []string) (map[string]VulnxItem, error) {
	if v.Command == "" {
		return nil, errors.New("no vulnx command was named")
	}
	unique := slices.Compact(slices.Sorted(slices.Values(cpes)))
	unique = slices.DeleteFunc(unique, func(cpe string) bool { return cpe == "" })
	out := map[string]VulnxItem{}
	if len(unique) == 0 {
		return out, nil
	}
	batch := v.Batch
	if batch <= 0 {
		batch = 50
	}
	for start := 0; start < len(unique); start += batch {
		end := min(start+batch, len(unique))
		items, err := v.ask(ctx, unique[start:end])
		if err != nil {
			return nil, err
		}
		for cpe, item := range items {
			out[cpe] = item
		}
	}
	return out, nil
}

func (v Vulnx) ask(ctx context.Context, cpes []string) (map[string]VulnxItem, error) {
	var in bytes.Buffer
	for _, cpe := range cpes {
		in.WriteString(cpe)
		in.WriteByte('\n')
	}
	timeout := v.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Minute
	}
	askCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	run := v.Run
	if run == nil {
		run = Start
	}
	args := []string{"scan", "--json", "--silent", "--disable-update-check", "--no-color", "--list", "/dev/stdin"}
	stdout, stderr, code, err := run(askCtx, v.Command, args, in.Bytes())
	if err != nil {
		return nil, fmt.Errorf("the vulnx command %q could not run: %v", v.Command, err)
	}
	if code != 0 {
		return nil, fmt.Errorf("vulnx exited %d: %s", code, firstLine(string(stderr)))
	}
	var report vulnxReport
	if err := json.Unmarshal(stdout, &report); err != nil {
		return nil, fmt.Errorf("vulnx did not print a readable report: %v", err)
	}
	items := map[string]VulnxItem{}
	for _, raw := range report.Items {
		var head vulnxHead
		if json.Unmarshal(raw, &head) != nil || head.Input == "" {
			continue
		}
		items[head.Input] = VulnxItem{Raw: append([]byte(nil), raw...)}
	}
	return items, nil
}

// ReportFor writes a one-item vulnx report for the evidence adapter to read.
func ReportFor(item VulnxItem) ([]byte, error) {
	if item.Raw == nil {
		return nil, errors.New("vulnx did not report on it")
	}
	out := []byte(`{"items":[`)
	out = append(out, item.Raw...)
	out = append(out, ']', '}')
	if !json.Valid(out) {
		return nil, errors.New("vulnx printed an unreadable item")
	}
	return out, nil
}
