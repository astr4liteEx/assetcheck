package command

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/assetcheck/internal/evidence"
)

// Sources is the source platform as another program. It asks every lifecycle
// question in one local-only run, so a page of components is one process and
// no source is contacted.
type Sources struct {
	Command string
	Run     Runner
	Timeout time.Duration
}

// SourcesAnswer is one answer's raw record, or why there is not one.
type SourcesAnswer struct {
	Raw    []byte
	Status string
	Err    string
}

// Ask asks every question in one run. IDs must be unique; an answer is
// present for every query, and Err says why a question has no usable answer.
func (sources Sources) Ask(ctx context.Context, queries []evidence.SourcesQuery) (map[string]SourcesAnswer, error) {
	if sources.Command == "" {
		return nil, errors.New("no sources command was named")
	}
	if len(queries) == 0 {
		return map[string]SourcesAnswer{}, nil
	}
	seen := map[string]bool{}
	var in bytes.Buffer
	for i, query := range queries {
		if query.ID == "" || seen[query.ID] {
			return nil, fmt.Errorf("sources query %d has an empty or duplicate ID %q", i+1, query.ID)
		}
		seen[query.ID] = true
		identity := map[string]string{
			"manufacturer": query.Manufacturer,
			"model":        query.Model,
			"product":      query.Product,
			"version":      query.Version,
			"edition":      query.Edition,
			"build":        query.Build,
			"cpe":          query.CPE,
			"purl":         query.PURL,
			"product_id":   query.ProductID,
			"release":      query.Release,
		}
		for name, value := range identity {
			if value == "" {
				delete(identity, name)
			}
		}
		wire := map[string]any{
			"kind": "sources-subject", "schema_version": 1,
			"id": query.ID, "revision": "assetcheck-" + query.ID,
			"identity": identity,
		}
		if query.SubjectID != "" {
			wire["x-subject_id"] = query.SubjectID
		}
		if query.Revision != "" {
			wire["x-subject_revision"] = query.Revision
		}
		line, err := json.Marshal(wire)
		if err != nil {
			return nil, err
		}
		in.Write(line)
		in.WriteByte('\n')
	}
	timeout := sources.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	askCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	run := sources.Run
	if run == nil {
		run = Start
	}
	stdout, stderr, code, err := run(askCtx, sources.Command, []string{"query", "--offline"}, in.Bytes())
	if err != nil {
		return nil, fmt.Errorf("the sources command %q could not run: %v", sources.Command, err)
	}

	answers := map[string]SourcesAnswer{}
	message := map[int]string{}
	for rec, readErr := range record.Records(bytes.NewReader(stdout)) {
		if readErr != nil {
			continue
		}
		switch rec.Kind {
		case "sources-answer":
			var head struct {
				ID     string `json:"id"`
				Status string `json:"status"`
			}
			if json.Unmarshal(rec.Raw, &head) != nil || head.ID == "" {
				continue
			}
			answers[head.ID] = SourcesAnswer{Raw: append([]byte(nil), rec.Raw...), Status: head.Status}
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
			why = "sources gave no answer"
		}
		answers[query.ID] = SourcesAnswer{Err: why}
	}
	if len(answers) == 0 && code != 0 {
		return nil, fmt.Errorf("sources exited %d: %s", code, firstLine(string(stderr)))
	}
	return answers, nil
}
