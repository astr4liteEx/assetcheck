package app

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/assetcheck/internal/command"
	"github.com/astr4liteEx/assetcheck/internal/evidence"
	"github.com/astr4liteEx/assetcheck/internal/prompt"
)

// resolutionKind is the record resolve emits for an inventory component. It
// names the component and the answers to save; it carries no host or scan.
const resolutionKind = "assetcheck-resolution"

// resolutionSchemaVersion is the version of that kind.
const resolutionSchemaVersion = 1

// resolution is one set of answers for one assetlist component. Empty answers
// are omitted, and a component with no answer produces no record.
type resolution struct {
	Kind          string `json:"kind"`
	SchemaVersion int    `json:"schema_version,omitzero"`
	SubjectID     string `json:"subject_id"`
	ProductID     string `json:"product_id,omitzero"`
	Release       string `json:"release,omitzero"`
	ApprovedModel string `json:"approved_model,omitzero"`
}

func (resolution) RecordKind() string       { return resolutionKind }
func (resolution) RecordSchemaVersion() int { return resolutionSchemaVersion }

// ResolveOptions is what a resolve invocation was given. Sources is the only
// source it asks; OpenPrompt is replaced in tests and defaults to the
// controlling terminal.
type ResolveOptions struct {
	Sources    *command.Sources
	OpenPrompt func() (prompt.Prompter, error)
}

// Resolve asks the questions check must never ask: which product kb meant,
// and whether a hardware model may be sent to kb. The answers are written on
// the component records it emits, so a later check finds them and does not
// ask again. Without a terminal an unanswered question is a clear failure,
// never a guess.
func Resolve(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer, opts ResolveOptions) int {
	items := readAll(stdin, "-")
	subjects := make([]subject, 0)
	for _, it := range items {
		if it.subject != nil {
			subjects = append(subjects, *it.subject)
		}
	}
	resolved := make([]record.Component, len(subjects))
	for i, component := range subjects {
		resolved[i] = component.component
	}

	openPrompt := opts.OpenPrompt
	if openPrompt == nil {
		openPrompt = prompt.Open
	}
	var asker prompt.Prompter
	promptErr := error(nil)
	terminalTried := false
	terminal := func() (prompt.Prompter, error) {
		if terminalTried {
			return asker, promptErr
		}
		terminalTried = true
		asker, promptErr = openPrompt()
		return asker, promptErr
	}

	var own []record.Problem
	failed := false
	for _, it := range items {
		if it.problem != nil {
			own = append(own, *it.problem)
		}
	}

	approve := func(index int) error {
		component := resolved[index]
		if !needsModelApproval(component) {
			return nil
		}
		t, err := terminal()
		if err != nil {
			return noninteractive(component, "approve the hardware model %q for a lifecycle source lookup", component.Model)
		}
		yes, err := t.Yes(fmt.Sprintf("Send the hardware model %q to the lifecycle source?", component.Model))
		if err != nil {
			return fmt.Errorf("read the hardware approval: %w", err)
		}
		if yes {
			component.Extra = withExtra(component.Extra, "approved_model", component.Model)
			resolved[index] = component
		}
		return nil
	}

	if opts.Sources != nil {
		for i, component := range resolved {
			if component.Type != record.ComponentHardware {
				continue
			}
			if err := approve(i); err != nil {
				own = append(own, *problem("-", 0, "resolve", "%v", err))
				failed = true
			}
		}
	}

	queries, queryOwner := planResolveQueries(subjects, resolved, opts.Sources != nil)
	answers := map[string]command.SourcesAnswer{}
	if opts.Sources != nil && len(queries) > 0 && !failed {
		var err error
		answers, err = opts.Sources.Ask(ctx, queries)
		if err != nil {
			own = append(own, *problem("-", 0, "source", "%v", err))
			failed = true
		}
	}

	for i := range resolved {
		if failed {
			break
		}
		queries, ok := queryOwner[i]
		if !ok {
			continue
		}
		answer := chooseSourcesAnswer(queries, answers)
		if answer.Raw == nil || answer.Err != "" {
			why := "sources gave no answer"
			if answer.Err != "" {
				why = answer.Err
			}
			own = append(own, *problem("-", 0, "source", "sources: %s", why))
			failed = true
			continue
		}
		choices, err := evidence.ParseSourceCandidates(answer.Raw)
		if err != nil {
			own = append(own, *problem("-", 0, "source", "%v", err))
			failed = true
			continue
		}
		if len(choices) == 0 {
			continue
		}
		if narrowed := narrowSourceByEdition(resolved[i], choices); len(narrowed) == 1 {
			choices = narrowed
		}
		chosen := 0
		answered := len(choices) == 1
		if len(choices) > 1 {
			t, err := terminal()
			if err != nil {
				own = append(own, *problem("-", 0, "resolve", "%v",
					noninteractive(resolved[i], "choose between the lifecycle source's %d possible matches", len(choices))))
				failed = true
				continue
			}
			options := make([]string, len(choices))
			for n, choice := range choices {
				options[n] = choice.Display()
			}
			chosen, answered, err = t.Choose(fmt.Sprintf("%s has %d possible matches:", label(resolved[i]), len(choices)), options)
			if err != nil {
				own = append(own, *problem("-", 0, "resolve", "read the product choice: %v", err))
				failed = true
				continue
			}
		}
		if !answered {
			continue
		}
		if chosen < 0 || chosen >= len(choices) {
			own = append(own, *problem("-", 0, "resolve", "the product choice %d is not one of the %d matches", chosen+1, len(choices)))
			failed = true
			continue
		}
		applySourceCandidate(&resolved[i], choices[chosen])
	}

	if failed {
		for _, it := range items {
			if it.subject == nil && it.observation == nil && it.raw != nil {
				if err := emitRaw(stdout, it.raw); err != nil {
					fmt.Fprintf(stderr, "assetcheck: write record: %v\n", err)
					return 1
				}
			}
		}
		for _, p := range own {
			if err := record.Emit(stdout, p); err != nil {
				fmt.Fprintf(stderr, "assetcheck: write problem: %v\n", err)
				return 1
			}
			reportProblem(stderr, p)
		}
		return 1
	}

	next := 0
	for _, it := range items {
		switch {
		case it.subject != nil:
			if it.subject.id != "" {
				if answer := resolutionFor(it.subject.id, resolved[next]); answer != nil {
					if err := record.Emit(stdout, answer); err != nil {
						fmt.Fprintf(stderr, "assetcheck: write resolution: %v\n", err)
						return 1
					}
				}
			} else if err := record.Emit(stdout, resolved[next]); err != nil {
				fmt.Fprintf(stderr, "assetcheck: write component: %v\n", err)
				return 1
			}
			next++
		case it.observation != nil:
			// The sighting is already the inventory's evidence; resolve only
			// saves answers and must not make import invent a scan for it.
		case it.raw != nil:
			if err := emitRaw(stdout, it.raw); err != nil {
				fmt.Fprintf(stderr, "assetcheck: write record: %v\n", err)
				return 1
			}
		}
	}
	failed = false
	for _, p := range own {
		if err := record.Emit(stdout, p); err != nil {
			fmt.Fprintf(stderr, "assetcheck: write problem: %v\n", err)
			return 1
		}
		reportProblem(stderr, p)
		if p.Level == record.Error {
			failed = true
		}
	}
	if failed {
		return 1
	}
	return 0
}

// resolutionFor turns one resolved component into the record assetlist
// import understands. A component with nothing saved emits no record.
func resolutionFor(subjectID string, component record.Component) *resolution {
	answer := &resolution{
		Kind: resolutionKind, SchemaVersion: resolutionSchemaVersion,
		SubjectID:     subjectID,
		ProductID:     component.ProductID,
		Release:       component.Release,
		ApprovedModel: extraString(component.Extra, "approved_model"),
	}
	if answer.ProductID == "" && answer.Release == "" && answer.ApprovedModel == "" {
		return nil
	}
	return answer
}

// planResolveQueries asks about software whose product is not saved yet and
// about hardware whose model was approved (or whose product ID is saved).
func planResolveQueries(subjects []subject, components []record.Component, asked bool) ([]evidence.SourcesQuery, map[int][]evidence.SourcesQuery) {
	if !asked {
		return nil, nil
	}
	var queries []evidence.SourcesQuery
	owner := map[int][]evidence.SourcesQuery{}
	for i, component := range components {
		if component.Type == record.ComponentHardware {
			if component.ProductID == "" && extraString(component.Extra, "approved_model") != component.Model {
				continue
			}
			if component.ProductID == "" && component.Model == "" {
				continue
			}
		} else {
			if component.ProductID != "" || !lookupable(component) {
				continue
			}
		}
		id := ""
		if i < len(subjects) {
			id = subjects[i].id
		}
		query := sourcesQueryFor(subject{component: component, id: id}, fmt.Sprintf("q%03d", len(queries)+1))
		queries = append(queries, query)
		owner[i] = append(owner[i], query)
	}
	return queries, owner
}

// narrowSourceByEdition keeps the candidates whose release names the
// component's edition, as Windows 11's 11-23h2-e does for Enterprise.
func narrowSourceByEdition(component record.Component, choices []evidence.SourceCandidate) []evidence.SourceCandidate {
	edition := strings.ToLower(strings.TrimSpace(component.Edition))
	if edition == "" {
		return nil
	}
	initial := edition[:1]
	var out []evidence.SourceCandidate
	for _, choice := range choices {
		if choice.Release == "" {
			continue
		}
		for _, part := range strings.Split(strings.ToLower(choice.Release), "-") {
			if part == initial {
				out = append(out, choice)
				break
			}
		}
	}
	return out
}

func applySourceCandidate(component *record.Component, choice evidence.SourceCandidate) {
	if choice.ProductID != "" {
		component.ProductID = choice.ProductID
	}
	if choice.Release != "" {
		component.Release = choice.Release
	}
}

// label names the component in a question without relying on a stored ID.
func label(component record.Component) string {
	if component.Type == record.ComponentHardware {
		if component.Model != "" {
			return component.Model
		}
		return "the hardware"
	}
	if component.Product != "" {
		if component.Version != "" {
			return component.Product + " " + component.Version
		}
		return component.Product
	}
	return "the component"
}

func noninteractive(component record.Component, format string, args ...any) error {
	why := fmt.Sprintf(format, args...)
	return fmt.Errorf("%s: %s, but there is no terminal; run resolve on a terminal or save the answer on the component first",
		label(component), why)
}
