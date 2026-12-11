package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/astr4liteEx/chainkit/cpe"
	"github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/assetcheck/internal/assessment"
	"github.com/astr4liteEx/assetcheck/internal/command"
	"github.com/astr4liteEx/assetcheck/internal/evidence"
	"github.com/astr4liteEx/assetcheck/internal/judge"
)

// CheckOptions is what a check invocation was given. A nil source means it
// was not asked; check never prompts and never contacts a service on its own.
type CheckOptions struct {
	Now     time.Time
	Sources *command.Sources
	Vulnx   *command.Vulnx
}

// Check reads components and observations, judges every component and writes
// one assessment for each. Other kinds pass through unchanged, and every
// upstream problem is passed through without changing the exit status. The
// exit status is 1 only when check found a problem of its own.
func Check(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer, opts CheckOptions) int {
	items := readAll(stdin, "-")
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	subjects := make([]subject, 0)
	subjectItem := make([]int, 0)
	for i, it := range items {
		if it.subject != nil {
			subjects = append(subjects, *it.subject)
			subjectItem = append(subjectItem, i)
		}
	}
	observations := allObservations(items)
	byComponent := observationsByComponent(items)

	var own []record.Problem
	for _, it := range items {
		if it.problem != nil {
			own = append(own, *it.problem)
		}
	}

	sourceQueries, sourceBySubject := planSources(subjects, opts.Sources != nil)
	sourceAnswers, sourceErr := map[string]command.SourcesAnswer{}, error(nil)
	if opts.Sources != nil && len(sourceQueries) > 0 {
		sourceAnswers, sourceErr = opts.Sources.Ask(ctx, sourceQueries)
	}
	vulnxCPEs, vulnxEligible := planVulnx(subjects)
	vulnxItems := map[string]command.VulnxItem{}
	vulnxReady := opts.Vulnx != nil
	if opts.Vulnx != nil && len(vulnxCPEs) > 0 {
		items, err := opts.Vulnx.Scan(ctx, vulnxCPEs)
		if err != nil {
			own = append(own, *problem("-", 0, "source", "%v", err))
			vulnxReady = false
		} else {
			vulnxItems = items
		}
	}

	assessments := make([]assessment.Assessment, len(subjects))
	for i, component := range subjects {
		related := relatedObservations(component, observations, byComponent)
		request := evidence.Request{
			Subject:      component.component,
			Observations: related,
		}
		sources := []evidence.Source{evidence.Scanner{}}
		if queries := sourceBySubject[i]; len(queries) > 0 {
			answer := chooseSourcesAnswer(queries, sourceAnswers)
			sources = append(sources, evidence.Sources{
				Lookup: func(context.Context, evidence.SourcesQuery) ([]byte, error) {
					if sourceErr != nil {
						return nil, sourceErr
					}
					if answer.Err != "" {
						return nil, errors.New(answer.Err)
					}
					if answer.Raw == nil {
						return nil, errors.New("sources gave no answer")
					}
					return answer.Raw, nil
				},
				Query: func(record.Component, string) evidence.SourcesQuery { return queries[0] },
			})
		} else if opts.Sources != nil && needsModelApproval(component.component) {
			own = append(own, warning("-", 0, "resolve",
				"the hardware model %q was not approved for a sources lookup; resolve can save the approval", component.component.Model))
		}
		if vulnxReady && vulnxEligible[i] {
			cpe := component.component.CPE
			sources = append(sources, evidence.Vulnx{
				Scan: func(context.Context, []string) ([]byte, error) {
					item, ok := vulnxItems[cpe]
					if !ok {
						return nil, errors.New("vulnx did not report on it")
					}
					return command.ReportFor(item)
				},
			})
		}
		result := evidence.Collect(ctx, request, sources...)
		for _, sourceProblem := range result.Problems {
			own = append(own, *problem("-", 0, "source", "%s: %s", sourceProblem.Source, sourceProblem.Message))
		}
		verdict := judge.Judge(component.component, result.Evidence, now)
		if len(verdict.Reasons) == 0 {
			// The judge always adds a reason, but the record contract is
			// minItems 1: do not let a future branch emit an empty array.
			verdict.Reasons = []string{"there is not enough information to conclude"}
		}
		emitted := assessment.Assessment{
			Kind: assessment.Kind, SchemaVersion: assessment.SchemaVersion,
			SubjectID: component.id, Subject: component.component,
			Asset: component.asset,
			Evidence: &assessment.Evidence{
				Observations: append([]record.Observation{}, related...),
			},
			Support:  supportEvidence(result.Evidence.Lifecycle),
			Vulnx:    vulnxSummary(component.component.CPE, result.Evidence.Vulnerabilities, now),
			Outdated: verdict.Outdated, Unsupported: verdict.Unsupported,
			Action: verdict.Action, Latest: verdict.Latest, Reasons: verdict.Reasons,
			AssessedAt: now.UTC().Format(time.RFC3339),
		}
		if err := emitted.Validate(); err != nil {
			own = append(own, *problem("-", 0, "assessment", "%v", err))
		}
		assessments[i] = emitted
	}

	next := 0
	failed := false
	for _, it := range items {
		switch {
		case it.subject != nil:
			if err := record.Emit(stdout, assessments[next]); err != nil {
				fmt.Fprintf(stderr, "assetcheck: write assessment: %v\n", err)
				return 1
			}
			next++
		case it.observation != nil:
			// The scanner sighting is evidence; it is not echoed back.
		case it.raw != nil:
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
		if p.Level == record.Error {
			failed = true
		}
	}
	if failed {
		return 1
	}
	return 0
}

// supportEvidence keeps the lifecycle evidence a source answered with. A
// source that gave only a latest version, or no source at all, leaves no
// support object: the summary must not turn it into an EoL date.
func supportEvidence(lifecycle *judge.Lifecycle) *assessment.Support {
	if lifecycle == nil {
		return nil
	}
	support := &assessment.Support{
		Phase:        lifecycle.Phase,
		Ends:         lifecycle.SupportEnds,
		Extended:     lifecycle.ExtendedPhase,
		ExtendedEnds: lifecycle.ExtendedEnds,
	}
	if support.Phase == "" && support.Ends == "" &&
		support.Extended == "" && support.ExtendedEnds == "" {
		return nil
	}
	return support
}

// vulnxSummary keeps the vulnerability source's answer when it had one. A
// source that was not asked, or that did not know the version, leaves the
// member out; the summary then says "not checked", not "none".
func vulnxSummary(cpe string, vulnerabilities *judge.Vulnerabilities, now time.Time) *assessment.VulnerabilitySummary {
	if vulnerabilities == nil {
		return nil
	}
	summary := &assessment.VulnerabilitySummary{
		CheckedAt:      now.UTC().Format(time.RFC3339),
		CPE:            cpe,
		Status:         vulnerabilities.Status,
		Seen:           vulnerabilities.Seen,
		Total:          vulnerabilities.Matching,
		Undetermined:   vulnerabilities.Undetermined,
		WorstSeverity:  vulnerabilities.WorstSeverity,
		KnownExploited: append([]string(nil), vulnerabilities.KnownExploited...),
		FixedVersion:   vulnerabilities.FixedVersion,
		Error:          vulnerabilities.Error,
	}
	for _, cve := range vulnerabilities.Top {
		summary.Top = append(summary.Top, assessment.CVE{
			ID: cve.ID, Name: cve.Name, Severity: cve.Severity, CVSS: cve.CVSS,
			KnownExploited: cve.KnownExploited, PublicExploit: cve.PublicExploit,
		})
	}
	return summary
}

// planSources builds one lifecycle question for each component whose saved
// answers and identity make a lookup possible. Sources matches the identity
// against its stored subject; assetcheck sends the inventory id when the input
// had one. Hardware without an approved model is left out: check must not send
// it without resolve's answer.
func planSources(subjects []subject, asked bool) ([]evidence.SourcesQuery, map[int][]evidence.SourcesQuery) {
	if !asked {
		return nil, nil
	}
	var queries []evidence.SourcesQuery
	bySubject := map[int][]evidence.SourcesQuery{}
	for i, component := range subjects {
		if !lookupable(component.component) {
			continue
		}
		query := sourcesQueryFor(component, fmt.Sprintf("q%03d", len(queries)+1))
		queries = append(queries, query)
		bySubject[i] = append(bySubject[i], query)
	}
	return queries, bySubject
}

// chooseSourcesAnswer keeps the answer for the component's question. Sources
// asks one identity per component, so the first answer is the only one.
func chooseSourcesAnswer(queries []evidence.SourcesQuery, answers map[string]command.SourcesAnswer) command.SourcesAnswer {
	for _, query := range queries {
		if answer, ok := answers[query.ID]; ok {
			return answer
		}
	}
	return command.SourcesAnswer{Err: "sources gave no answer"}
}

// lookupable says whether a component has something specific enough to ask
// sources about. A hardware model must be approved first.
func lookupable(component record.Component) bool {
	if component.Type == record.ComponentHardware {
		if component.ProductID != "" {
			return true
		}
		return component.Model != "" && extraString(component.Extra, "approved_model") == component.Model
	}
	cpeOK := false
	if component.CPE != "" {
		_, cpeOK = cpe.ProductKey(component.CPE)
	}
	if component.Product == "" && component.ProductID == "" && !cpeOK {
		return false
	}
	return component.Version != "" || component.Release != "" || component.Build != ""
}

func needsModelApproval(component record.Component) bool {
	return component.Type == record.ComponentHardware && component.ProductID == "" &&
		component.Model != "" && extraString(component.Extra, "approved_model") != component.Model
}

// planVulnx lists the CPEs vulnx can scan: a software component with both a
// CPE and the version the report must match.
func planVulnx(subjects []subject) ([]string, []bool) {
	eligible := make([]bool, len(subjects))
	var cpes []string
	for i, component := range subjects {
		if component.component.Type == record.ComponentHardware ||
			component.component.CPE == "" || component.component.Version == "" {
			continue
		}
		if _, ok := cpe.ProductKey(component.component.CPE); !ok {
			continue
		}
		eligible[i] = true
		cpes = append(cpes, component.component.CPE)
	}
	return cpes, eligible
}

func reportProblem(w io.Writer, p record.Problem) {
	where := ""
	if p.Path != "" {
		where = p.Path
		if p.Line > 0 {
			where = fmt.Sprintf("%s:%d", p.Path, p.Line)
		}
		where += ": "
	}
	fmt.Fprintf(w, "assetcheck: %s%s\n", where, p.Message)
}

func warning(path string, line int, rule, format string, args ...any) record.Problem {
	p := problem(path, line, rule, format, args...)
	p.Level = record.Warning
	return *p
}
