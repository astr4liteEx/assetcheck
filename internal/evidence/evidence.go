// Package evidence gathers scanner, kb and vulnx evidence for one component
// and turns it into the judge's evidence. The split is deliberate: lifecycle
// and vulnerability answers are version-derived, while scanner observations
// are direct claims about the host. The judge keeps that distinction when it
// applies back-porting.
//
// A source that was not asked is left out of Collect's list. A source that
// was asked but knows nothing returns no evidence and no error: that is
// unknown, not a negative claim. A source failure is recorded separately and
// never becomes evidence against the component.
package evidence

import (
	"context"
	"fmt"
	"slices"

	"github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/assetcheck/internal/judge"
)

// Request is one component and the scanner sightings already related to it
// by the inventory. A source uses only the parts it needs; the observations
// must concern Subject.
type Request struct {
	Subject      record.Component
	Observations []record.Observation
}

// Source is one provider of evidence. Gather returns only what the source
// knows. A zero Evidence with a nil error means the source was asked and had
// no usable answer; callers must not read that as "supported" or "clean". A
// non-nil error means the lookup failed.
type Source interface {
	Name() string
	Gather(context.Context, Request) (judge.Evidence, error)
}

// Problem is a source failure that is not already part of the judge's
// evidence. The check command reports these; they are not findings.
type Problem struct {
	Source  string
	Message string
}

// Result is merged evidence plus the failures that the judge does not carry.
type Result struct {
	Evidence judge.Evidence
	Problems []Problem
}

// Collect asks each source once, in order. Omitting a source means it was not
// asked. A kb failure is placed in LookupError, where the judge expects it and
// where it is explicitly not a contrary support claim. Other failures are
// Problems. Collect never lets one source's failure erase another's evidence.
func Collect(ctx context.Context, request Request, sources ...Source) Result {
	var result Result
	for _, source := range sources {
		if source == nil {
			continue
		}
		name := source.Name()
		evidence, err := source.Gather(ctx, request)
		if err != nil {
			if isLifecycleSource(name) {
				addLookupError(&result.Evidence, err)
			} else {
				result.Problems = append(result.Problems, Problem{Source: name, Message: err.Error()})
			}
			continue
		}
		merge(&result, name, evidence)
	}
	slices.Sort(result.Evidence.Candidates)
	result.Evidence.Candidates = slices.Compact(result.Evidence.Candidates)
	return result
}

// merge adds one source's answer. The judge has one lifecycle and one
// vulnerability field, so a second answer for either is reported rather than
// silently preferred.
func merge(result *Result, name string, evidence judge.Evidence) {
	if evidence.Lifecycle != nil {
		if result.Evidence.Lifecycle == nil {
			result.Evidence.Lifecycle = evidence.Lifecycle
		} else {
			result.Problems = append(result.Problems, Problem{
				Source:  name,
				Message: "more than one source answered the lifecycle question; the first answer was kept",
			})
		}
	}
	if evidence.Vulnerabilities != nil {
		if result.Evidence.Vulnerabilities == nil {
			result.Evidence.Vulnerabilities = evidence.Vulnerabilities
		} else {
			result.Problems = append(result.Problems, Problem{
				Source:  name,
				Message: "more than one source answered the vulnerability question; the first answer was kept",
			})
		}
	}
	result.Evidence.Observations = append(result.Evidence.Observations, evidence.Observations...)
	result.Evidence.Candidates = append(result.Evidence.Candidates, evidence.Candidates...)
	result.Evidence.Notes = append(result.Evidence.Notes, evidence.Notes...)
	if evidence.LookupError != "" {
		addLookupError(&result.Evidence, fmt.Errorf("%s", evidence.LookupError))
	}
}

// isLifecycleSource keeps a lifecycle lookup failure in the judge's
// LookupError, where it is a reason and not a contrary support claim. The
// source platform replaces kb in 03.6; the old name stays accepted for tests
// and for callers that still wrap the old adapter.
func isLifecycleSource(name string) bool { return name == "kb" || name == "sources" }

func addLookupError(evidence *judge.Evidence, err error) {
	if evidence.LookupError == "" {
		evidence.LookupError = err.Error()
		return
	}
	evidence.LookupError += "; " + err.Error()
}
