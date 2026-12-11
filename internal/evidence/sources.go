package evidence

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/assetcheck/internal/judge"
)

// SourcesQuery is one lifecycle question for the source platform. The ID is
// local to the batch. SubjectID is the inventory identity when the input had
// one; the source store looks it up or falls back to the identity facets.
type SourcesQuery struct {
	ID           string
	SubjectID    string
	Revision     string
	Manufacturer string
	Model        string
	Product      string
	Version      string
	Edition      string
	Build        string
	CPE          string
	PURL         string
	ProductID    string
	Release      string
}

// Sources adapts a sources-answer record. Lookup returns one answer's JSON;
// nil means the source was not asked. Query replaces the default question for
// a batched caller.
type Sources struct {
	Lookup func(context.Context, SourcesQuery) ([]byte, error)
	Query  func(record.Component, string) SourcesQuery
}

func (Sources) Name() string { return "sources" }

// sourceAnswer is the part of a sources-answer this adapter reads. A fact's
// value is kept raw so eol_date and support_status keep their source types.
type sourceAnswer struct {
	ID         string            `json:"id"`
	Status     string            `json:"status"`
	SubjectID  string            `json:"subject_id"`
	Reason     string            `json:"reason"`
	Facts      []sourceFact      `json:"facts"`
	Matches    []sourceMatch     `json:"matches"`
	Candidates []sourceCandidate `json:"candidates"`
}

type sourceFact struct {
	ID        string          `json:"id"`
	Predicate string          `json:"predicate"`
	Value     json.RawMessage `json:"value"`
	Unit      string          `json:"unit"`
	AsOf      string          `json:"as_of"`
	Extra     json.RawMessage `json:"-"`
}

type sourceMatch struct {
	ID       string   `json:"id"`
	Tier     int      `json:"tier"`
	Status   string   `json:"status"`
	Reasons  []string `json:"reasons"`
	EntityID string   `json:"source_entity_id"`
}

type sourceCandidate struct {
	EntityID   string   `json:"entity_id"`
	Name       string   `json:"name"`
	Version    string   `json:"version"`
	Release    string   `json:"release"`
	CPE        string   `json:"cpe"`
	ProductID  string   `json:"product_id"`
	MatchID    string   `json:"match_id"`
	Confidence string   `json:"confidence"`
	Reasons    []string `json:"reasons"`
}

// SourceCandidate is one product/release choice in an ambiguous answer. The
// product ID and release are what resolve can save on the inventory
// component.
type SourceCandidate struct {
	EntityID   string
	Name       string
	Version    string
	Release    string
	CPE        string
	ProductID  string
	MatchID    string
	Confidence string
}

func (c SourceCandidate) Display() string {
	name := firstNonEmpty(c.ProductID, c.Name, c.EntityID)
	if c.Release != "" {
		return name + "/" + c.Release
	}
	if c.Version != "" && c.Version != c.Release {
		return name + "/" + c.Version
	}
	return name
}

func (sources Sources) Gather(ctx context.Context, request Request) (judge.Evidence, error) {
	if sources.Lookup == nil {
		return judge.Evidence{}, nil
	}
	query := SourcesQuery{}
	if sources.Query != nil {
		query = sources.Query(request.Subject, "")
	}
	raw, err := sources.Lookup(ctx, query)
	if err != nil {
		return judge.Evidence{}, err
	}
	answer, err := sourcesEvidence(raw)
	if err != nil {
		return judge.Evidence{}, err
	}
	return answer, nil
}

func sourcesEvidence(raw []byte) (judge.Evidence, error) {
	var answer sourceAnswer
	if err := json.Unmarshal(raw, &answer); err != nil {
		return judge.Evidence{}, fmt.Errorf("sources did not print a readable answer: %v", err)
	}
	switch answer.Status {
	case "error":
		return judge.Evidence{}, errors.New(firstNonEmpty(answer.Reason, "sources could not answer"))
	case "ambiguous":
		names := sourceCandidateNames(answer.Candidates)
		if len(names) == 0 {
			return judge.Evidence{}, nil
		}
		return judge.Evidence{Candidates: names}, nil
	case "matched":
		// A matched answer is the only status whose facts are current.
		if lifecycle := lifecycleFromFacts(answer.Facts); lifecycle != nil {
			return judge.Evidence{Lifecycle: lifecycle}, nil
		}
		return judge.Evidence{}, nil
	case "stale", "offline":
		return judge.Evidence{Notes: []string{lifecycleNote(answer)}}, nil
	case "unmatched":
		return judge.Evidence{Notes: []string{"the lifecycle source has no stored subject for this identity; that is unknown, not unsupported"}}, nil
	case "not-covered":
		return judge.Evidence{Notes: []string{"no enabled source covers this product; that is unknown, not unsupported"}}, nil
	case "unavailable":
		return judge.Evidence{Notes: []string{"the lifecycle source has no local fact for this product; that is unknown, not unsupported"}}, nil
	default:
		return judge.Evidence{}, fmt.Errorf("sources returned unknown status %q", answer.Status)
	}
}

func lifecycleNote(answer sourceAnswer) string {
	reason := strings.TrimSpace(answer.Reason)
	if reason == "" {
		reason = answer.Status
	}
	return "the lifecycle source answer is " + answer.Status + ": " + reason + "; it is not treated as support evidence"
}

func lifecycleFromFacts(facts []sourceFact) *judge.Lifecycle {
	lifecycle := &judge.Lifecycle{}
	seen := false
	for _, fact := range facts {
		switch fact.Predicate {
		case "eol_date":
			var date string
			if json.Unmarshal(fact.Value, &date) == nil && date != "" {
				lifecycle.SupportEnds = date
				seen = true
			}
		case "support_status":
			var status string
			if json.Unmarshal(fact.Value, &status) != nil || status == "" {
				continue
			}
			seen = true
			lifecycle.Phase = status
			lifecycle.HardwareStatus = status
			switch status {
			case "unsupported", "end_of_life":
				lifecycle.EndOfLife = true
			}
		}
	}
	if !seen {
		return nil
	}
	return lifecycle
}

func sourceCandidateNames(candidates []sourceCandidate) []string {
	names := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		choice := SourceCandidate{
			EntityID: candidate.EntityID, Name: candidate.Name,
			Version: candidate.Version, Release: candidate.Release,
			CPE: candidate.CPE, ProductID: candidate.ProductID,
			MatchID: candidate.MatchID, Confidence: candidate.Confidence,
		}
		if name := choice.Display(); name != "" {
			names = append(names, name)
		}
	}
	sortStrings(names)
	return names
}

// ParseSourceCandidates returns the choices in one ambiguous answer, in the
// source's order. It does not turn a matched, missing or failed answer into
// choices.
func ParseSourceCandidates(raw []byte) ([]SourceCandidate, error) {
	var answer sourceAnswer
	if err := json.Unmarshal(raw, &answer); err != nil {
		return nil, fmt.Errorf("sources did not print a readable answer: %v", err)
	}
	if answer.Status != "ambiguous" {
		return nil, nil
	}
	choices := make([]SourceCandidate, 0, len(answer.Candidates))
	for _, candidate := range answer.Candidates {
		choice := SourceCandidate{
			EntityID: candidate.EntityID, Name: candidate.Name,
			Version: candidate.Version, Release: candidate.Release,
			CPE: candidate.CPE, ProductID: candidate.ProductID,
			MatchID: candidate.MatchID, Confidence: candidate.Confidence,
		}
		if choice.Display() == "" {
			continue
		}
		choices = append(choices, choice)
	}
	return choices, nil
}

func sortStrings(values []string) {
	for i := 1; i < len(values); i++ {
		for j := i; j > 0 && values[j] < values[j-1]; j-- {
			values[j], values[j-1] = values[j-1], values[j]
		}
	}
}
