package evidence

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/assetcheck/internal/judge"
)

// KBQuery is one lifecycle question. It is the kb-lifecycle-query shape kb
// documents, without kb's answer envelope.
type KBQuery struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Model   string `json:"model,omitzero"`
	Product string `json:"product,omitzero"`
	CPE     string `json:"cpe,omitzero"`
	Version string `json:"version,omitzero"`
}

// QueryFor builds the lifecycle question for one component. The ID is local to
// this call; a caller that batches several components uses QueryForID and
// gives each question a unique ID. kb accepts exactly one product ID or CPE
// per question, so a saved product ID wins, then the scanner's CPE, then its
// product name. Product-name and CPE aliases are kb's to resolve; this tool
// carries none.
func QueryFor(subject record.Component) KBQuery {
	query := KBQuery{ID: "subject", Type: "software"}
	if subject.Type == record.ComponentHardware {
		query.Type = "hardware"
		query.Model = subject.Model
		if query.Model == "" {
			query.Model = subject.Product
		}
		return query
	}
	switch {
	case subject.ProductID != "":
		query.Product = subject.ProductID
	case subject.CPE != "":
		query.CPE = subject.CPE
	default:
		query.Product = subject.Product
	}
	query.Version = subject.Version
	return query
}

// QueryForID is QueryFor with the caller's ID. The component's saved answers
// win over the scanner's values: a product ID replaces the scanner's product
// name or CPE, and a saved release replaces the version.
func QueryForID(subject record.Component, id string) KBQuery {
	query := QueryFor(subject)
	query.ID = id
	if subject.Type == record.ComponentHardware {
		if subject.ProductID != "" {
			query.Model = subject.ProductID
		}
		return query
	}
	if subject.Release != "" {
		query.Version = subject.Release
	}
	return query
}

// KB adapts kb's lifecycle answer. Lookup returns one kb-lifecycle-answer JSON
// object; tests use an invented fixture and the check command wires the kb
// command. A nil Lookup means kb was not asked. Query, when set, replaces the
// default question; a batched caller uses it to keep its own unique ID.
type KB struct {
	Lookup func(context.Context, KBQuery) ([]byte, error)
	Query  func(record.Component) KBQuery
}

func (KB) Name() string { return "kb" }

func (kb KB) Gather(ctx context.Context, request Request) (judge.Evidence, error) {
	if kb.Lookup == nil {
		return judge.Evidence{}, nil
	}
	query := QueryFor(request.Subject)
	if kb.Query != nil {
		query = kb.Query(request.Subject)
	}
	raw, err := kb.Lookup(ctx, query)
	if err != nil {
		return judge.Evidence{}, err
	}
	return kbEvidence(raw)
}

type kbAnswer struct {
	Kind       string                    `json:"kind"`
	ID         *string                   `json:"id"`
	Outcome    string                    `json:"outcome"`
	Product    *kbProduct                `json:"product"`
	Release    *kbRelease                `json:"release"`
	Labels     map[string]jsontext.Value `json:"labels"`
	Hardware   *kbHardware               `json:"hardware"`
	Candidates []kbCandidate             `json:"candidates"`
}

type kbProduct struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type kbRelease struct {
	ID       string            `json:"id"`
	Label    string            `json:"label"`
	Evidence kbReleaseEvidence `json:"evidence"`
}

type kbReleaseEvidence struct {
	EolFrom  *string   `json:"eolFrom"`
	EoesFrom *string   `json:"eoesFrom"`
	IsEol    *bool     `json:"isEol"`
	IsEoes   *bool     `json:"isEoes"`
	Latest   *kbLatest `json:"latest"`
}

type kbLatest struct {
	Name string `json:"name"`
}

type kbHardware struct {
	ProductID                string `json:"product_id"`
	Name                     string `json:"name"`
	VendorName               string `json:"vendor_name"`
	Status                   string `json:"status"`
	EndOfSale                string `json:"end_of_sale"`
	EndOfSoftwareMaintenance string `json:"end_of_software_maintenance"`
	EndOfSecuritySupport     string `json:"end_of_security_support"`
	EndOfSupport             string `json:"end_of_support"`
	Replacement              string `json:"replacement"`
}

type kbCandidate struct {
	Product  *kbProduct  `json:"product"`
	Release  string      `json:"release"`
	Label    string      `json:"label"`
	Hardware *kbHardware `json:"hardware"`
}

func kbEvidence(raw []byte) (judge.Evidence, error) {
	var answer kbAnswer
	if err := json.Unmarshal(raw, &answer); err != nil {
		return judge.Evidence{}, fmt.Errorf("kb did not print a readable answer: %v", err)
	}
	switch answer.Outcome {
	case "", "not-found":
		return judge.Evidence{}, nil
	case "error":
		return judge.Evidence{}, errors.New("kb could not answer")
	case "ambiguous":
		candidates := candidateNames(answer.Candidates)
		if len(candidates) == 0 {
			return judge.Evidence{}, nil
		}
		return judge.Evidence{Candidates: candidates}, nil
	case "matched":
	default:
		return judge.Evidence{}, fmt.Errorf("kb returned unknown outcome %q", answer.Outcome)
	}

	if answer.Hardware != nil {
		if lifecycle := hardwareLifecycle(answer.Hardware); lifecycle != nil {
			return judge.Evidence{Lifecycle: lifecycle}, nil
		}
		return judge.Evidence{}, nil
	}
	if answer.Product != nil && answer.Release != nil {
		if lifecycle := softwareLifecycle(answer.Release, answer.Labels); lifecycle != nil {
			return judge.Evidence{Lifecycle: lifecycle}, nil
		}
	}
	return judge.Evidence{}, nil
}

func softwareLifecycle(release *kbRelease, labels map[string]jsontext.Value) *judge.Lifecycle {
	evidence := release.Evidence
	latest := ""
	if evidence.Latest != nil {
		latest = evidence.Latest.Name
	}
	lifecycle := &judge.Lifecycle{
		Phase:         firstNonEmpty(label(labels, "eol"), "support"),
		SupportEnds:   deref(evidence.EolFrom),
		Extended:      label(labels, "eoes") != "" || deref(evidence.EoesFrom) != "" || truth(evidence.IsEoes),
		ExtendedPhase: label(labels, "eoes"),
		ExtendedEnds:  deref(evidence.EoesFrom),
		Latest:        latest,
		EndOfLife:     truth(evidence.IsEol),
	}
	if lifecycle.SupportEnds == "" && lifecycle.ExtendedEnds == "" && !lifecycle.Extended &&
		lifecycle.Latest == "" && !lifecycle.EndOfLife {
		return nil
	}
	return lifecycle
}

func hardwareLifecycle(hardware *kbHardware) *judge.Lifecycle {
	lifecycle := &judge.Lifecycle{
		Phase: "vendor support",
		SupportEnds: firstNonEmpty(
			hardware.EndOfSupport,
			hardware.EndOfSecuritySupport,
			hardware.EndOfSoftwareMaintenance,
		),
		HardwareStatus: hardware.Status,
		Replacement:    hardware.Replacement,
		EndOfLife:      hardware.Status == "end_of_life",
	}
	if lifecycle.HardwareStatus == "" && hardware.EndOfSale != "" {
		lifecycle.HardwareStatus = "end_of_sale"
	}
	if lifecycle.SupportEnds == "" && lifecycle.HardwareStatus == "" &&
		lifecycle.Replacement == "" && !lifecycle.EndOfLife {
		return nil
	}
	return lifecycle
}

func candidateNames(candidates []kbCandidate) []string {
	names := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		names = append(names, candidateName(candidate))
	}
	names = slices.DeleteFunc(names, func(name string) bool { return name == "" })
	slices.Sort(names)
	return slices.Compact(names)
}

func candidateName(candidate kbCandidate) string {
	if candidate.Product != nil {
		name := candidate.Product.Name
		if name == "" {
			name = candidate.Product.ID
		}
		if name != "" {
			if candidate.Release != "" {
				return name + "/" + candidate.Release
			}
			if candidate.Label != "" {
				return name + " (" + candidate.Label + ")"
			}
			return name
		}
	}
	if candidate.Label != "" {
		return candidate.Label
	}
	if candidate.Hardware != nil {
		return firstNonEmpty(candidate.Hardware.Name, candidate.Hardware.ProductID)
	}
	return ""
}

func label(labels map[string]jsontext.Value, name string) string {
	raw, ok := labels[name]
	if !ok {
		return ""
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return ""
	}
	return value
}

func deref(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func truth(value *bool) bool { return value != nil && *value }

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

// Candidate is one possible product or release kb offered for an ambiguous
// question. Resolve asks the person to pick one and saves the product ID and
// release on the component; the names are only for the question.
type Candidate struct {
	Product      string
	ProductID    string
	Release      string
	Label        string
	Hardware     bool
	HardwareID   string
	HardwareName string
}

// Display names one candidate as the person sees it.
func (c Candidate) Display() string {
	if c.Hardware {
		if c.HardwareName != "" {
			return strings.TrimSpace(c.HardwareID + " " + c.HardwareName)
		}
		return c.HardwareID
	}
	if c.ProductID == "" && c.Product == "" {
		if c.Release != "" {
			return c.Release
		}
		return c.Label
	}
	name := firstNonEmpty(c.ProductID, c.Product)
	if c.Release != "" {
		return name + "/" + c.Release
	}
	if c.Label != "" {
		return name + " (" + c.Label + ")"
	}
	return name
}

// ParseCandidates returns the choices in one kb ambiguous answer, in kb's
// order. It does not turn a matched, missing or failed answer into choices.
func ParseCandidates(raw []byte) ([]Candidate, error) {
	var answer kbAnswer
	if err := json.Unmarshal(raw, &answer); err != nil {
		return nil, fmt.Errorf("kb did not print a readable answer: %v", err)
	}
	if answer.Outcome != "ambiguous" {
		return nil, nil
	}
	choices := make([]Candidate, 0, len(answer.Candidates))
	for _, candidate := range answer.Candidates {
		choice := Candidate{Release: candidate.Release, Label: candidate.Label}
		if candidate.Product != nil {
			choice.Product = candidate.Product.Name
			choice.ProductID = candidate.Product.ID
			if choice.Product == "" {
				choice.Product = candidate.Product.ID
			}
		}
		if candidate.Hardware != nil {
			choice.Hardware = true
			choice.HardwareID = candidate.Hardware.ProductID
			choice.HardwareName = firstNonEmpty(candidate.Hardware.Name, candidate.Hardware.VendorName)
		}
		if choice.Display() == "" {
			continue
		}
		choices = append(choices, choice)
	}
	return choices, nil
}
