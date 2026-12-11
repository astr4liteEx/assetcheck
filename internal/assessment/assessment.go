// Package assessment defines the record assetcheck emits for one judged
// component. The judge's verdict fields are kept as they are; the subject is
// the exact component identity that was judged, so an old assessment does not
// apply to a component whose identity has changed.
//
// Schema version 2 adds the inventory context that made the judgement
// possible: the component's asset and service, the asset's host and address
// context, and the observations the judge used. It is the evidence-in-
// assessment hand-off assetlist owns the relation for.
package assessment

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/astr4liteEx/chainkit/record"
)

// Kind is the record kind one check emits for one component.
const Kind = "assetcycle-assessment"

// SchemaVersion is the version of that kind.
const SchemaVersion = 2

// AssetContext is the inventory asset a component belongs to. It is kept on
// the assessment so a later reader does not have to join back to an inventory
// that may have changed, and so the evidence observations have a home.
type AssetContext struct {
	ID        string   `json:"id"`
	ServiceID string   `json:"service_id,omitzero"`
	Hostname  string   `json:"hostname,omitzero"`
	Aliases   []string `json:"aliases,omitzero"`
	IPs       []string `json:"ips,omitzero"`
	MACs      []string `json:"macs,omitzero"`
	Site      string   `json:"site,omitzero"`
	Type      string   `json:"type,omitzero"`
}

// Evidence is the scanner evidence the judge used. Observations are the exact
// shared observation records the inventory related to the component; their
// component_id and observation_id extras keep the relation when they are
// carried back through import.
type Evidence struct {
	Observations []record.Observation `json:"observations"`
}

// Assessment is the judge's answer about one exact component.
// SubjectID is set when the input named an assetlist component; Subject
// carries the shared component itself so the record is readable on its own.
type Assessment struct {
	Kind          string           `json:"kind"`
	SchemaVersion int              `json:"schema_version,omitzero"`
	SubjectID     string           `json:"subject_id,omitzero"`
	Subject       record.Component `json:"subject"`
	Asset         *AssetContext    `json:"asset,omitzero"`
	Evidence      *Evidence        `json:"evidence"`
	Outdated      string           `json:"outdated"`
	Unsupported   string           `json:"unsupported"`
	Action        string           `json:"action"`
	Latest        string           `json:"latest,omitzero"`
	Reasons       []string         `json:"reasons"`
	AssessedAt    string           `json:"assessed_at"`
}

func (Assessment) RecordKind() string       { return Kind }
func (Assessment) RecordSchemaVersion() int { return SchemaVersion }

// Validate enforces the contract at the boundary that emits it: a complete
// assessment always names its subject, carries an evidence array (possibly
// empty) and has at least one reason. The schema repeats the rules, but a
// program error should fail a test rather than emit an invalid record.
func (a Assessment) Validate() error {
	if a.Kind != Kind {
		return fmt.Errorf("kind %q is not %q", a.Kind, Kind)
	}
	if a.SchemaVersion != SchemaVersion {
		return fmt.Errorf("schema version %d is not %d", a.SchemaVersion, SchemaVersion)
	}
	if a.Subject.Kind != record.KindComponent {
		return errors.New("assessment subject is not a component")
	}
	if !slices.Contains([]record.ComponentType{
		record.ComponentOS, record.ComponentHardware, record.ComponentSoftware,
	}, a.Subject.Type) {
		return fmt.Errorf("subject type %q is not os, hardware or software", a.Subject.Type)
	}
	if a.Asset != nil && a.Asset.ID == "" {
		return errors.New("assessment asset context has no id")
	}
	if a.Evidence == nil {
		return errors.New("assessment has no evidence")
	}
	if !slices.Contains([]string{"yes", "no", "unknown"}, a.Outdated) {
		return fmt.Errorf("outdated %q is not an answer", a.Outdated)
	}
	if !slices.Contains([]string{"yes", "no", "unless-extended", "unknown"}, a.Unsupported) {
		return fmt.Errorf("unsupported %q is not an answer", a.Unsupported)
	}
	if !slices.Contains([]string{"replace", "upgrade", "update", "review", "none"}, a.Action) {
		return fmt.Errorf("action %q is not an action", a.Action)
	}
	if len(a.Reasons) == 0 {
		return errors.New("assessment has no reasons")
	}
	if _, err := time.Parse(time.RFC3339, a.AssessedAt); err != nil {
		return fmt.Errorf("assessed_at %q is not an RFC 3339 time", a.AssessedAt)
	}
	return nil
}
