// Package assessment defines the record assetcheck emits for one judged
// component. The judge's verdict fields are kept as they are; the subject is
// the exact component identity that was judged, so an old assessment does not
// apply to a component whose identity has changed.
package assessment

import "github.com/astr4liteEx/chainkit/record"

// Kind is the record kind one check emits for one component.
const Kind = "assetcycle-assessment"

// SchemaVersion is the version of that kind.
const SchemaVersion = 1

// Assessment is the judge's answer about one exact component. SubjectID is
// set when the input named an assetlist component; Subject carries the shared
// component itself so the record is readable on its own.
type Assessment struct {
	Kind          string           `json:"kind"`
	SchemaVersion int              `json:"schema_version,omitzero"`
	SubjectID     string           `json:"subject_id,omitzero"`
	Subject       record.Component `json:"subject"`
	Outdated      string           `json:"outdated"`
	Unsupported   string           `json:"unsupported"`
	Action        string           `json:"action"`
	Latest        string           `json:"latest,omitzero"`
	Reasons       []string         `json:"reasons"`
	AssessedAt    string           `json:"assessed_at"`
}

func (Assessment) RecordKind() string       { return Kind }
func (Assessment) RecordSchemaVersion() int { return SchemaVersion }
