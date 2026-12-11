// Package assessment defines the record assetcheck emits for one judged
// component. The judge's verdict fields are kept as they are; the subject is
// the exact component identity that was judged, so an old assessment does not
// apply to a component whose identity has changed.
//
// Schema version 2 adds the inventory context that made the judgement
// possible: the component's asset and service, the asset's host and address
// context, the observations the judge used, and, when a source answered with
// them, the support dates and vulnerability summary behind the verdict. Those
// last two are optional evidence members, so a producer that was not asked
// leaves them out instead of inventing an EoL date or CVE count.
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

// SchemaVersion is the version of that kind. Version 2 gained the optional
// support and vulnx evidence members without changing the verdict fields or
// the required members, so readers of version 2 assessments stay compatible.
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

// Support is the lifecycle evidence a source answered with. The phase names
// are the source's own; a member with no value is omitted. A verdict without
// any lifecycle evidence has no support object, so the summary leaves its EoL
// column empty rather than inventing a date.
type Support struct {
	Phase        string `json:"phase,omitzero"`
	Ends         string `json:"ends,omitzero"`
	Extended     string `json:"extended,omitzero"`
	ExtendedEnds string `json:"extended_ends,omitzero"`
}

// VulnerabilitySummary is the vulnerability source's answer about the
// component. It is evidence, not a second verdict: the judge's outdated,
// unsupported and action members remain the conclusion. Total is the number
// of matching advisories, zero for a clean answer; Undetermined counts
// advisories that name no version that can be compared.
type VulnerabilitySummary struct {
	CheckedAt      string   `json:"checked_at"`
	CPE            string   `json:"cpe"`
	Status         string   `json:"status"`
	Seen           string   `json:"seen,omitzero"`
	Total          int      `json:"total"`
	Undetermined   int      `json:"undetermined,omitzero"`
	WorstSeverity  string   `json:"worst_severity,omitzero"`
	KnownExploited []string `json:"known_exploited,omitzero"`
	FixedVersion   string   `json:"fixed_version,omitzero"`
	Top            []CVE    `json:"top,omitzero"`
	Error          string   `json:"error,omitzero"`
}

// CVE is one vulnerability the source named.
type CVE struct {
	ID             string  `json:"id"`
	Name           string  `json:"name,omitzero"`
	Severity       string  `json:"severity,omitzero"`
	CVSS           float64 `json:"cvss,omitzero"`
	KnownExploited bool    `json:"known_exploited,omitzero"`
	PublicExploit  bool    `json:"public_exploit,omitzero"`
}

// Assessment is the judge's answer about one exact component.
// SubjectID is set when the input named an assetlist component; Subject
// carries the shared component itself so the record is readable on its own.
type Assessment struct {
	Kind          string                `json:"kind"`
	SchemaVersion int                   `json:"schema_version,omitzero"`
	SubjectID     string                `json:"subject_id,omitzero"`
	Subject       record.Component      `json:"subject"`
	Asset         *AssetContext         `json:"asset,omitzero"`
	Evidence      *Evidence             `json:"evidence"`
	Support       *Support              `json:"support,omitzero"`
	Vulnx         *VulnerabilitySummary `json:"vulnx,omitzero"`
	Outdated      string                `json:"outdated"`
	Unsupported   string                `json:"unsupported"`
	Action        string                `json:"action"`
	Latest        string                `json:"latest,omitzero"`
	Reasons       []string              `json:"reasons"`
	AssessedAt    string                `json:"assessed_at"`
}

func (Assessment) RecordKind() string       { return Kind }
func (Assessment) RecordSchemaVersion() int { return SchemaVersion }

// Validate enforces the contract at the boundary that emits it: a complete
// assessment always names its subject, carries an evidence array (possibly
// empty) and has at least one reason. The schema repeats the rules, but a
// program error should fail a test rather than emit an invalid record. The
// optional evidence members are checked only when present: no source means no
// member, not an empty one.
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
	if a.Support != nil {
		if a.Support.Phase == "" && a.Support.Ends == "" &&
			a.Support.Extended == "" && a.Support.ExtendedEnds == "" {
			return errors.New("assessment support has no evidence")
		}
		for _, date := range []string{a.Support.Ends, a.Support.ExtendedEnds} {
			if date == "" {
				continue
			}
			if _, err := time.Parse(time.DateOnly, date); err != nil {
				return fmt.Errorf("assessment support date %q is not a date", date)
			}
		}
	}
	if a.Vulnx != nil {
		if a.Vulnx.CPE == "" {
			return errors.New("assessment vulnx summary has no cpe")
		}
		if a.Vulnx.Status == "" {
			return errors.New("assessment vulnx summary has no status")
		}
		if a.Vulnx.Total < 0 {
			return errors.New("assessment vulnx summary has a negative total")
		}
		if a.Vulnx.Undetermined < 0 {
			return errors.New("assessment vulnx summary has a negative undetermined count")
		}
		if _, err := time.Parse(time.RFC3339, a.Vulnx.CheckedAt); err != nil {
			return fmt.Errorf("assessment vulnx checked_at %q is not an RFC 3339 time", a.Vulnx.CheckedAt)
		}
		for i, cve := range a.Vulnx.Top {
			if cve.ID == "" {
				return fmt.Errorf("assessment vulnx top %d has no id", i+1)
			}
		}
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
