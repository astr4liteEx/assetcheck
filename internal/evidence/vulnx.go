package evidence

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"

	"github.com/astr4liteEx/chainkit/cpe"
	"github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/assetcheck/internal/judge"
)

// Vulnx adapts a vulnx report. The match is by product and version, so it is
// version-derived evidence: the judge ignores it for a back-ported package,
// where the upstream version does not show the distribution's fixes.
//
// Scan returns one vulnx report JSON object for the CPEs it was given. Tests
// use an invented fixture and 7.3 wires the vulnx command. A nil Scan means
// vulnx was not asked.
type Vulnx struct {
	Scan func(context.Context, []string) ([]byte, error)
}

func (Vulnx) Name() string { return "vulnx" }

func (vulnx Vulnx) Gather(ctx context.Context, request Request) (judge.Evidence, error) {
	subject := request.Subject
	if vulnx.Scan == nil {
		return judge.Evidence{}, nil
	}
	// Hardware has no CPE scan, and vulnx cannot compare a component without
	// a version. Leaving the source out here means unknown, not clean.
	if subject.Type == record.ComponentHardware || subject.CPE == "" || subject.Version == "" {
		return judge.Evidence{}, nil
	}
	if _, ok := cpe.ProductKey(subject.CPE); !ok {
		return judge.Evidence{}, nil
	}
	raw, err := vulnx.Scan(ctx, []string{subject.CPE})
	if err != nil {
		return judge.Evidence{}, err
	}
	return vulnxEvidence(raw, subject.CPE)
}

type vulnxReport struct {
	Items []vulnxItem `json:"items"`
}

type vulnxItem struct {
	Input             string     `json:"input"`
	Status            string     `json:"status"`
	Seen              string     `json:"seen"`
	WorstSeverity     string     `json:"worst_severity"`
	Advisories        int        `json:"advisories"`
	FixedVersion      string     `json:"fixed_version"`
	KnownExploited    []string   `json:"known_exploited"`
	AdvisoryRows      []vulnxRow `json:"advisory_rows"`
	UndeterminedTotal int        `json:"undetermined_total"`
}

type vulnxRow struct {
	AdvisoryID   string   `json:"advisory_id"`
	CVE          string   `json:"cve"`
	Name         string   `json:"name"`
	Severity     string   `json:"severity"`
	CVSSScore    float64  `json:"cvss_score"`
	FixedIn      []string `json:"fixed_in"`
	Exploitation struct {
		KnownExploited bool `json:"known_exploited"`
		PublicExploit  bool `json:"public_exploit"`
	} `json:"exploitation"`
}

func vulnxEvidence(raw []byte, cpe string) (judge.Evidence, error) {
	var report vulnxReport
	if err := json.Unmarshal(raw, &report); err != nil {
		return judge.Evidence{}, fmt.Errorf("vulnx did not print a readable report: %v", err)
	}
	var item *vulnxItem
	for i := range report.Items {
		if report.Items[i].Input == cpe {
			item = &report.Items[i]
			break
		}
	}
	if item == nil {
		return judge.Evidence{}, errors.New("vulnx did not report on it")
	}
	if item.Status == "error" {
		return judge.Evidence{}, errors.New("vulnx could not answer")
	}
	if item.Advisories > 0 {
		return judge.Evidence{Vulnerabilities: vulnerabilitySummary(*item)}, nil
	}
	switch item.Seen {
	case "version":
		if item.Status != "clean" {
			return judge.Evidence{}, nil
		}
		// A usable answer with no matches is evidence that the version is
		// clean, not missing evidence.
		return judge.Evidence{Vulnerabilities: vulnerabilitySummary(*item)}, nil
	case "none", "package":
		// vulnx knows neither the product or the version. That is unknown,
		// not a clean result.
		return judge.Evidence{}, nil
	default:
		return judge.Evidence{}, nil
	}
}

// vulnerabilitySummary keeps the source's answer as evidence for the
// assessment. It is built for both an affected and a clean answer, because
// both are usable evidence; a source that could not compare the version
// returns no summary at all.
func vulnerabilitySummary(item vulnxItem) *judge.Vulnerabilities {
	v := &judge.Vulnerabilities{
		Matching:       item.Advisories,
		FixedVersion:   item.FixedVersion,
		Status:         item.Status,
		Seen:           item.Seen,
		Undetermined:   item.UndeterminedTotal,
		WorstSeverity:  item.WorstSeverity,
		KnownExploited: append([]string(nil), item.KnownExploited...),
	}
	for _, row := range item.AdvisoryRows {
		id := row.CVE
		if id == "" {
			id = row.AdvisoryID
		}
		if id == "" {
			continue
		}
		v.Top = append(v.Top, judge.CVE{
			ID: id, Name: row.Name, Severity: row.Severity, CVSS: row.CVSSScore,
			KnownExploited: row.Exploitation.KnownExploited,
			PublicExploit:  row.Exploitation.PublicExploit,
		})
	}
	if len(v.Top) > 10 {
		v.Top = v.Top[:10]
	}
	return v
}
