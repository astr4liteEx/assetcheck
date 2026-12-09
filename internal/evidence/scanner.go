package evidence

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"slices"

	"github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/assetcycle/internal/judge"
)

// Scanner reads chainkit observation records. An observation says what a
// scanner saw directly on the host, so it is kept apart from version-derived
// lifecycle and vulnerability evidence.
//
// The shared observation kind has no claim member. A scanner that makes a
// lifecycle claim sets the optional "claim" extra member to unsupported,
// missing-update or vulnerable; it may also set "since" for an ended-support
// date. Without a claim, a reported CVE means vulnerable and a named fixed
// version means missing-update. An ordinary check result that is none of
// these is not lifecycle evidence and is ignored.
type Scanner struct{}

func (Scanner) Name() string { return "scanner" }

func (Scanner) Gather(_ context.Context, request Request) (judge.Evidence, error) {
	var observations []judge.Observation
	for _, observation := range request.Observations {
		if mapped, ok := scannerObservation(observation); ok {
			observations = append(observations, mapped)
		}
	}
	if len(observations) == 0 {
		return judge.Evidence{}, nil
	}
	return judge.Evidence{Observations: observations}, nil
}

func scannerObservation(observation record.Observation) (judge.Observation, bool) {
	claim := extraString(observation.Extra, "claim")
	switch claim {
	case judge.ClaimUnsupported, judge.ClaimMissingUpdate, judge.ClaimVulnerable:
	case "":
		switch {
		case len(observation.CVE) > 0:
			claim = judge.ClaimVulnerable
		case observation.Product != nil && observation.Product.FixedVersion != "":
			claim = judge.ClaimMissingUpdate
		default:
			return judge.Observation{}, false
		}
	default:
		// An unknown claim is not safe to turn into either a finding or a
		// clean result.
		return judge.Observation{}, false
	}
	mapped := judge.Observation{Kind: claim, Since: extraString(observation.Extra, "since")}
	if observation.Product != nil {
		mapped.FixedVersion = observation.Product.FixedVersion
	}
	mapped.CVEs = slices.Clone(observation.CVE)
	return mapped, true
}

func extraString(extra map[string]jsontext.Value, name string) string {
	raw, ok := extra[name]
	if !ok {
		return ""
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return ""
	}
	return value
}
