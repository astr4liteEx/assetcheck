package app

import (
	"github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/assetcheck/internal/command"
	"github.com/astr4liteEx/assetcheck/internal/evidence"
)

// kbIdentity is one way to ask kb about a software component. CPE is tried
// before a product name, as the snapshot did, so a scanner's exact CPE wins
// when the dataset lists it. kb resolves both kinds of alias.
type kbIdentity struct {
	product string
	cpe     string
}

// kbIdentities are the questions for one software component, most specific
// first. A saved product ID is an explicit answer and is asked alone.
func kbIdentities(component record.Component) []kbIdentity {
	if component.ProductID != "" {
		return []kbIdentity{{product: component.ProductID}}
	}
	var out []kbIdentity
	if component.CPE != "" {
		out = append(out, kbIdentity{cpe: component.CPE})
	}
	if component.Product != "" {
		out = append(out, kbIdentity{product: component.Product})
	}
	return out
}

// kbQueryFor builds one question for one identity. A saved release replaces
// the scanner's version, as QueryForID does.
func kbQueryFor(component record.Component, identity kbIdentity, id string) evidence.KBQuery {
	query := evidence.KBQuery{ID: id, Type: "software", Version: component.Version}
	if component.Release != "" {
		query.Version = component.Release
	}
	if identity.cpe != "" {
		query.CPE = identity.cpe
	} else {
		query.Product = identity.product
	}
	return query
}

// chooseKBAnswer picks the first answer about a real product. A later
// question is asked only when an earlier one was not found or failed; an
// ambiguous answer is a real answer and check must not hide it. When every
// question failed, the last answer is kept, matching the snapshot's fallback.
func chooseKBAnswer(queries []evidence.KBQuery, answers map[string]command.KBAnswer) command.KBAnswer {
	var last command.KBAnswer
	for _, query := range queries {
		answer, ok := answers[query.ID]
		if !ok {
			continue
		}
		last = answer
		if answer.Err == "" && (answer.Outcome == "matched" || answer.Outcome == "ambiguous") {
			return answer
		}
	}
	return last
}
