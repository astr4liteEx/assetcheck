package app

import (
	"github.com/astr4liteEx/chainkit/cpe"
	"github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/assetcheck/internal/evidence"
)

// sourcesQueryFor builds the lifecycle question for one component. The source
// platform matches its stored subject by the inventory id when there is one,
// or by the identity facets. A saved product id and release replace the
// scanner's product name and version.
func sourcesQueryFor(component subject, id string) evidence.SourcesQuery {
	c := component.component
	query := evidence.SourcesQuery{
		ID: id, SubjectID: component.id,
		Manufacturer: c.Manufacturer, Model: c.Model, Product: c.Product,
		Version: c.Version, Edition: c.Edition, Build: c.Build,
		CPE: c.CPE, ProductID: c.ProductID, Release: c.Release,
	}
	if c.Type == record.ComponentHardware {
		query.CPE = ""
		query.Product = ""
		query.Version = ""
		query.Build = ""
		if c.ProductID != "" {
			query.Model = c.ProductID
		}
		return query
	}
	if c.ProductID != "" {
		query.CPE = ""
		query.Product = ""
	}
	if c.Release != "" {
		query.Version = c.Release
	}
	if _, ok := cpe.ProductKey(query.CPE); !ok {
		query.CPE = ""
	}
	return query
}
