package app

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/astr4liteEx/chainkit/record"
)

// subject is one component read from the stream, in the shared shape. The ID
// is set only when the input was an assetlist component.
type subject struct {
	component record.Component
	id        string
}

// item is one input line. Exactly one of subject, observation or raw is set;
// a line that cannot be decoded is kept as problem.
type item struct {
	rec         record.Rec
	subject     *subject
	observation *record.Observation
	raw         []byte
	problem     *record.Problem
}

// readAll reads every input line, keeping records it does not handle for
// byte-for-byte pass-through. It never stops at a bad line: a filter (and a
// resolve run that asks questions first) reports every problem it can.
func readAll(r io.Reader, path string) []item {
	var out []item
	for rec, err := range record.Records(r) {
		if err != nil {
			var lineErr *record.LineError
			if errors.As(err, &lineErr) {
				out = append(out, item{rec: rec, problem: problem(path, lineErr.Line, "input", "%s", lineErr.Error())})
				continue
			}
			out = append(out, item{rec: rec, problem: problem(path, rec.Line, "input", "%s", err.Error())})
			continue
		}
		switch rec.Kind {
		case record.KindComponent:
			var component record.Component
			if err := rec.Decode(&component, 1); err != nil {
				out = append(out, item{rec: rec, problem: problem(path, rec.Line, "input", "%s", err.Error())})
				continue
			}
			component.Kind = record.KindComponent
			component.SchemaVersion = 1
			out = append(out, item{rec: rec, raw: rec.Raw, subject: &subject{component: component}})
		case inventoryComponentKind:
			component, id, err := inventoryComponent(rec)
			if err != nil {
				out = append(out, item{rec: rec, problem: problem(path, rec.Line, "input", "%s", err.Error())})
				continue
			}
			out = append(out, item{rec: rec, raw: rec.Raw, subject: &subject{component: component, id: id}})
		case record.KindObservation:
			var observation record.Observation
			if err := rec.Decode(&observation, 1); err != nil {
				out = append(out, item{rec: rec, problem: problem(path, rec.Line, "input", "%s", err.Error())})
				continue
			}
			out = append(out, item{rec: rec, raw: rec.Raw, observation: &observation})
		default:
			out = append(out, item{rec: rec, raw: rec.Raw})
		}
	}
	return out
}

// inventoryComponentKind is the inventory's stored component kind. It is
// input only; assetcheck emits shared components and its own assessments.
const inventoryComponentKind = "inventory-component"

// inventoryView is the part of the assetlist component output this command
// needs. The computed identity is preferred when it is present; the stored
// members are the fallback.
type inventoryView struct {
	ID           string                 `json:"id"`
	Type         record.ComponentType   `json:"type"`
	Hostname     string                 `json:"hostname"`
	IP           string                 `json:"ip"`
	Manufacturer string                 `json:"manufacturer"`
	Model        string                 `json:"model"`
	Product      string                 `json:"product"`
	Version      string                 `json:"version"`
	Edition      string                 `json:"edition"`
	Build        string                 `json:"build"`
	CPE          string                 `json:"cpe"`
	ProductID    string                 `json:"product_id"`
	Release      string                 `json:"release"`
	Backported   *bool                  `json:"backported"`
	Path         string                 `json:"path"`
	Port         int                    `json:"port"`
	Protocol     record.Protocol        `json:"protocol"`
	Identity     *inventoryIdentityView `json:"identity"`
}

type inventoryIdentityView struct {
	Manufacturer string          `json:"manufacturer"`
	Model        string          `json:"model"`
	Product      string          `json:"product"`
	Version      string          `json:"version"`
	Edition      string          `json:"edition"`
	Build        string          `json:"build"`
	CPE          string          `json:"cpe"`
	ProductID    string          `json:"product_id"`
	Release      string          `json:"release"`
	Backported   *bool           `json:"backported"`
	Path         string          `json:"path"`
	Port         int             `json:"port"`
	Protocol     record.Protocol `json:"protocol"`
}

func inventoryComponent(rec record.Rec) (record.Component, string, error) {
	var view inventoryView
	if err := rec.Decode(&view, 1); err != nil {
		return record.Component{}, "", err
	}
	if view.ID == "" && view.Identity == nil && view.Type == "" {
		return record.Component{}, "", errors.New("assetlist component has no id or identity")
	}
	component := record.Component{
		Kind: record.KindComponent, SchemaVersion: 1,
		Type: view.Type, Hostname: view.Hostname, IP: view.IP,
		Manufacturer: view.Manufacturer, Model: view.Model,
		Product: view.Product, Version: view.Version, Edition: view.Edition,
		Build: view.Build, CPE: view.CPE, ProductID: view.ProductID,
		Release: view.Release, Backported: view.Backported,
		Path: view.Path, Port: view.Port, Protocol: view.Protocol,
	}
	if identity := view.Identity; identity != nil {
		component.Manufacturer = identity.Manufacturer
		component.Model = identity.Model
		component.Product = identity.Product
		component.Version = identity.Version
		component.Edition = identity.Edition
		component.Build = identity.Build
		component.CPE = identity.CPE
		component.ProductID = identity.ProductID
		component.Release = identity.Release
		component.Backported = identity.Backported
		component.Path = identity.Path
		component.Port = identity.Port
		component.Protocol = identity.Protocol
	}
	if component.Type == "" {
		return record.Component{}, "", errors.New("assetlist component has no type")
	}
	return component, view.ID, nil
}

// problem makes one of assetcheck's own problem records.
func problem(path string, line int, rule, format string, args ...any) *record.Problem {
	return &record.Problem{
		Kind: record.KindProblem, SchemaVersion: 1, Path: path, Line: line,
		Rule: rule, Level: record.Error, Message: fmt.Sprintf(format, args...),
		Command: "assetcheck",
	}
}

// observationsByProduct groups scanner sightings the way the inventory
// relates them: same product and, when both name a version, the same version.
func observationsByProduct(items []item) map[string][]record.Observation {
	out := map[string][]record.Observation{}
	for _, it := range items {
		if it.observation == nil || it.observation.Product == nil {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(it.observation.Product.Name))
		if key == "" {
			continue
		}
		out[key] = append(out[key], *it.observation)
	}
	return out
}

// relatedObservations picks the sightings for one component. An observation
// with a different version is not about this installed version.
func relatedObservations(all map[string][]record.Observation, component record.Component) []record.Observation {
	key := strings.ToLower(strings.TrimSpace(component.Product))
	if key == "" {
		return nil
	}
	versions := componentVersions(component)
	var out []record.Observation
	for _, observation := range all[key] {
		if observation.Product == nil || observation.Product.Version == "" || len(versions) == 0 {
			out = append(out, observation)
			continue
		}
		for _, version := range versions {
			if observation.Product.Version == version {
				out = append(out, observation)
				break
			}
		}
	}
	return out
}

func componentVersions(component record.Component) []string {
	var out []string
	for _, value := range []string{component.Release, component.Version, component.Build} {
		if value != "" && !contains(out, value) {
			out = append(out, value)
		}
	}
	return out
}

func contains(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}

// emitRaw writes one pass-through record unchanged.
func emitRaw(w io.Writer, raw []byte) error {
	var line bytes.Buffer
	line.Write(raw)
	line.WriteByte('\n')
	_, err := w.Write(line.Bytes())
	return err
}

// extraString reads one optional string member of a shared kind.
func extraString(extra map[string]jsontext.Value, name string) string {
	raw, ok := extra[name]
	if !ok {
		return ""
	}
	var value string
	if json.Unmarshal(raw, &value) != nil {
		return ""
	}
	return value
}

// withExtra returns extra with one string member set.
func withExtra(extra map[string]jsontext.Value, name, value string) map[string]jsontext.Value {
	if extra == nil {
		extra = map[string]jsontext.Value{}
	}
	raw, _ := json.Marshal(value)
	extra[name] = jsontext.Value(raw)
	return extra
}
