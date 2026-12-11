package app

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/assetcheck/internal/assessment"
)

// subject is one component read from the stream, in the shared shape. The ID
// and asset context are set only when the input was an assetlist component.
type subject struct {
	component record.Component
	id        string
	asset     *assessment.AssetContext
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
			subject, err := inventoryComponent(rec)
			if err != nil {
				out = append(out, item{rec: rec, problem: problem(path, rec.Line, "input", "%s", err.Error())})
				continue
			}
			out = append(out, item{rec: rec, raw: rec.Raw, subject: &subject})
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
	ID            string                 `json:"id"`
	Type          record.ComponentType   `json:"type"`
	AssetID       string                 `json:"asset_id"`
	ServiceID     string                 `json:"service_id"`
	ApprovedModel string                 `json:"approved_model"`
	Hostname      string                 `json:"hostname"`
	IP            string                 `json:"ip"`
	Manufacturer  string                 `json:"manufacturer"`
	Model         string                 `json:"model"`
	Product       string                 `json:"product"`
	Version       string                 `json:"version"`
	Edition       string                 `json:"edition"`
	Build         string                 `json:"build"`
	CPE           string                 `json:"cpe"`
	ProductID     string                 `json:"product_id"`
	Release       string                 `json:"release"`
	Backported    *bool                  `json:"backported"`
	Path          string                 `json:"path"`
	Port          int                    `json:"port"`
	Protocol      record.Protocol        `json:"protocol"`
	Identity      *inventoryIdentityView `json:"identity"`
	Asset         *inventoryAssetView    `json:"asset"`
	ViewVersion   int                    `json:"view_version"`
}

// inventoryAssetView is the asset context `assetlist component get` adds.
type inventoryAssetView struct {
	ID        string   `json:"id"`
	ServiceID string   `json:"service_id"`
	Hostname  string   `json:"hostname"`
	Aliases   []string `json:"aliases"`
	IPs       []string `json:"ips"`
	MACs      []string `json:"macs"`
	Site      string   `json:"site"`
	Type      string   `json:"type"`
}

type inventoryIdentityView struct {
	AssetID      string          `json:"asset_id"`
	ServiceID    string          `json:"service_id"`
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

func inventoryComponent(rec record.Rec) (subject, error) {
	var view inventoryView
	if err := rec.Decode(&view, 1); err != nil {
		return subject{}, err
	}
	if view.ViewVersion > 1 {
		return subject{}, fmt.Errorf("component get view version %d is not known to this version", view.ViewVersion)
	}
	if view.ID == "" && view.Identity == nil && view.Type == "" {
		return subject{}, errors.New("assetlist component has no id or identity")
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
	assetID, serviceID := view.AssetID, view.ServiceID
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
		if identity.AssetID != "" {
			assetID = identity.AssetID
		}
		if identity.ServiceID != "" {
			serviceID = identity.ServiceID
		}
	}
	if component.Type == "" {
		return subject{}, errors.New("assetlist component has no type")
	}
	if view.ApprovedModel != "" {
		component.Extra = withExtra(component.Extra, "approved_model", view.ApprovedModel)
	}
	var asset *assessment.AssetContext
	if view.Asset != nil {
		asset = &assessment.AssetContext{
			ID: view.Asset.ID, ServiceID: view.Asset.ServiceID,
			Hostname: view.Asset.Hostname, Aliases: slices.Clone(view.Asset.Aliases),
			IPs: slices.Clone(view.Asset.IPs), MACs: slices.Clone(view.Asset.MACs),
			Site: view.Asset.Site, Type: view.Asset.Type,
		}
	}
	if asset == nil && assetID != "" {
		asset = &assessment.AssetContext{ID: assetID, ServiceID: serviceID, Hostname: view.Hostname}
		if view.IP != "" {
			asset.IPs = []string{view.IP}
		}
	}
	if asset != nil {
		if asset.ID == "" {
			asset.ID = assetID
		}
		if asset.ServiceID == "" {
			asset.ServiceID = serviceID
		}
		if component.Hostname == "" {
			component.Hostname = asset.Hostname
		}
		if component.IP == "" && len(asset.IPs) > 0 {
			component.IP = asset.IPs[0]
		}
	}
	return subject{component: component, id: view.ID, asset: asset}, nil
}

// problem makes one of assetcheck's own problem records.
func problem(path string, line int, rule, format string, args ...any) *record.Problem {
	return &record.Problem{
		Kind: record.KindProblem, SchemaVersion: 1, Path: path, Line: line,
		Rule: rule, Level: record.Error, Message: fmt.Sprintf(format, args...),
		Command: "assetcheck",
	}
}

// observationsByComponent groups sightings by the assetlist component the
// inventory related them to. component get puts the relation in the shared
// observation's component_id extra; an observation without it is still
// available to a caller that pre-joined the evidence.
func observationsByComponent(items []item) map[string][]record.Observation {
	out := map[string][]record.Observation{}
	for _, it := range items {
		if it.observation == nil {
			continue
		}
		id := extraString(it.observation.Extra, "component_id")
		if id == "" {
			continue
		}
		out[id] = append(out[id], *it.observation)
	}
	return out
}

// allObservations keeps every scanner sighting in input order.
func allObservations(items []item) []record.Observation {
	var out []record.Observation
	for _, it := range items {
		if it.observation != nil {
			out = append(out, *it.observation)
		}
	}
	return out
}

// relatedObservations picks the sightings for one component. An explicit
// component_id relation wins; otherwise a sighting must concern the same
// asset (when the component has asset context) and the same product and
// version. The asset check is what stops one host's scanner claim from
// changing another host's verdict.
func relatedObservations(subject subject, all []record.Observation, byComponent map[string][]record.Observation) []record.Observation {
	if subject.id != "" {
		if related, ok := byComponent[subject.id]; ok {
			return related
		}
	}
	key := strings.ToLower(strings.TrimSpace(subject.component.Product))
	if key == "" {
		return nil
	}
	versions := componentVersions(subject.component)
	var out []record.Observation
	for _, observation := range all {
		if observation.Product == nil || strings.ToLower(strings.TrimSpace(observation.Product.Name)) != key {
			continue
		}
		if !targetMatches(subject, observation) {
			continue
		}
		if observation.Product.Version == "" || len(versions) == 0 {
			out = append(out, observation)
			continue
		}
		if slices.Contains(versions, observation.Product.Version) {
			out = append(out, observation)
		}
	}
	return out
}

// targetMatches reports whether a sighting's target is the component's asset.
// A component without host or address context cannot disprove a target.
func targetMatches(subject subject, observation record.Observation) bool {
	hosts := componentHosts(subject)
	if len(hosts) == 0 {
		return true
	}
	target := strings.TrimSpace(observation.Target.Host)
	if target == "" {
		target = strings.TrimSpace(observation.Target.IP)
	}
	if target == "" {
		return true
	}
	for _, host := range hosts {
		if strings.EqualFold(host, target) {
			return true
		}
	}
	return false
}

func componentHosts(subject subject) []string {
	var out []string
	if subject.asset != nil {
		out = append(out, subject.asset.Hostname)
		out = append(out, subject.asset.Aliases...)
		out = append(out, subject.asset.IPs...)
	}
	out = append(out, subject.component.Hostname, subject.component.IP)
	var cleaned []string
	for _, host := range out {
		host = strings.TrimSpace(host)
		if host != "" && !slices.Contains(cleaned, host) {
			cleaned = append(cleaned, host)
		}
	}
	return cleaned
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
