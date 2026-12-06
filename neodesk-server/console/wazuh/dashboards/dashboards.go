// Package dashboards generates the saved objects for NeoDesk's event dashboards
// in OpenSearch Dashboards. The Wazuh alert index pattern is a dependency of
// the objects, owned by the site.
package dashboards

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/neodeskapp/neodesk/neodesk-server/console/wazuh/catalogue"
)

const (
	indexPattern = "wazuh-alerts-*"
	indexRef     = "kibanaSavedObjectMeta.searchSourceJSON.index"
	panelVersion = "2.19.6" // Oldest supported OpenSearch Dashboards panel format.
)

type object struct {
	Type             string            `json:"type"`
	ID               string            `json:"id"`
	Attributes       map[string]any    `json:"attributes"`
	References       []reference       `json:"references"`
	MigrationVersion map[string]string `json:"migrationVersion"`
}

type reference struct {
	Name string `json:"name"`
	Type string `json:"type"`
	ID   string `json:"id"`
}

type properties map[string]any

type fields struct {
	metadata  map[string]string
	catalogue map[string]catalogue.Field
	values    map[string]map[string]bool
}

func panelFields() fields {
	f := fields{
		metadata:  map[string]string{timestamp: "date", ruleGroup: "keyword", ruleID: "keyword", ruleDescription: "keyword", ruleLevel: "number"},
		catalogue: make(map[string]catalogue.Field),
		values:    map[string]map[string]bool{eventType: {}, category: {}, action: {}},
	}
	for _, field := range catalogue.Fields() {
		f.catalogue[field.Path] = field
		if len(field.Values) != 0 {
			allowed := make(map[string]bool, len(field.Values))
			for _, value := range field.Values {
				allowed[value] = true
			}
			f.values[field.Path] = allowed
		}
	}
	for _, row := range catalogue.Rows() {
		if row.Type != "" {
			f.values[eventType][row.Type] = true
		}
		f.values[category][string(row.Category)] = true
		if row.Kind == catalogue.AuditAction {
			f.values[action][row.Key] = true
		}
	}
	return f
}

// require turns catalogue paths into alert paths. Wazuh 4.x writes decoded
// strings and numbers as keyword fields, including durations.

func (f fields) require(path string, allowed ...string) (string, error) {
	name := path
	kind, ok := f.metadata[path]
	if !ok {
		field, found := f.catalogue[path]
		if !found {
			return "", fmt.Errorf("unknown field %q", path)
		}
		switch field.Type {
		case catalogue.String, catalogue.Number:
			kind, name = "keyword", "data."+path
		default:
			return "", fmt.Errorf("unsupported catalogue type %s for %q", field.Type, path)
		}
	}
	for _, want := range allowed {
		if kind == want {
			return name, nil
		}
	}
	return "", fmt.Errorf("field %q has type %s, expected %v", path, kind, allowed)
}

func (f fields) clause(c condition) (properties, error) {
	switch c.kind {
	case "terms":
		if len(c.values) == 0 {
			return nil, fmt.Errorf("filter for %q has no values", c.field)
		}
		if allowed, tracked := f.values[c.field]; tracked {
			for _, value := range c.values {
				if !allowed[value] {
					return nil, fmt.Errorf("unknown catalogue filter value %q for %q", value, c.field)
				}
			}
		}
		field, err := f.require(c.field, "keyword")
		return properties{"terms": properties{field: c.values}}, err
	case "exists", "missing":
		field, err := f.require(c.field, "keyword", "number", "date")
		clause := properties{"exists": properties{"field": field}}
		if c.kind == "missing" {
			return properties{"bool": properties{"must_not": []properties{clause}}}, err
		}
		return clause, err
	case "range":
		field, err := f.require(c.field, "number")
		return properties{"range": properties{field: properties{"gte": c.minimum}}}, err
	}
	return nil, fmt.Errorf("unsupported filter %q", c.kind)
}

func (f fields) visualization(p panel) (properties, error) {
	kind := "table"
	if p.buckets[0].kind == "date_histogram" {
		kind = "histogram"
	}
	var aggs []properties
	if p.latest != "" {
		field, err := f.require(p.latest, "keyword")
		if err != nil {
			return nil, err
		}
		sortField, err := f.require(timestamp, "date")
		if err != nil {
			return nil, err
		}
		aggs = append(aggs, properties{"id": "latest", "type": "top_hits", "schema": "metric", "enabled": true,
			"params": properties{"field": field, "sortField": sortField, "sortOrder": "desc",
				"size": 1, "aggregate": "concat", "customLabel": "Latest rule description"},
		})
	}
	aggs = append(aggs, properties{"id": "1", "enabled": true, "type": "count", "schema": "metric", "params": properties{}})
	for i, b := range p.buckets {
		params := properties{"customLabel": b.label}
		schema := "bucket"
		var allowed []string
		switch b.kind {
		case "terms":
			allowed = []string{"keyword"}
			params["size"], params["orderBy"], params["order"] = b.size, "1", "desc"
			if b.field == ruleLevel {
				allowed = []string{"number"}
				params["orderBy"], params["order"] = "_key", "asc"
			}
			if kind == "histogram" {
				schema = "group"
			}
		case "date_histogram":
			allowed = []string{"date"}
			schema = "segment"
			params["interval"], params["min_doc_count"] = "auto", 1
		default:
			return nil, fmt.Errorf("unsupported aggregation %q", b.kind)
		}
		field, err := f.require(b.field, allowed...)
		if err != nil {
			return nil, err
		}
		params["field"] = field
		aggs = append(aggs, properties{
			"id": fmt.Sprint(i + 2), "enabled": true, "type": b.kind, "schema": schema, "params": params,
		})
	}
	return properties{"title": p.title, "type": kind, "params": properties{}, "aggs": aggs}, nil
}

// hourChart groups hourly date buckets in the browser so that it does not
// need a scripted field on the site's index pattern.
func (f fields) hourChart(p panel, filters []properties) (properties, error) {
	field, err := f.require(timestamp, "date")
	if err != nil {
		return nil, err
	}
	var contextFilters = []any{
		"%dashboard_context-filter_clause%",
		properties{"range": properties{field: properties{"%timefilter%": true}}},
	}
	for _, filter := range filters {
		contextFilters = append(contextFilters, filter)
	}
	search := properties{
		"size": 0,
		"query": properties{"bool": properties{
			"filter": contextFilters, "must": []string{"%dashboard_context-must_clause%"},
			"must_not": []string{"%dashboard_context-must_not_clause%"},
		}},
		"aggs": properties{"hours": properties{"date_histogram": properties{
			"field": field, "fixed_interval": "1h", "time_zone": "UTC", "min_doc_count": 1,
		}}},
	}
	spec := properties{
		"$schema": "https://vega.github.io/schema/vega-lite/v5.json",
		"data": properties{
			"url":    properties{"index": indexPattern, "body": search},
			"format": properties{"property": "aggregations.hours.buckets"},
		},
		"transform": []properties{{"calculate": "utchours(toDate(datum.key))", "as": "hour"}},
		"mark":      "bar",
		"encoding": properties{
			"x": properties{"field": "hour", "type": "ordinal", "title": "Hour (UTC)", "scale": properties{
				"domain": []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23},
			}},
			"y": properties{"field": "doc_count", "aggregate": "sum", "type": "quantitative", "title": "Session starts"},
		},
	}
	rawSpec, err := json.Marshal(spec)
	if err != nil {
		return nil, err
	}
	return properties{"title": p.title, "type": "vega", "params": properties{"spec": string(rawSpec)}, "aggs": []any{}}, nil
}

func (f fields) savedPanel(p panel) (object, error) {
	r := reference{Name: indexRef, Type: "index-pattern", ID: indexPattern}
	obj := object{
		Type: "visualization", ID: "neodesk-" + p.id,
		Attributes: properties{"title": p.title, "description": p.description},
		References: []reference{r},
	}
	var filters, clauses []properties
	for i, c := range append([]condition{oneOf(ruleGroup, "neodesk")}, p.filters...) {
		clause, err := f.clause(c)
		if err != nil {
			return object{}, err
		}
		clauses = append(clauses, clause)
		ref := fmt.Sprintf("kibanaSavedObjectMeta.searchSourceJSON.filter[%d].meta.index", i)
		obj.References = append(obj.References, reference{Name: ref, Type: r.Type, ID: r.ID})
		alias := ""
		if i == 0 {
			alias = "NeoDesk alerts"
		}
		filters = append(filters, properties{
			"meta":  properties{"alias": alias, "disabled": false, "negate": false, "indexRefName": ref},
			"query": clause,
		})
	}
	query, err := json.Marshal(properties{
		"indexRefName": indexRef, "query": properties{"language": "kuery", "query": ""}, "filter": filters,
	})
	if err != nil {
		return object{}, err
	}
	obj.Attributes["kibanaSavedObjectMeta"] = properties{"searchSourceJSON": string(query)}
	if len(p.columns) != 0 {
		columns := make([]string, 0, len(p.columns))
		for _, path := range p.columns {
			field, err := f.require(path, "keyword", "number", "date")
			if err != nil {
				return object{}, err
			}
			columns = append(columns, field)
		}
		timeField, err := f.require(timestamp, "date")
		if err != nil {
			return object{}, err
		}
		obj.Type = "search"
		obj.MigrationVersion = map[string]string{"search": "7.9.3"}
		obj.Attributes["columns"] = columns
		obj.Attributes["sort"] = [][]string{{timeField, "desc"}}
		return obj, nil
	}

	var vis properties
	if p.hours {
		vis, err = f.hourChart(p, clauses)
	} else {
		vis, err = f.visualization(p)
	}
	if err != nil {
		return object{}, err
	}
	state, err := json.Marshal(vis)
	if err != nil {
		return object{}, err
	}
	obj.Attributes["visState"], obj.Attributes["uiStateJSON"] = string(state), "{}"
	obj.MigrationVersion = map[string]string{"visualization": "7.10.0"}
	return obj, nil
}

func savedBoard(b board, refs []reference) (object, error) {
	var panels []properties
	x, y := 0, 0
	for i, p := range b.panels {
		w, h := 24, 16
		if len(p.columns) != 0 || p.hours || p.wide {
			w, h = 48, 18
		}
		if x+w > 48 {
			return object{}, fmt.Errorf("%s: incomplete row before %s", b.title, p.title)
		}
		id := fmt.Sprint(i + 1)
		panels = append(panels, properties{
			"version": panelVersion, "panelIndex": id, "panelRefName": refs[i].Name, "embeddableConfig": properties{},
			"gridData": properties{"i": id, "x": x, "y": y, "w": w, "h": h},
		})
		x += w
		if x == 48 {
			x, y = 0, y+h
		}
	}
	if x != 0 {
		return object{}, fmt.Errorf("%s: incomplete last row", b.title)
	}
	rawPanels, err := json.Marshal(panels)
	if err != nil {
		return object{}, err
	}
	return object{
		Type: "dashboard", ID: "neodesk-" + b.id, References: refs,
		MigrationVersion: map[string]string{"dashboard": "7.9.3"},
		Attributes: properties{
			"title": b.title, "description": b.description, "panelsJSON": string(rawPanels),
			"optionsJSON": `{"useMargins":true,"hidePanelTitles":false}`, "version": 1, "timeRestore": false,
			"kibanaSavedObjectMeta": properties{"searchSourceJSON": `{"query":{"language":"kuery","query":""},"filter":[]}`},
		},
	}, nil
}

// Write writes one saved object per line, in a stable order.
func Write(w io.Writer) error {
	f := panelFields()
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	for _, b := range boards() {
		var refs []reference
		for i, p := range b.panels {
			obj, err := f.savedPanel(p)
			if err != nil {
				return fmt.Errorf("%s / %s: %w", b.title, p.title, err)
			}
			if err := enc.Encode(obj); err != nil {
				return err
			}
			refs = append(refs, reference{Name: fmt.Sprintf("panel_%d", i), Type: obj.Type, ID: obj.ID})
		}
		obj, err := savedBoard(b, refs)
		if err != nil {
			return err
		}
		if err := enc.Encode(obj); err != nil {
			return err
		}
	}
	return nil
}
