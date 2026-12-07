// Package dashboards generates the saved objects for NeoDesk's event dashboards
// in OpenSearch Dashboards. The Wazuh alert index pattern is a dependency of
// the objects, owned by the site.
package dashboards

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/neodeskapp/neodesk/neodesk-server/console/wazuh/catalogue"
)

const (
	indexPattern = "wazuh-alerts-*"
	indexRef     = "kibanaSavedObjectMeta.searchSourceJSON.index"
	panelVersion = "2.19.6" // Oldest supported OpenSearch Dashboards panel format.
)

// Earlier versions shipped these recent-event panels as saved searches.
// The current visualizations reuse their IDs under a different object type.
const retiredObjects = `search/neodesk-account-role-changes
search/neodesk-access-changes
search/neodesk-high-level-audit
search/neodesk-latest-events
search/neodesk-latest-failed-fleet-runs
search/neodesk-latest-session-alarms
search/neodesk-latest-session-refusals
search/neodesk-latest-session-transfers
search/neodesk-latest-sessions
search/neodesk-security-device-token-refusals
search/neodesk-security-relay-node-reports
search/neodesk-security-suppression-summaries
search/neodesk-security-waiting-join-requests
`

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
	used      map[string]struct{}
}

func panelFields() fields {
	f := fields{
		metadata:  map[string]string{timestamp: "date", ruleGroup: "keyword", ruleID: "keyword", ruleDescription: "keyword", ruleLevel: "number"},
		catalogue: make(map[string]catalogue.Field),
		values:    map[string]map[string]bool{eventType: {}, category: {}, action: {}},
		used:      make(map[string]struct{}),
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
			if !ok {
				f.used[name] = struct{}{}
			}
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
	case "and", "or":
		var clauses []properties
		for _, child := range c.children {
			clause, err := f.clause(child)
			if err != nil {
				return nil, err
			}
			clauses = append(clauses, clause)
		}
		if c.kind == "or" {
			return properties{"bool": properties{"should": clauses, "minimum_should_match": 1}}, nil
		}
		return properties{"bool": properties{"filter": clauses}}, nil
	}
	return nil, fmt.Errorf("unsupported filter %q", c.kind)
}

func (f fields) visualization(p panel) (properties, error) {
	kind := "table"
	if p.buckets[0].kind == "date_histogram" {
		kind = "histogram"
	}
	count := p.count
	if count == "" {
		count = "Alerts"
	}
	params := properties{"perPage": p.pageSize}
	if kind == "histogram" {
		params = properties{
			"addLegend": len(p.buckets) > 1, "legendPosition": "bottom",
			"valueAxes": []properties{{
				"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value", "position": "left", "show": true,
				"style": properties{}, "scale": properties{"type": "linear", "mode": "normal"},
				"labels": properties{"show": true, "rotate": 0, "filter": false, "truncate": 100},
				"title":  properties{"text": count},
			}},
		}
	}
	aggs := []properties{{"id": "1", "enabled": true, "type": "count", "schema": "metric",
		"params": properties{"customLabel": count}}}
	if p.latest.field != "" {
		latest, err := f.topHit("latest", p.latest)
		if err != nil {
			return nil, err
		}
		aggs = append(aggs, latest)
	}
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
				params["orderBy"], params["order"] = "_key", "desc"
			}
			if kind == "histogram" {
				schema = "group"
			}
		case "filters":
			field, err := f.require(b.field, "keyword")
			if err != nil {
				return nil, err
			}
			var named []properties
			var values []string
			for _, series := range b.series {
				if series.label == "" {
					return nil, fmt.Errorf("no legend label for %q", series.value)
				}
				if _, err := f.clause(oneOf(b.field, series.value)); err != nil {
					return nil, err
				}
				value := fmt.Sprintf("%q", series.value)
				values = append(values, value)
				named = append(named, properties{"label": series.label, "input": properties{
					"language": "kuery", "query": field + ": " + value,
				}})
			}
			if b.other != "" {
				named = append(named, properties{"label": b.other, "input": properties{
					"language": "kuery", "query": "not " + field + ": (" + strings.Join(values, " or ") + ")",
				}})
			}
			aggs = append(aggs, properties{"id": fmt.Sprint(i + 2), "enabled": true, "type": b.kind,
				"schema": "group", "params": properties{"filters": named}})
			continue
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
	return properties{"title": p.title, "type": kind, "params": params, "aggs": aggs}, nil
}

func (f fields) topHit(id string, c column) (properties, error) {
	field, err := f.require(c.field, "keyword", "number", "date")
	if err != nil {
		return nil, err
	}
	return properties{"id": id, "type": "top_hits", "schema": "metric", "enabled": true,
		"params": properties{"field": field, "sortField": timestamp, "sortOrder": "desc",
			"size": 1, "aggregate": "concat", "customLabel": c.label},
	}, nil
}

// Group by the event identifier so that two alerts processed in the same
// millisecond still get individual rows. Duplicate deliveries of one event
// occupy one row, showing the most recent copy.
func (f fields) recentTable(p panel) (properties, error) {
	event, err := f.require(eventID, "keyword")
	if err != nil {
		return nil, err
	}
	aggs := []properties{
		{"id": "time", "enabled": true, "type": "max", "schema": "metric",
			"params": properties{"field": timestamp, "customLabel": "Alert time"}},
		{"id": "event", "enabled": true, "type": "terms", "schema": "bucket",
			"params": properties{"field": event, "size": p.pageSize, "orderBy": "time", "order": "desc", "customLabel": "Event ID"}},
	}
	for i, c := range p.columns {
		agg, err := f.topHit(fmt.Sprint(i+1), c)
		if err != nil {
			return nil, err
		}
		aggs = append(aggs, agg)
	}
	return properties{"title": p.title, "type": "table", "params": properties{"perPage": p.pageSize}, "aggs": aggs}, nil
}

// hourChart groups hourly date buckets in the browser so that it does not
// need a scripted field on the site's index pattern.
func (f fields) hourChart(p panel, filters []properties) (properties, error) {
	field, err := f.require(timestamp, "date")
	if err != nil {
		return nil, err
	}
	contextFilters := []any{
		"%dashboard_context-filter_clause%",
		properties{"range": properties{field: properties{"%timefilter%": true}}},
	}
	for _, filter := range filters {
		contextFilters = append(contextFilters, filter)
	}
	search := properties{"size": 0, "query": properties{"bool": properties{
		"filter": contextFilters, "must": []string{"%dashboard_context-must_clause%"},
		"must_not": []string{"%dashboard_context-must_not_clause%"},
	}}}
	search["aggs"] = properties{"hours": properties{"date_histogram": properties{
		"field": field, "fixed_interval": "1h", "time_zone": "UTC", "min_doc_count": 1,
	}}}
	spec := properties{
		"$schema": "https://vega.github.io/schema/vega-lite/v5.json",
		"config":  properties{"kibana": properties{"renderer": "svg"}},
		"data": properties{
			"url":    properties{"index": indexPattern, "body": search},
			"format": properties{"property": "aggregations.hours.buckets"},
		},
		"transform": []properties{{"calculate": "utchours(toDate(datum.key))", "as": "hour"}},
		"mark":      properties{"type": "bar", "color": chartPalette[0]},
		"encoding": properties{
			"x": properties{"field": "hour", "type": "ordinal", "title": "Hour (UTC)", "axis": properties{"labelAngle": 0}, "scale": properties{
				"domain": []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23},
			}},
			"y": properties{
				"field": "doc_count", "aggregate": "sum", "type": "quantitative", "title": "Session starts",
				// Vega-Lite compiles the hourly sums into data_0. Give
				// the empty chart a finite axis when no sessions match.
				"scale": properties{"domain": properties{
					"expr": "[0, length(data('data_0')) ? max(1, extent(pluck(data('data_0'), 'sum_doc_count'))[1]) : 1]",
				}},
			},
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
	description := p.description
	if description == "" {
		switch {
		case len(p.columns) != 0:
			description = "Most recent matching NeoDesk events, ordered by Wazuh alert time."
		case p.hours || p.buckets[0].kind == "date_histogram":
			description = "Counts matching alerts by the time Wazuh processed them."
		default:
			description = "Counts matching alerts in the selected time range."
		}
	}
	switch {
	case len(p.columns) != 0:
		description += " One row per NeoDesk event ID."
	case p.hours || p.buckets[0].kind == "date_histogram":
		description += " Resent events count again if Wazuh writes another alert."
	}
	obj := object{
		Type: "visualization", ID: "neodesk-" + p.id,
		Attributes: properties{"title": p.title, "description": description},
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
	var vis properties
	switch {
	case len(p.columns) != 0:
		vis, err = f.recentTable(p)
	case p.hours:
		vis, err = f.hourChart(p, clauses)
	default:
		vis, err = f.visualization(p)
	}
	if err != nil {
		return object{}, err
	}
	state, err := json.Marshal(vis)
	if err != nil {
		return object{}, err
	}
	uiState, err := json.Marshal(panelUI(p))
	if err != nil {
		return object{}, err
	}
	obj.Attributes["visState"], obj.Attributes["uiStateJSON"] = string(state), string(uiState)
	obj.MigrationVersion = map[string]string{"visualization": "7.10.0"}
	return obj, nil
}

func panelUI(p panel) properties {
	var widths []properties
	switch {
	case len(p.colors) > 0:
		return properties{"vis": properties{"colors": p.colors}}
	case p.latest.field != "":
		widths = []properties{{"colIndex": 0, "width": 112}, {"colIndex": 1, "width": 96}}
		if p.latest.field == "neodesk.server.url" {
			widths[0]["width"] = 325
		}
	case len(p.columns) != 0:
		// The grid shows the Event ID bucket before the Alert time metric.
		// Leave room for Wazuh's default MMM D, YYYY @ HH:mm:ss.SSS.
		widths = []properties{{"colIndex": 0, "width": 326}, {"colIndex": 1, "width": 220}}
		for i, column := range p.columns {
			if column.width > 0 {
				widths = append(widths, properties{"colIndex": i + 2, "width": column.width})
			}
		}
	case len(p.buckets) == 1 && p.buckets[0].kind == "date_histogram":
		return properties{"vis": properties{"colors": map[string]string{
			"Count": chartPalette[0], "Alerts": chartPalette[0], p.count: chartPalette[0],
		}}}
	case len(p.buckets) > 1 && p.buckets[1].field == category:
		return properties{"vis": properties{"colors": categoryColors}}
	case len(p.buckets) > 1 && len(p.buckets[1].series) > 0:
		colors := make(map[string]string)
		for i, series := range p.buckets[1].series {
			colors[series.label] = chartPalette[i%len(chartPalette)]
		}
		if other := p.buckets[1].other; other != "" {
			colors[other] = chartPalette[len(p.buckets[1].series)%len(chartPalette)]
		}
		return properties{"vis": properties{"colors": colors}}
	default:
		return properties{}
	}
	return properties{"vis": properties{"columnsWidth": widths}}
}

func savedBoard(b board, refs []reference) (object, error) {
	var panels []properties
	x, y, rowHeight := 0, 0, 0
	for i, p := range b.panels {
		w, h := 24, 13
		switch {
		case p.hours:
			w, h = 48, 10
		case p.pageSize > 0:
			// A grid unit is 28 px with margins. Native rows use 34 px
			// and the panel title, toolbar, header and pager need their own space.
			h = (154 + 34*p.pageSize + 27) / 28
		}
		if p.wide || len(p.columns) != 0 {
			w = 48
		}
		if x+w > 48 {
			x, y, rowHeight = 0, y+rowHeight, 0
		}
		id := fmt.Sprint(i + 1)
		panels = append(panels, properties{
			"version": panelVersion, "panelIndex": id, "panelRefName": refs[i].Name, "embeddableConfig": panelUI(p),
			"gridData": properties{"i": id, "x": x, "y": y, "w": w, "h": h},
		})
		x += w
		rowHeight = max(rowHeight, h)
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

// Write writes one saved object per line and returns the decoded fields the
// objects use. The installer uses the field names to extend the tenant's
// saved index pattern before those fields appear in the alerts index.
func Write(w io.Writer) ([]string, error) {
	f := panelFields()
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	for _, b := range boards() {
		var refs []reference
		for i, p := range b.panels {
			obj, err := f.savedPanel(p)
			if err != nil {
				return nil, fmt.Errorf("%s / %s: %w", b.title, p.title, err)
			}
			if err := enc.Encode(obj); err != nil {
				return nil, err
			}
			refs = append(refs, reference{Name: fmt.Sprintf("panel_%d", i), Type: obj.Type, ID: obj.ID})
		}
		obj, err := savedBoard(b, refs)
		if err != nil {
			return nil, err
		}
		if err := enc.Encode(obj); err != nil {
			return nil, err
		}
	}
	return slices.Sorted(maps.Keys(f.used)), nil
}
