package wazuh

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"slices"
)

type inventoryIndex struct {
	name      string
	since     Version
	nameField string
	fields    []string
}

var v4Inventory = map[string]inventoryIndex{
	"hardware":           {"hardware", V(4, 13, 0), "host.serial_number", []string{"host.serial_number"}},
	"network-cards":      {"interfaces", V(4, 13, 0), "interface.name", []string{"interface.name", "interface.type", "interface.state", "host.mac"}},
	"packages":           {"packages", V(4, 13, 0), "package.name", []string{"package.name", "package.version", "package.architecture", "package.vendor"}},
	"hotfixes":           {"hotfixes", V(4, 13, 0), "package.hotfix.name", []string{"package.hotfix.name"}},
	"services":           {"services", V(4, 14, 0), "service.name", []string{"service.name", "service.state", "service.start_type", "service.description"}},
	"users":              {"users", V(4, 14, 0), "user.name", []string{"user.name", "user.id", "user.full_name", "user.type"}},
	"browser-extensions": {"browser-extensions", V(4, 14, 0), "package.name", []string{"package.name", "package.version", "package.vendor", "browser.name"}},
}

func (i inventoryIndex) pattern() string {
	return "wazuh-states-inventory-" + i.name + "-*"
}

func inventoryFilter(a stateAgent) map[string]any {
	return stateFilter(stateTerm("agent.id", a.ID), stateTerm("agent.name", a.Name))
}

func (c *v4) InventorySummary(ctx context.Context, version Version, manager string, agents []stateAgent) (map[string]InventoryState, error) {
	if !validStateManager(manager) || len(agents) == 0 || len(agents) > inventoryBatchSize || !c.DeviceStateAvailable(version, SyncInventory) {
		return nil, partialState(TargetIndexer)
	}
	all, linked := map[string]any{}, map[string]any{}
	out := make(map[string]InventoryState, len(agents))
	for _, a := range agents {
		if !agentIDPattern.MatchString(a.ID) || a.ID == c.ManagerAgent() || !agentNamePattern.MatchString(a.Name) {
			return nil, partialState(TargetIndexer)
		}
		filter := inventoryFilter(a)
		all[a.ID] = filter
		if a.Linked {
			linked[a.ID] = filter
		}
		out[a.ID] = InventoryState{MACs: []string{}}
	}
	var queries []string
	var payload bytes.Buffer
	enc := json.NewEncoder(&payload)
	for _, kind := range []string{"network-cards", "hardware", "hotfixes", "services", "users", "browser-extensions"} {
		idx := v4Inventory[kind]
		filters := linked
		if kind == "network-cards" {
			filters = all
		}
		if len(filters) == 0 || !version.AtLeast(idx.since) {
			continue
		}
		keys := make([]string, 0, len(filters))
		for id := range filters {
			keys = append(keys, id)
		}
		slices.Sort(keys)
		agg := map[string]any{"filters": map[string]any{"filters": filters}}
		if kind == "network-cards" || kind == "hardware" {
			size := 1
			if kind == "network-cards" {
				size = 16
			}
			agg["aggs"] = map[string]any{"sample": map[string]any{"top_hits": map[string]any{
				"size": size, "_source": append([]string{"agent.id", "agent.name"}, idx.fields...),
				"sort": []any{stateSort(idx.nameField, "asc", "keyword")},
			}}}
		}
		if err := enc.Encode(map[string]any{"index": idx.pattern(), "ignore_unavailable": true}); err != nil {
			return nil, err
		}
		if err := enc.Encode(map[string]any{"size": 0, "track_total_hits": false, "timeout": "8s",
			"query": stateFilter(stateTerm(stateManagerField, manager), stateTerms("agent.id", keys)), "aggs": map[string]any{"agents": agg}}); err != nil {
			return nil, err
		}
		queries = append(queries, kind)
	}
	var reply struct {
		Responses []stateSearchResult `json:"responses"`
	}
	if _, err := c.indexerCall(withAnswerLimit(ctx, 3<<20), http.MethodPost, "/_msearch", nil,
		rawBody{data: payload.Bytes(), contentType: "application/x-ndjson"}, c.indexerAuth(), &reply); err != nil {
		return nil, err
	}
	if len(reply.Responses) != len(queries) {
		return nil, partialState(TargetIndexer)
	}
	for i, r := range reply.Responses {
		if err := r.check(); err != nil {
			return nil, err
		}
		kind := queries[i]
		var result struct {
			Agents struct {
				Buckets map[string]struct {
					Count  *int64 `json:"doc_count"`
					Sample struct {
						Hits struct {
							Items []struct {
								Source struct {
									Agent struct {
										ID   string `json:"id"`
										Name string `json:"name"`
									} `json:"agent"`
									Host struct {
										MAC    string `json:"mac"`
										Serial string `json:"serial_number"`
									} `json:"host"`
									Interface struct {
										Name string `json:"name"`
									} `json:"interface"`
								} `json:"_source"`
							} `json:"hits"`
						} `json:"hits"`
					} `json:"sample"`
				} `json:"buckets"`
			} `json:"agents"`
		}
		expected := len(linked)
		if kind == "network-cards" {
			expected = len(all)
		}
		if json.Unmarshal(r.Aggregations, &result) != nil || len(result.Agents.Buckets) != expected {
			return nil, partialState(TargetIndexer)
		}
		for _, a := range agents {
			if !a.Linked && kind != "network-cards" {
				continue
			}
			b, ok := result.Agents.Buckets[a.ID]
			if !ok || b.Count == nil || *b.Count < 0 || *b.Count > stateMaxCount {
				return nil, partialState(TargetIndexer)
			}
			v := out[a.ID]
			switch kind {
			case "network-cards", "hardware":
				cap := int64(1)
				if kind == "network-cards" {
					cap = 16
					if a.Linked {
						v.NetworkCardCount = b.Count
					}
				}
				hits := b.Sample.Hits.Items
				if hits == nil || int64(len(hits)) != min(*b.Count, cap) {
					return nil, partialState(TargetIndexer)
				}
				for _, hit := range hits {
					src := hit.Source
					if src.Agent.ID != a.ID || src.Agent.Name != a.Name {
						return nil, partialState(TargetIndexer)
					}
					if kind == "hardware" {
						v.Serial = stateText(src.Host.Serial, 128)
					} else {
						mac := normalizedMAC(src.Host.MAC)
						if mac != "" && !slices.Contains(v.MACs, mac) {
							v.MACs = append(v.MACs, mac)
						}
						if a.Linked {
							v.NetworkCards = append(v.NetworkCards, NetworkCard{stateText(src.Interface.Name, 128), mac})
						}
					}
				}
				slices.Sort(v.MACs)
			case "hotfixes":
				v.Hotfixes = *b.Count
			case "services":
				v.Services = b.Count
			case "users":
				v.Users = b.Count
			case "browser-extensions":
				v.BrowserExtensions = b.Count
			}
			out[a.ID] = v
		}
	}
	return out, nil
}
