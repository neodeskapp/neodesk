//go:build contract

package contract_test

import (
	"net/url"

	"github.com/neodeskapp/neodesk/neodesk-server/console/contract"
)

// The device list with device fields: each device carries the values of
// the fields the role sees, f filters by them, sortBy=field.<key> orders
// by one and the search finds text values. Admin sets up a text field and
// a restricted one with values on 900100018 and 900100019 and deletes
// both at the end of every role's turn, so the devices are as the seed
// left them.
func init() {
	list := func(name string, query string) contract.Case {
		values, err := url.ParseQuery(query)
		if err != nil {
			panic(err)
		}
		return contract.Case{Name: name, Path: "/api/devices", Query: values, Volatile: []string{"data.devices[*].groups[*].id"}}
	}
	contract.Group("devices-field-list",
		contract.Case{
			Name: "setup-field", Method: "POST", Path: "/api/device-fields", As: "admin",
			Body:     map[string]any{"key": "contract_customer", "label": "Contract customer", "type": "text"},
			Capture:  map[string]string{"customer": "data.field.id"},
			Volatile: []string{"data.field.id", "%data.field.created_at", "%data.field.updated_at", "data.field.position"},
		},
		contract.Case{
			Name: "setup-restricted", Method: "POST", Path: "/api/device-fields", As: "admin",
			Body:     map[string]any{"key": "contract_secret", "label": "Contract code", "type": "text", "restricted": true},
			Capture:  map[string]string{"secret": "data.field.id"},
			Volatile: []string{"data.field.id", "%data.field.created_at", "%data.field.updated_at", "data.field.position"},
		},
		contract.Case{
			Name: "setup-values-18", Method: "PUT", Path: "/api/devices/900100018/fields", As: "admin",
			Body:     map[string]any{"values": map[string]any{"contract_customer": "Acme Contract", "contract_secret": "zebra-77"}},
			Volatile: []string{"data.fields[*].id", "%data.fields[*].created_at", "%data.fields[*].updated_at", "data.fields[*].position"},
		},
		contract.Case{
			Name: "setup-values-19", Method: "PUT", Path: "/api/devices/900100019/fields", As: "admin",
			Body:     map[string]any{"values": map[string]any{"contract_customer": "Beta Contract"}},
			Volatile: []string{"data.fields[*].id", "%data.fields[*].created_at", "%data.fields[*].updated_at", "data.fields[*].position"},
		},

		list("list-with-fields", "sortBy=id&sortOrder=asc"),
		list("filter-eq", "f=contract_customer:eq:acme%20contract&sortBy=id&sortOrder=asc"),
		list("filter-contains", "f=contract_customer:contains:CONTRACT&sortBy=id&sortOrder=asc"),
		list("filter-empty", "f=contract_customer:empty&status=banned"),
		list("filter-restricted", "f=contract_secret:notempty&sortBy=id&sortOrder=asc"),
		list("filter-unknown-key", "f=no_such_field:eq:x"),
		list("filter-bad-operator", "f=contract_customer:min:3"),
		list("filter-broken", "f=broken"),
		list("sort-by-field", "sortBy=field.contract_customer&sortOrder=desc&f=contract_customer:notempty"),
		list("sort-by-restricted-field", "sortBy=field.contract_secret&sortOrder=asc&f=contract_customer:notempty"),
		list("search-field-value", "search=beta%20contr&sortBy=id&sortOrder=asc"),
		list("search-restricted-value", "search=zebra-77&sortBy=id&sortOrder=asc"),

		contract.Case{
			Name: "cleanup-field", Method: "DELETE", Path: "/api/device-fields/{customer}", As: "admin",
			Query: url.Values{"confirm": {"true"}}, Volatile: []string{"data.deleted"},
		},
		contract.Case{
			Name: "cleanup-restricted", Method: "DELETE", Path: "/api/device-fields/{secret}", As: "admin",
			Query: url.Values{"confirm": {"true"}}, Volatile: []string{"data.deleted"},
		},
	)
}
