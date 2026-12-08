package wazuh

import (
	"slices"
	"strings"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
)

// Deleting a connection (or an organization with its connections)
// deletes every row a connection owns by statement: every table of the
// schema with a connection_id column is on ConnectionTables, so a table
// added later without it fails here.
func TestDeletingAConnectionDeletesEveryRowItOwns(t *testing.T) {
	eachWithOrganizations(t, func(t *testing.T, db *store.DB) {
		testService(t, db)
		ctx := t.Context()
		query := db.Pick(
			`SELECT m.name FROM sqlite_master m JOIN pragma_table_info(m.name) c WHERE m.type = 'table' AND c.name = 'connection_id'`,
			`SELECT table_name FROM information_schema.columns WHERE table_schema = current_schema() AND column_name = 'connection_id'`)
		rows, err := db.Query(ctx, query)
		if err != nil {
			t.Fatal(err)
		}
		var found []string
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				t.Fatal(err)
			}
			found = append(found, name)
		}
		rows.Close()
		// The installer's lease names the connection it serves; it is
		// the installation's, and ends by itself
		kept := map[string]bool{"wazuh_pack_lease": true}
		var missing []string
		for _, name := range found {
			if strings.HasPrefix(name, "wazuh_") && !kept[name] && !slices.Contains(ConnectionTables, name) {
				missing = append(missing, name)
			}
		}
		if len(found) < 10 {
			t.Fatalf("the schema shows %d tables with a connection: %v", len(found), found)
		}
		if len(missing) > 0 {
			t.Errorf("tables of a connection that deleting it leaves: %v", missing)
		}
		for _, name := range ConnectionTables {
			if !slices.Contains(found, name) {
				t.Errorf("%s is on ConnectionTables but has no connection_id column", name)
			}
		}
	})
}
