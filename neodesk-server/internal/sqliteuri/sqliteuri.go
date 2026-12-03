// Package sqliteuri builds the "file:" URIs the SQLite driver opens.
package sqliteuri

import "strings"

// escaper writes the characters SQLite's URI parser reads as syntax in
// the path of a file: URI: % starts an escape, ? the query and # the
// fragment. The driver also splits the DSN at its first ?.
var escaper = strings.NewReplacer("%", "%25", "?", "%3F", "#", "%23")

// File returns the URI of the database file at path, with query (without
// the ?) as its parameters when it is not empty. A path with %, ? or #
// in it, such as a test's temp directory "TestXsqlite#01...", opens that
// file and not one named by the part before the character.
func File(path, query string) string {
	uri := "file:" + escaper.Replace(path)
	if query != "" {
		uri += "?" + query
	}
	return uri
}
