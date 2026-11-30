package devicefields

// ForDevice is the field with the key among fields that applies to a
// device in the organizations orgs, nil for none: fields of several
// organizations can share a key, and a device has one of them at most.
func ForDevice(fields []*Field, key string, orgs map[string]bool) *Field {
	for _, f := range fields {
		if f.Key == key && applies(f, orgs) {
			return f
		}
	}
	return nil
}
