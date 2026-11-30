package devicefields

import (
	"strings"
	"testing"
)

func TestSplitTag(t *testing.T) {
	for tag, want := range map[string]string{
		"customer:Acme":         "customer|Acme",
		" Room : 1.14 ":         "Room|1.14",
		"url:https://x.example": "url|https://x.example",
		"10:30":                 "",
		"vip":                   "",
		"customer:":             "",
		":Acme":                 "",
	} {
		name, value, ok := SplitTag(tag)
		got := ""
		if ok {
			got = name + "|" + value
		}
		if got != want {
			t.Errorf("SplitTag(%q) = %q, want %q", tag, got, want)
		}
	}
}

func TestProposeKey(t *testing.T) {
	for name, want := range map[string]string{
		"Customer":                      "customer",
		"Room number":                   "room_number",
		"Gerät-Größe":                   "geraet_groesse",
		"2nd site":                      "f_2nd_site",
		"???":                           "field",
		"__a__b__":                      "a_b",
		strings.Repeat("abcdefghij", 5): "abcdefghijabcdefghijabcdefghijabcdefghij",
	} {
		got := ProposeKey(name)
		if got != want || !ValidKey(got) {
			t.Errorf("ProposeKey(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestTagGroups(t *testing.T) {
	devices := []TagDevice{
		{ID: "B", Name: "pc-b", Tags: []string{"customer:Globex", "Customer Name:x"}},
		{ID: "A", Name: "pc-a", Tags: []string{"Customer:Acme", "customer:acme", "site:Berlin", "site:Hamburg", "customer_name:y"}},
		{ID: "C", Name: "pc-c", Tags: []string{"Customer:Initech", "note:" + strings.Repeat("x", MaxText+1)}},
	}
	groups := TagGroups(devices, []*Field{{Key: "site"}})
	byName := map[string]*TagGroup{}
	var names []string
	for _, g := range groups {
		byName[strings.ToLower(g.Name)] = g
		names = append(names, g.Name)
	}
	if strings.Join(names, ",") != "customer,Customer Name,customer_name,note,site" && strings.Join(names, ",") != "Customer,Customer Name,customer_name,note,site" {
		t.Fatalf("groups %v", names)
	}
	c := byName["customer"]
	// Two devices write Customer, one customer
	if c.Name != "Customer" || c.Label != "Customer" || c.Key != "customer" || len(c.Devices) != 3 || !c.Convertible() {
		t.Fatalf("customer %+v", c)
	}
	// The same value in another letter case is one value
	if c.Devices[0].DeviceID != "A" || len(c.Devices[0].Values) != 1 {
		t.Fatalf("customer devices %+v", c.Devices)
	}
	if strings.Join(c.Values, ",") != "Acme,Globex,Initech" {
		t.Fatalf("customer values %v", c.Values)
	}
	// Two names with one key: the second gets another
	if byName["customer name"].Key != "customer_name" || byName["customer_name"].Key != "customer_name_2" {
		t.Fatalf("keys %s %s", byName["customer name"].Key, byName["customer_name"].Key)
	}
	s := byName["site"]
	if s.Key != "site_2" || s.ExistingKey != "site" || len(s.Conflicts) != 1 || s.Convertible() {
		t.Fatalf("site %+v", s)
	}
	// The label starts with a capital letter, the name stays as written
	if g := byName["customer name"]; g.Label != "Customer Name" || byName["customer_name"].Label != "Customer_name" || s.Label != "Site" || s.Name != "site" {
		t.Fatalf("labels %q %q %q", g.Label, byName["customer_name"].Label, s.Label)
	}
	if n := byName["note"]; len(n.TooLong) != 1 || n.Convertible() {
		t.Fatalf("note %+v", n)
	}
}
