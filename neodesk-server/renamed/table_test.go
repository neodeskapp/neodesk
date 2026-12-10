package renamed

import (
	"os"
	"strings"
	"testing"
)

// Every member the rename table (docs/api-renames-4.0.0.md) lists as sent
// in a request has its entry in Fields, so a request that still sends the
// old name is refused with the new one instead of losing the member.
func TestEveryRenamedRequestMemberIsRefused(t *testing.T) {
	text, err := os.ReadFile("../../docs/api-renames-4.0.0.md")
	if err != nil {
		t.Fatal(err)
	}
	has := map[[2]string]bool{}
	for _, f := range Fields {
		has[[2]string{f.Old, f.New}] = true
	}
	rows := 0
	for _, line := range strings.Split(string(text), "\n") {
		cells := strings.Split(line, "|")
		if len(cells) != 6 || !strings.HasPrefix(strings.TrimSpace(cells[1]), "`") {
			continue
		}
		old, renamed, route, where := strings.Trim(strings.TrimSpace(cells[1]), "`"), strings.Trim(strings.TrimSpace(cells[2]), "`"), strings.TrimSpace(cells[3]), strings.TrimSpace(cells[4])
		if !strings.Contains(where, "request") {
			continue
		}
		rows++
		if !has[[2]string{old, renamed}] {
			t.Errorf("%s sends %s: no entry in Fields refuses it with %s", route, old, renamed)
		}
	}
	if rows < 30 {
		t.Errorf("only %d request rows in the table", rows)
	}
}
