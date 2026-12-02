package webuilimits

import (
	"slices"
	"sort"
	"testing"
)

// Every limit of limits.ts is one of Keys, so none goes unchecked.
func TestEveryLimitIsChecked(t *testing.T) {
	var got []string
	for k := range All(t) {
		got = append(got, k)
	}
	sort.Strings(got)
	want := slices.Clone(Keys)
	sort.Strings(want)
	if !slices.Equal(got, want) {
		t.Errorf("limits.ts holds %v, the checked keys are %v", got, want)
	}
}
