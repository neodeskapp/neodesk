package devicefields

import (
	"errors"
	"strings"
	"testing"
)

// A file over the import limit is refused with the limit as a size
// people read, in decimal units.
func TestImportLimitIsADecimalSize(t *testing.T) {
	_, err := ReadCSV(make([]byte, MaxImportBytes+1))
	var r *Refusal
	if !errors.As(err, &r) || !strings.Contains(r.English, "larger than 2.1 MB") {
		t.Errorf("refusal %#v", err)
	}
}
