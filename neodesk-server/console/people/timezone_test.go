package people

import (
	"testing"
)

func TestCheckTimeZoneTakesOnlyNamesTheServerKnows(t *testing.T) {
	for _, ok := range []string{"Europe/Berlin", " America/New_York ", "UTC", "Asia/Tokyo", ""} {
		if _, err := CheckTimeZone(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"Local", "Mars/Olympus", "../../etc/passwd", "Europe/../Berlin", "Europe Berlin", `Europe\Berlin`} {
		if _, err := CheckTimeZone(bad); err == nil {
			t.Errorf("%q taken", bad)
		}
	}
}
