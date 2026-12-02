package main

import (
	"bytes"
	"flag"
	"io"
	"log"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/config"
	"github.com/neodeskapp/neodesk/neodesk-server/db"
	"github.com/neodeskapp/neodesk/neodesk-server/serverzone"
)

// SERVER_TIMEZONE names the server's time zone; the start stops on a name
// that is no time zone, with a message that names the variable.
func TestServerTimezoneVariable(t *testing.T) {
	t.Setenv("TZ", "America/New_York")
	t.Setenv("SERVER_TIMEZONE", "Pacific/Auckland")
	cfg := configureWith(t)
	t.Cleanup(serverzone.Swap(nil))
	if err := applyServerZone(cfg); err != nil {
		t.Fatal(err)
	}
	if serverzone.Name() != "Pacific/Auckland" {
		t.Fatalf("server zone %q, want Pacific/Auckland", serverzone.Name())
	}

	t.Setenv("SERVER_TIMEZONE", "Mars/Olympus")
	fs := flag.NewFlagSet("neodesk-server", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	if _, _, err := configure(fs, nil); err == nil || !strings.Contains(err.Error(), "SERVER_TIMEZONE") || !strings.Contains(err.Error(), "Mars/Olympus") {
		t.Fatalf("configure with an unknown zone: %v, want an error naming SERVER_TIMEZONE", err)
	}
}

// Without SERVER_TIMEZONE the server's zone is UTC, whatever the zone of
// the process, and a BILLING_TIMEZONE left over is not read: the start
// says so once.
func TestServerTimezoneDefaultsToUTCAndBillingTimezoneIsNotRead(t *testing.T) {
	t.Setenv("TZ", "America/New_York")
	t.Setenv("SERVER_TIMEZONE", "")
	t.Setenv("BILLING_TIMEZONE", "Europe/Berlin")
	var out bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(previous) })
	cfg := configureWith(t)
	berlin, _ := time.LoadLocation("Europe/Berlin")
	t.Cleanup(serverzone.Swap(berlin))
	if err := applyServerZone(cfg); err != nil {
		t.Fatal(err)
	}
	if serverzone.Name() != "UTC" {
		t.Fatalf("server zone %q, want UTC", serverzone.Name())
	}
	if got := strings.Count(out.String(), "BILLING_TIMEZONE=Europe/Berlin is not read"); got != 1 || !strings.Contains(out.String(), "SERVER_TIMEZONE") {
		t.Fatalf("log %q: want one warning naming SERVER_TIMEZONE", out.String())
	}
}

// The zone saved on the console's time settings wins over the variable,
// as the other time settings do; the billing zone an older version saved
// is not read.
func TestPersistedServerTimezone(t *testing.T) {
	database, err := db.Open(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.Migrate(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(serverzone.Swap(nil))
	for _, tc := range []struct{ saved, want string }{
		{`"server_timezone":"Asia/Tokyo"`, "Asia/Tokyo"},
		{`"billing_timezone":"Asia/Tokyo"`, "Europe/Berlin"},
		{`"server_timezone":"Mars/Olympus"`, "Europe/Berlin"},
	} {
		if err := database.SetConfig("timesync_config", `{"ntp_servers":"pool.ntp.org","max_skew_ms":2000,`+tc.saved+`}`); err != nil {
			t.Fatal(err)
		}
		cfg := config.DefaultConfig()
		cfg.ServerTimezone = "Europe/Berlin"
		applyPersistedTimeSyncConfig(cfg, database)
		if err := applyServerZone(cfg); err != nil {
			t.Fatal(err)
		}
		if serverzone.Name() != tc.want {
			t.Errorf("saved {%s}: server zone %q, want %q", tc.saved, serverzone.Name(), tc.want)
		}
	}
}
