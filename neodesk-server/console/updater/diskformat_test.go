package updater

import (
	"encoding/json"
	"strings"
	"testing"
)

// The files an update writes are read by the other binary of the update:
// the old one writes the pending marker, its backup's manifest.json and
// the result files before 4.0.0 starts, and 4.0.0 writes them before a
// rollback starts the old one again. They keep the camelCase names those
// binaries read (4.0.0-rc.3, 3.6.0); the API renames them at its edge
// (routes/settingsupdates). Changing a name here breaks an update or a
// rollback across 4.0.0.
func TestUpdateFilesKeepTheNamesOlderBinariesRead(t *testing.T) {
	note := "n"
	for _, c := range []struct {
		name  string
		value any
		names []string
	}{
		{"pending marker", pendingMarker{Kind: "update", FromCommit: "a", ToCommit: "b", PrevSHA256: "c", DataDir: "/d"},
			[]string{`"kind"`, `"from"`, `"fromCommit"`, `"to"`, `"toCommit"`, `"prevSha256"`, `"starts"`, `"dataDir"`, `"at"`}},
		{"backup manifest", BackupManifest{FilesBackedUp: 1, BinarySHA256: "s", MinRollbackVersion: "3.6.0", DataBackup: "d.tar.gz"},
			[]string{`"version"`, `"sha"`, `"timestamp"`, `"filesBackedUp"`, `"files"`, `"kind"`, `"binarySha256"`, `"minRollbackVersion"`, `"dataBackup"`}},
		{"last result", LastResult{ConsoleRestartBlocked: &note, ConsoleRestartNote: &note, RolledBack: true},
			[]string{`"savedAt"`, `"sha"`, `"applied"`, `"failed"`, `"servicesFailed"`, `"servicesRestarted"`, `"shaSaved"`, `"consoleRestartBlocked"`, `"consoleRestartNote"`, `"serverDeploy"`, `"rolledBack"`}},
		{"in progress", inProgress{StartedAt: "t", SHA: "s", PID: 1, Version: "v"},
			[]string{`"startedAt"`, `"sha"`, `"pid"`, `"version"`}},
	} {
		raw, err := json.Marshal(c.value)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range c.names {
			if !strings.Contains(string(raw), name+":") {
				t.Errorf("%s: no %s in %s", c.name, name, raw)
			}
		}
	}
}
