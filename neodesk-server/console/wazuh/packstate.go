package wazuh

import (
	"github.com/neodeskapp/neodesk/neodesk-server/console/httpx"
)

// PackState is the content pack installer's record for one connection,
// kept as JSON in pack_state. It holds no secret and no file of anyone
// else: only hashes, and the previous bytes of pack files and lists a
// run overwrote or deleted.
type PackState struct {
	// Installed is what this connection wrote to the manager and the
	// manager runs: the pack's version and base, and each file with the
	// hash of the bytes NeoDesk wrote. Removal deletes only such files.
	Installed *InstalledPack `json:"installed,omitempty"`
	// Journal is a change that is not verified yet: running, cut off by
	// a crash, or waiting for a restart (Wazuh before 4.13). It lists
	// the mutations the change made, nothing else.
	Journal *Journal `json:"journal,omitempty"`
	// Running is the run that holds the connection now, for the console
	// to show its progress after a disconnect.
	Running *RunningOp `json:"running,omitempty"`
	// Last is the last run: its stages and how it ended.
	Last *PackRun `json:"last,omitempty"`
}

// IsEmpty reports whether nothing is recorded.
func (p PackState) IsEmpty() bool {
	return p.Installed == nil && p.Journal == nil && p.Running == nil && p.Last == nil
}

// InstalledPack is a pack on the manager as NeoDesk wrote it.
type InstalledPack struct {
	Version     int        `json:"version"`
	SHA256      string     `json:"sha256"`
	Base        int        `json:"base"`
	Files       []PackFile `json:"files"`
	InstalledMS int64      `json:"installed_ms"`
	InstalledBy string     `json:"installed_by"`
	// Partial lists the pack's files left out because the lists they
	// use are not declared; empty when the whole pack is on.
	Partial []string `json:"partial,omitempty"`
	// TookOver is how many files of a pack installed by hand this one
	// took over, by their hashes.
	TookOver int `json:"took_over,omitempty"`
}

// PackFile is one file NeoDesk wrote to the manager, with the hash of
// the bytes it wrote.
type PackFile struct {
	Name   string   `json:"name"`
	Kind   FileKind `json:"kind"`
	SHA256 string   `json:"sha256"`
}

// The operations of the installer.
const (
	OpInstall   = "install"
	OpUninstall = "uninstall"
	OpRestart   = "restart"
)

// Journal is a change of the pack that is not verified yet.
type Journal struct {
	ID string `json:"id"`
	Op string `json:"op"`
	// Target is what Installed becomes once the change is verified (nil
	// when nothing of NeoDesk's stays); Previous is what it was before.
	Target   *InstalledPack `json:"target,omitempty"`
	Previous *InstalledPack `json:"previous,omitempty"`
	// Mutations are the writes the change made, in order. Each is saved
	// before the write it describes.
	Mutations []Mutation `json:"mutations"`
	StartedMS int64      `json:"started_ms"`
	By        string     `json:"by"`
	// Restart is set when the change waits for a restart of the manager.
	Restart *RestartState `json:"restart,omitempty"`
}

// Mutation is one write of a change: the file's hash before ("" for no
// file) and the hash the change left (""  for deleted). Previous holds the
// bytes before only when the change overwrote or deleted a file.
type Mutation struct {
	Name     string   `json:"name"`
	Kind     FileKind `json:"kind"`
	Before   string   `json:"before"`
	After    string   `json:"after"`
	Previous []byte   `json:"previous,omitempty"`
}

// RestartState is a change that waits for a confirmed restart, and what
// the confirmation started.
type RestartState struct {
	// Requested is set, and saved, before NeoDesk asks Wazuh to restart:
	// a confirmation is used once. AnalysisdStarted is analysisd's start
	// as it was just before, which tells afterwards whether the manager
	// restarted.
	Requested        bool   `json:"requested"`
	RequestedMS      int64  `json:"requested_ms,omitempty"`
	AnalysisdStarted string `json:"analysisd_started,omitempty"`
	RequestedBy      string `json:"requested_by,omitempty"`
}

// RunningOp is the run that holds the connection.
type RunningOp struct {
	ID        string `json:"id"`
	Op        string `json:"op"`
	Stage     string `json:"stage"`
	StartedMS int64  `json:"started_ms"`
	By        string `json:"by"`
}

// Results of a run.
const (
	// The pack is installed and loaded.
	PackInstalled = "installed"
	// The pack's files that need lists the manager doesn't declare are
	// left out; the rest is installed and loaded. The next install after
	// the lists are declared completes it.
	PackPartial = "partial"
	// The pack was installed and loaded already; nothing changed.
	PackUnchanged = "unchanged"
	// The files are on the manager and checked; the manager loads them
	// once it restarts, which needs a confirmation.
	PackRestartNeeded = "restart_needed"
	// The pack is removed and the manager runs without it.
	PackRemoved = "removed"
	// Nothing was changed: a file of someone else, a version NeoDesk
	// can't install to, another base, another run on the same manager.
	PackRefused = "refused"
	// A step failed; RolledBack says whether the change is undone.
	PackFailed = "failed"
)

// PackRun is one run of the installer, as the routes answer it and as
// the connection keeps the last one.
type PackRun struct {
	ID string `json:"id"`
	// Operation is install, uninstall or restart.
	Operation string `json:"operation"`
	Result    string `json:"result"`
	// Version and Base are the pack the run installs; 0 for a removal.
	Version   int             `json:"version"`
	Base      int             `json:"base_rule_id"`
	By        string          `json:"by"`
	StartedAt httpx.MilliTime `json:"started_at"`
	EndedAt   httpx.MilliTime `json:"ended_at"`
	Stages    []PackStage     `json:"stages"`
	// RestartNeeded: the change waits for a confirmed restart under
	// RestartID.
	RestartNeeded bool   `json:"restart_needed"`
	RestartID     string `json:"restart_id"`
	// RolledBack: a step failed after the first change and the change is
	// undone. RollbackFailed: undoing it failed in part; the journal
	// stays and the next run tries again; Conflicts names files that
	// changed meanwhile and were left alone.
	RolledBack     bool     `json:"rolled_back"`
	RollbackFailed bool     `json:"rollback_failed"`
	Conflicts      []string `json:"conflicts"`
	// Error is NeoDesk's sentence for why the run failed or was refused.
	Error string `json:"error"`
	// Requests is how many requests the run sent to Wazuh.
	Requests int `json:"request_count"`
	// Seconds is how long the run took.
	Seconds float64 `json:"duration_seconds"`
	// AuditError is set when the run's audit entry could not be written.
	AuditError string `json:"audit_error,omitempty"`
}

// The stages of a run, in their order. A stage with a Subject appears
// once per file, node or check.
const (
	PackStageResolve    = "resolve"   // a restart asked for earlier: did the manager restart?
	PackStageRecover    = "recover"   // an earlier change that stopped half way is undone
	PackStageVersion    = "version"   // the Wazuh version takes the pack
	PackStageRead       = "read"      // what the manager has under the pack's names
	PackStageDeclare    = "declare"   // which of the pack's lists the manager declares
	PackStageBaseline   = "baseline"  // Wazuh's warnings before the change
	PackStageUpload     = "upload"    // a file uploaded, kept or left out
	PackStageRemove     = "remove"    // a file removed or left
	PackStageReadBack   = "read_back" // the uploaded files are on the manager as sent
	PackStageValidate   = "validate"  // the configuration and the ruleset load
	PackStageWarnings   = "warnings"  // no new warning that a rule is dropped or skipped
	PackStageLogtest    = "logtest"   // the spot check
	PackStageLoad       = "load"      // reload requested, or a restart is needed
	PackStageRestart    = "restart"   // the manager was asked to restart
	PackStageBack       = "back"      // the manager restarted and answers
	PackStageRecord     = "record"    // NeoDesk saved what is installed
	PackStageRollback   = "rollback"  // a file put back
	PackStageRollLoad   = "rollback_load"
	PackStageRollRecord = "rollback_record"
)

// StateWaiting is a stage that waits for a person: the restart, or lists
// the admin declares.
const StateWaiting = "waiting"

// PackStage is one step of a run, in NeoDesk's words. Code is Wazuh's
// error number of a failure; Wazuh's own text is never kept (its reason
// is in the manager's log).
type PackStage struct {
	ID       string    `json:"id"`
	Subject  string    `json:"subject,omitempty"`
	State    string    `json:"state"`
	Message  string    `json:"message"`
	Code     int       `json:"wazuh_error_code,omitempty"`
	Warnings []Warning `json:"warnings,omitempty"`
}
