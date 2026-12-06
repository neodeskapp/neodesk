package wazuh

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/wazuh/pack"
)

func install(t *testing.T, s *Service, id string, adopt ...string) *PackRun {
	t.Helper()
	run, err := s.InstallPack(t.Context(), id, "olga", adopt)
	if err != nil {
		t.Fatal(err)
	}
	return run
}

func uninstall(t *testing.T, s *Service, id string) *PackRun {
	t.Helper()
	run, err := s.UninstallPack(t.Context(), id, "olga")
	if err != nil {
		t.Fatal(err)
	}
	return run
}

// stage finds a run's stage by id and subject ("" for none).
func stage(run *PackRun, id, subject string) *PackStage {
	for i := range run.Stages {
		if run.Stages[i].ID == id && run.Stages[i].Subject == subject {
			return &run.Stages[i]
		}
	}
	return nil
}

func stageIDs(run *PackRun) []string {
	var out []string
	for _, st := range run.Stages {
		if len(out) == 0 || out[len(out)-1] != st.ID {
			out = append(out, st.ID)
		}
	}
	return out
}

func dump(run *PackRun) string {
	var b strings.Builder
	for _, st := range run.Stages {
		fmt.Fprintf(&b, "\n  %s %s %s: %s", st.ID, st.Subject, st.State, st.Message)
	}
	return b.String()
}

func (m *manager) file(kind, name string) []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.files[kind+"/"+name]
}

func (m *manager) set(kind, name string, data []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if data == nil {
		delete(m.files, kind+"/"+name)
		return
	}
	m.files[kind+"/"+name] = data
}

func (m *manager) counts() (reloads, restarts, writes int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reloads, m.restarts, len(m.writes)
}

func shippedFile(t *testing.T, name string) []byte {
	f, ok := shipped(t).File(name)
	if !ok {
		t.Fatalf("no %s in the pack", name)
	}
	return f.Data
}

// packFiles is how many files the shipped pack puts on the manager.
func packFiles(t *testing.T) int {
	n := 0
	for _, f := range shipped(t).Files {
		if f.Dir != "" {
			n++
		}
	}
	return n
}

func levelEdit(b []byte) []byte {
	return bytes.Replace(b, []byte(`<rule id="117063" level="3"`), []byte(`<rule id="117063" level="9"`), 1)
}

// An install on Wazuh 4.13 or later puts the pack's files on the
// manager, reads them back, checks them, reloads analysisd once and
// records the hashes it wrote; a second install changes nothing.
func TestTheInstallPutsThePackOnAndRecordsIt(t *testing.T) {
	_, m, s, c := packWorld(t, "4.14.11")
	run := install(t, s, c.ID)
	if run.Result != PackInstalled || run.Error != "" {
		t.Fatalf("result %s %q:%s", run.Result, run.Error, dump(run))
	}
	want := []string{PackStageVersion, PackStageRead, PackStageDeclare, PackStageBaseline, PackStageUpload, PackStageReadBack, PackStageValidate,
		PackStageWarnings, PackStageLogtest, PackStageLoad, PackStageRecord}
	if got := stageIDs(run); !slices.Equal(got, want) {
		t.Errorf("stages %v, want %v", got, want)
	}
	if !bytes.Equal(m.file("rules", pack.RulesFile), shippedFile(t, pack.RulesFile)) || m.writes[0] != "put decoders/"+pack.DecodersFile {
		t.Errorf("writes %v", m.writes)
	}
	if reloads, restarts, _ := m.counts(); reloads != 1 || restarts != 0 {
		t.Errorf("reloads %d restarts %d", reloads, restarts)
	}
	after, _ := s.Connection(t.Context(), c.ID)
	in := after.Pack.Installed
	if in == nil || in.Version != shipped(t).Version || len(in.Files) != packFiles(t) || after.Pack.Journal != nil || after.Pack.Running != nil ||
		recordedHash(in, pack.RulesFile) != sum(shippedFile(t, pack.RulesFile)) {
		t.Fatalf("record: %+v", after.Pack)
	}
	again := install(t, s, c.ID)
	if again.Result != PackUnchanged || stage(again, PackStageLogtest, "") == nil {
		t.Fatalf("second install: %s%s", again.Result, dump(again))
	}
	if reloads, _, writes := m.counts(); reloads != 1 || writes != packFiles(t) {
		t.Errorf("the second install changed something: reloads %d writes %d", reloads, writes)
	}
}

// A file under one of the pack's names that NeoDesk didn't write and that
// isn't the pack's is refused, named with its hash, and left alone; an
// install that names the hash takes it over.
func TestAForeignFileIsRefusedUnlessAdopted(t *testing.T) {
	_, m, s, c := packWorld(t, "4.14.11")
	mine := []byte(pack.Marker + "\n<!--\n  NeoDesk content pack for Wazuh 4.x, version 3: edited.\n  Rule ids 117000 to 117999.\n-->\n<group name=\"mine,\"></group>\n")
	m.set("rules", pack.RulesFile, mine)
	run := install(t, s, c.ID)
	st := stage(run, PackStageRead, pack.RulesFile)
	if run.Result != PackRefused || st == nil || st.State != StateFailed || !strings.Contains(st.Message, sum(mine)) {
		t.Fatalf("result %s:%s", run.Result, dump(run))
	}
	if _, _, writes := m.counts(); writes != 0 {
		t.Errorf("writes: %v", m.writes)
	}
	if run := uninstall(t, s, c.ID); run.Result != PackRemoved || !bytes.Equal(m.file("rules", pack.RulesFile), mine) {
		t.Errorf("uninstall: %s", run.Result)
	}
	run = install(t, s, c.ID, sum(mine))
	if run.Result != PackInstalled || !bytes.Equal(m.file("rules", pack.RulesFile), shippedFile(t, pack.RulesFile)) {
		t.Fatalf("adopted: %s%s", run.Result, dump(run))
	}
	after, _ := s.Connection(t.Context(), c.ID)
	if after.Pack.Installed.TookOver != 1 {
		t.Errorf("took over %d", after.Pack.Installed.TookOver)
	}
}

// The pack's own bytes on the manager without a record of NeoDesk's (a
// hand install of the same version) are taken over without asking.
func TestTheShippedBytesAreTakenOver(t *testing.T) {
	_, m, s, c := packWorld(t, "4.14.11")
	took := 0
	for _, f := range shipped(t).Files {
		if kind, ok := fileKindOfDir(f.Dir); ok {
			m.set(string(kind), f.Name, f.Data)
			if kind != FileLists {
				took++
			}
		}
	}
	st, _ := s.PackStatus(t.Context(), c.ID, true)
	if st.ManagerFiles[0].Owner != OwnerPack {
		t.Fatalf("status: %+v", st.ManagerFiles)
	}
	run := install(t, s, c.ID)
	if run.Result != PackUnchanged {
		t.Fatalf("result %s%s", run.Result, dump(run))
	}
	after, _ := s.Connection(t.Context(), c.ID)
	if after.Pack.Installed == nil || after.Pack.Installed.TookOver != took || len(after.Pack.Installed.Files) != took {
		t.Errorf("record: %+v", after.Pack.Installed)
	}
}

// A pack the configuration doesn't load with is rolled back: the files of
// before are back, the manager never reloaded, and the stage has Wazuh's
// error number but none of its words.
func TestAFailedValidationIsRolledBack(t *testing.T) {
	_, m, s, c := packWorld(t, "4.14.11")
	install(t, s, c.ID)
	before := m.file("rules", pack.RulesFile)
	s.setPackSource(brokenPack(t, func(b []byte) []byte { return append(b, []byte("<!-- BROKEN-VALIDATION -->\n")...) }))
	run := install(t, s, c.ID)
	if run.Result != PackFailed || !run.RolledBack || run.RollbackFailed {
		t.Fatalf("result %s:%s", run.Result, dump(run))
	}
	st := stage(run, PackStageValidate, "manager")
	if st == nil || st.Code != 1908 || strings.Contains(st.Message, "Error loading") || !strings.Contains(st.Message, "ossec.log") {
		t.Errorf("validate stage: %+v", st)
	}
	raw, _ := json.Marshal(run)
	if strings.Contains(string(raw), "Error loading") || strings.Contains(string(raw), "wazuh_says") {
		t.Errorf("Wazuh's words are in the run")
	}
	if !bytes.Equal(m.file("rules", pack.RulesFile), before) {
		t.Error("the previous rules are not back")
	}
	if reloads, _, _ := m.counts(); reloads != 1 {
		t.Errorf("reloads %d", reloads)
	}
	after, _ := s.Connection(t.Context(), c.ID)
	if after.Pack.Journal != nil || recordedHash(after.Pack.Installed, pack.RulesFile) != sum(before) {
		t.Errorf("record: %+v", after.Pack)
	}
}

// An upload Wazuh refuses: its error number, none of its words.
func TestARefusedUploadKeepsNoUpstreamText(t *testing.T) {
	_, _, s, c := packWorld(t, "4.14.11")
	s.setPackSource(brokenPack(t, func(b []byte) []byte { return append(b, []byte("<!-- BROKEN-UPLOAD -->\n")...) }))
	run := install(t, s, c.ID)
	st := stage(run, PackStageUpload, pack.RulesFile)
	if run.Result != PackFailed || st == nil || st.Code != 1113 || strings.Contains(dump(run), "bogus") || !strings.Contains(st.Message, "ossec.log") {
		t.Fatalf("result %s:%s", run.Result, dump(run))
	}
}

// A pack whose rules answer with another level than the vectors expect
// fails the spot check and is rolled back.
func TestAFailedVectorIsRolledBack(t *testing.T) {
	_, m, s, c := packWorld(t, "4.14.11")
	s.setPackSource(brokenPack(t, levelEdit))
	run := install(t, s, c.ID)
	if run.Result != PackFailed || !run.RolledBack {
		t.Fatalf("result %s:%s", run.Result, dump(run))
	}
	if !strings.Contains(dump(run), "want rule 117063 level 3") {
		t.Errorf("no failed check:%s", dump(run))
	}
	if m.file("rules", pack.RulesFile) != nil || m.file("decoders", pack.DecodersFile) != nil {
		t.Error("the files stayed on the manager")
	}
}

// Uploads are read back: a manager that stores other bytes fails the
// install; the changed file is not what NeoDesk wrote and is left alone.
func TestUploadsAreReadBack(t *testing.T) {
	_, m, s, c := packWorld(t, "4.14.11")
	m.corrupt = pack.RulesFile
	run := install(t, s, c.ID)
	if st := stage(run, PackStageReadBack, pack.RulesFile); run.Result != PackFailed || st == nil || st.State != StateFailed {
		t.Fatalf("result %s:%s", run.Result, dump(run))
	}
	if !slices.Contains(run.Conflicts, pack.RulesFile) || m.file("decoders", pack.DecodersFile) != nil {
		t.Errorf("conflicts %v", run.Conflicts)
	}
}

// When undoing fails, the run says so, the journal stays, and the next
// run undoes the rest first.
func TestAFailedRollbackIsReported(t *testing.T) {
	_, m, s, c := packWorld(t, "4.14.11")
	s.setPackSource(brokenPack(t, levelEdit))
	m.fail = func(r *http.Request) (int, string, bool) {
		if r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/rules/files/") {
			return 500, `{"title":"Internal Server Error"}`, true
		}
		return 0, "", false
	}
	run := install(t, s, c.ID)
	if run.Result != PackFailed || run.RolledBack || !run.RollbackFailed {
		t.Fatalf("result %s:%s", run.Result, dump(run))
	}
	after, _ := s.Connection(t.Context(), c.ID)
	if after.Pack.Journal == nil || len(after.Pack.Journal.Mutations) != packFiles(t) {
		t.Fatalf("journal: %+v", after.Pack.Journal)
	}
	m.fail = nil
	s.setPackSource(nil)
	next := install(t, s, c.ID)
	if st := stage(next, PackStageRecover, ""); st == nil || st.State != StateOK || next.Result != PackInstalled {
		t.Fatalf("next: %s%s", next.Result, dump(next))
	}
}

// NeoDesk stops right after uploading (a crash). The journal holds only
// what the run changed. The next run undoes a file only where the manager
// still has what NeoDesk wrote; a file someone changed meanwhile is a
// conflict, named and left alone.
func TestACrashIsUndoneOnlyWhereNothingChanged(t *testing.T) {
	_, m, s, c := packWorld(t, "4.14.11")
	install(t, s, c.ID)
	oldRules, oldDecoders := m.file("rules", pack.RulesFile), m.file("decoders", pack.DecodersFile)
	s.setPackSource(brokenPack(t, func(b []byte) []byte { return append(b, []byte("<!-- a newer pack -->\n")...) }))
	s.crashAfter = PackStageUpload
	install(t, s, c.ID)
	s.crashAfter = ""
	after, _ := s.Connection(t.Context(), c.ID)
	j := after.Pack.Journal
	if j == nil || len(j.Mutations) != 1 || j.Mutations[0].Name != pack.RulesFile || !bytes.Equal(j.Mutations[0].Previous, oldRules) {
		t.Fatalf("journal: %+v", j)
	}
	if st, _ := s.PackStatus(t.Context(), c.ID, false); st.Interrupted == nil {
		t.Errorf("status: %+v", st)
	}
	// An admin repairs the rules file by hand before the next run
	repaired := append(append([]byte(nil), oldRules...), []byte("<!-- repaired by hand -->\n")...)
	m.set("rules", pack.RulesFile, repaired)
	s.setPackSource(nil)
	run := install(t, s, c.ID, sum(repaired))
	if st := stage(run, PackStageRecover, pack.RulesFile); st == nil || st.State != StateWarning || !slices.Contains(run.Conflicts, pack.RulesFile) {
		t.Fatalf("recover:%s", dump(run))
	}
	if !bytes.Equal(m.file("decoders", pack.DecodersFile), oldDecoders) {
		t.Error("a file the crashed run never touched changed")
	}
	if run.Result != PackInstalled || !bytes.Equal(m.file("rules", pack.RulesFile), shippedFile(t, pack.RulesFile)) {
		t.Errorf("result %s%s", run.Result, dump(run))
	}
}

// Before Wazuh 4.13 an install uploads and checks, then waits; the manager
// restarts only after a confirmation naming the change, and NeoDesk
// records the change only after logtest confirms it.
func TestTheRestartWaitsForAConfirmation(t *testing.T) {
	_, m, s, c := packWorld(t, "4.10.5")
	run := install(t, s, c.ID)
	if run.Result != PackRestartNeeded || run.RestartID == "" {
		t.Fatalf("result %s:%s", run.Result, dump(run))
	}
	if reloads, restarts, _ := m.counts(); reloads != 0 || restarts != 0 {
		t.Fatalf("reloads %d restarts %d", reloads, restarts)
	}
	if st, _ := s.PackStatus(t.Context(), c.ID, false); st.RestartPending == nil || st.RestartPending.RestartID != run.RestartID || st.Installed != nil {
		t.Fatalf("status: %+v", st)
	}
	if _, err := s.ConfirmRestart(t.Context(), c.ID, "not-this-one", "olga"); !errors.Is(err, ErrNoRestart) {
		t.Fatalf("a wrong id: %v", err)
	}
	done, err := s.ConfirmRestart(t.Context(), c.ID, run.RestartID, "olga")
	if err != nil {
		t.Fatal(err)
	}
	if done.Result != PackInstalled || stage(done, PackStageBack, "") == nil || stage(done, PackStageLogtest, "") == nil {
		t.Fatalf("restart: %s%s", done.Result, dump(done))
	}
	if _, restarts, _ := m.counts(); restarts != 1 {
		t.Errorf("restarts %d", restarts)
	}
	after, _ := s.Connection(t.Context(), c.ID)
	if after.Pack.Installed == nil || after.Pack.Journal != nil {
		t.Errorf("record: %+v", after.Pack)
	}
}

// A confirmation is used once: when Wazuh's answer to the restart is
// lost and the manager is slow to come back, asking again with the same
// id finds out whether the manager restarted and never restarts it again.
func TestAConfirmationIsUsedOnce(t *testing.T) {
	_, m, s, c := packWorld(t, "4.10.5")
	run := install(t, s, c.ID)
	var restartedAt atomic.Bool
	m.fail = func(r *http.Request) (int, string, bool) {
		switch {
		case r.URL.Path == "/manager/restart":
			m.mu.Lock()
			m.restarts++
			m.mu.Unlock()
			restartedAt.Store(true)
			// The answer never arrives
			panic(http.ErrAbortHandler)
		case r.URL.Path == "/manager/daemons/stats" && restartedAt.Load():
			// Still starting
			return 503, `{}`, true
		}
		return 0, "", false
	}
	s.restartTiming.wait = 0
	first, _ := s.ConfirmRestart(t.Context(), c.ID, run.RestartID, "olga")
	if first.Result != PackFailed {
		t.Fatalf("first: %s%s", first.Result, dump(first))
	}
	after, _ := s.Connection(t.Context(), c.ID)
	if after.Pack.Journal == nil || !after.Pack.Journal.Restart.Requested {
		t.Fatalf("the confirmation was not kept as used: %+v", after.Pack.Journal)
	}
	// The manager is back with a new start
	m.fail = nil
	m.mu.Lock()
	m.started++
	m.mu.Unlock()
	second, err := s.ConfirmRestart(t.Context(), c.ID, run.RestartID, "olga")
	if err != nil || second.Result != PackInstalled {
		t.Fatalf("second: %v %s%s", err, second.Result, dump(second))
	}
	if _, restarts, _ := m.counts(); restarts != 1 {
		t.Errorf("restarts %d, want 1", restarts)
	}
}

// A manager that didn't restart: the change waits under a new id, nothing
// is recorded as installed.
func TestARestartThatDidNotHappen(t *testing.T) {
	_, m, s, c := packWorld(t, "4.10.5")
	run := install(t, s, c.ID)
	m.noRestart = true
	s.restartTiming.wait = 0
	done, _ := s.ConfirmRestart(t.Context(), c.ID, run.RestartID, "olga")
	if done.Result != PackFailed || !done.RestartNeeded || done.RestartID == run.RestartID {
		t.Fatalf("result %s id %q %q:%s", done.Result, done.RestartID, done.Error, dump(done))
	}
	after, _ := s.Connection(t.Context(), c.ID)
	if after.Pack.Installed != nil || after.Pack.Journal == nil || after.Pack.Journal.Restart.Requested {
		t.Errorf("record: %+v", after.Pack)
	}
}

// After the restart the pack's rules don't answer: the files of before go
// back and wait for a new confirmation; "installed" is never recorded.
func TestAFailedCheckAfterTheRestartPutsTheFilesBack(t *testing.T) {
	_, m, s, c := packWorld(t, "4.10.5")
	run := install(t, s, c.ID)
	m.breakAfterRestart = true
	done, _ := s.ConfirmRestart(t.Context(), c.ID, run.RestartID, "olga")
	if done.Result != PackFailed || !done.RolledBack || !done.RestartNeeded || done.RestartID == run.RestartID {
		t.Fatalf("result %s:%s", done.Result, dump(done))
	}
	if m.file("rules", pack.RulesFile) != nil {
		t.Error("the new rules stayed")
	}
	after, _ := s.Connection(t.Context(), c.ID)
	if after.Pack.Journal == nil || after.Pack.Journal.Restart == nil || after.Pack.Journal.ID != done.RestartID {
		t.Errorf("journal: %+v", after.Pack.Journal)
	}
}

// The manager doesn't come back: the journal stays, with what to put back
// by hand.
func TestAManagerThatDoesNotComeBack(t *testing.T) {
	_, m, s, c := packWorld(t, "4.10.5")
	run := install(t, s, c.ID)
	m.fail = func(r *http.Request) (int, string, bool) {
		if r.URL.Path == "/manager/daemons/stats" {
			m.mu.Lock()
			restarted := m.restarts > 0
			m.mu.Unlock()
			if restarted {
				return 503, `{}`, true
			}
		}
		return 0, "", false
	}
	s.restartTiming.wait = 0
	done, _ := s.ConfirmRestart(t.Context(), c.ID, run.RestartID, "olga")
	if done.Result != PackFailed || !strings.Contains(done.Error, "remove rules file "+pack.RulesFile) {
		t.Fatalf("result %s %q", done.Result, done.Error)
	}
	after, _ := s.Connection(t.Context(), c.ID)
	if after.Pack.Journal == nil || !after.Pack.Journal.Restart.Requested {
		t.Errorf("journal: %+v", after.Pack.Journal)
	}
}

// A confirmation refuses when the files changed since they were checked.
func TestARestartRefusesChangedFiles(t *testing.T) {
	_, m, s, c := packWorld(t, "4.10.5")
	run := install(t, s, c.ID)
	m.set("rules", pack.RulesFile, append(m.file("rules", pack.RulesFile), '\n'))
	done, err := s.ConfirmRestart(t.Context(), c.ID, run.RestartID, "olga")
	if err != nil || done.Result != PackRefused {
		t.Fatalf("result %v %s", err, done.Result)
	}
	if _, restarts, _ := m.counts(); restarts != 0 {
		t.Error("restarted")
	}
}

// One run per connection at a time; the poller sees its operation and
// stage; a second connection to the same manager waits while the first
// has an unfinished change.
func TestOneChangePerManager(t *testing.T) {
	f, m, s, c := packWorld(t, "4.14.11")
	entered, release := make(chan struct{}), make(chan struct{})
	var blocked atomic.Bool
	m.fail = func(r *http.Request) (int, string, bool) {
		if r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/files/") && blocked.CompareAndSwap(false, true) {
			close(entered)
			<-release
		}
		return 0, "", false
	}
	first := make(chan *PackRun)
	go func() {
		run, _ := s.InstallPack(t.Context(), c.ID, "olga", nil)
		first <- run
	}()
	<-entered
	if _, err := s.InstallPack(t.Context(), c.ID, "ines", nil); !errors.Is(err, ErrBusy) {
		t.Errorf("a second install: %v", err)
	}
	if _, err := s.SetUp(t.Context(), c.ID, admin); !errors.Is(err, ErrBusy) {
		t.Errorf("a setup: %v", err)
	}
	other := connectFor(t, s, f)
	if _, err := s.InstallPack(t.Context(), other.ID, "ines", nil); !errors.Is(err, ErrManagerBusy) {
		t.Errorf("another connection to the manager: %v", err)
	}
	if st, _ := s.PackStatus(t.Context(), c.ID, false); st.Running == nil || st.Running.Operation != OpInstall || st.Running.Stage != PackStageUpload {
		t.Errorf("status while it runs: %+v", st.Running)
	}
	close(release)
	if run := <-first; run.Result != PackInstalled {
		t.Errorf("the first install: %s", run.Result)
	}
	if _, err := s.InstallPack(t.Context(), other.ID, "ines", nil); err != nil {
		t.Errorf("the other connection afterwards: %v", err)
	}
}

// A connection with an unfinished change can't be pointed at another
// manager, and its deletion names what is left.
func TestAnUnfinishedChangeIsNamedOnDelete(t *testing.T) {
	_, _, s, c := packWorld(t, "4.10.5")
	install(t, s, c.ID)
	if _, _, err := s.Update(t.Context(), c.ID, Input{APIURL: ptr("https://other.example:55000"), APIUser: ptr("x"), APIPassword: ptr("y-Passw0rd.")}); err == nil {
		t.Error("the connection was pointed elsewhere")
	}
	_, res, err := s.Delete(t.Context(), c.ID, AdminLogin{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(res.LeftInWazuh, "; "), "unfinished install of the content pack: rule file "+pack.RulesFile) {
		t.Errorf("left: %v", res.LeftInWazuh)
	}
}

// The removal deletes only the files whose bytes NeoDesk wrote; a file
// changed since stays. It refuses and puts the files back when a site
// rule hangs on one of the pack's.
func TestUninstallTakesOnlyWhatNeoDeskWrote(t *testing.T) {
	_, m, s, c := packWorld(t, "4.14.11")
	install(t, s, c.ID)
	m.mu.Lock()
	m.siteRules[100100] = 117575
	m.mu.Unlock()
	run := uninstall(t, s, c.ID)
	st := stage(run, PackStageWarnings, "")
	if run.Result != PackFailed || !run.RolledBack || st == nil || len(st.Warnings) != 2 || st.Warnings[0].Code != 7617 {
		t.Fatalf("with a site rule:%s", dump(run))
	}
	m.mu.Lock()
	delete(m.siteRules, 100100)
	m.mu.Unlock()
	edited := append(m.file("decoders", pack.DecodersFile), []byte("<!-- the site's -->\n")...)
	m.set("decoders", pack.DecodersFile, edited)
	run = uninstall(t, s, c.ID)
	if run.Result != PackRemoved || m.file("rules", pack.RulesFile) != nil || !bytes.Equal(m.file("decoders", pack.DecodersFile), edited) {
		t.Fatalf("result %s:%s", run.Result, dump(run))
	}
}

// A site rule answers a check only when it hangs on the expected rule.
func TestASiteRuleMustHangOnOurs(t *testing.T) {
	_, m, s, c := packWorld(t, "4.14.11")
	checks, _ := spotChecks(shipped(t))
	id := 117000 + checks[1].v.Offset
	m.siteRules[100200] = id
	if run := install(t, s, c.ID); run.Result != PackInstalled || !strings.Contains(dump(run), "site rule 100200 on") {
		t.Fatalf("hanging on ours:%s", dump(run))
	}
	uninstall(t, s, c.ID)
	delete(m.siteRules, 100200)
	m.siteRules[100300] = 5715
	m.stealer = map[int]int{id: 100300}
	if run := install(t, s, c.ID); run.Result != PackFailed || !strings.Contains(dump(run), "doesn't hang on it") {
		t.Fatalf("not hanging on ours:%s", dump(run))
	}
}

// Lists: a list is uploaded only where the manager has none; a rule file
// that uses a list the manager doesn't declare is left out, the install
// is partial and names the lines to add; once they are there, the next
// install completes it. A list a site filled is never touched, and a
// rule file already there is never removed for a missing declaration.
func TestListsAndPartialInstalls(t *testing.T) {
	_, m, s, c := packWorld(t, "4.14.11")
	s.setPackSource(listPack(t, nil))
	run := install(t, s, c.ID)
	st := stage(run, PackStageDeclare, "")
	if run.Result != PackPartial || st == nil || st.State != StateWaiting || !strings.Contains(st.Message, "<list>etc/lists/neodesk-test-list</list>") {
		t.Fatalf("result %s:%s", run.Result, dump(run))
	}
	if m.file("lists", "neodesk-test-list") == nil || m.file("rules", "0013-neodesk_test.xml") != nil || m.file("rules", pack.RulesFile) == nil {
		t.Error("files after the partial install")
	}
	if status, _ := s.PackStatus(t.Context(), c.ID, false); len(status.Installed.Partial) != 1 {
		t.Errorf("partial: %+v", status.Installed)
	}
	m.mu.Lock()
	m.declared[""] = append(m.declared[""], "neodesk-test-list")
	m.mu.Unlock()
	filled := []byte("desk.example.com:server\nrelay.example.com:relay\n")
	m.set("lists", "neodesk-test-list", filled)
	run = install(t, s, c.ID)
	if run.Result != PackInstalled || m.file("rules", "0013-neodesk_test.xml") == nil || !bytes.Equal(m.file("lists", "neodesk-test-list"), filled) {
		t.Fatalf("completed: %s%s", run.Result, dump(run))
	}
	m.mu.Lock()
	m.declared[""] = []string{"audit-keys"}
	m.mu.Unlock()
	install(t, s, c.ID)
	if m.file("rules", "0013-neodesk_test.xml") == nil {
		t.Error("the correlation file was removed for a missing declaration")
	}
	m.mu.Lock()
	m.declared[""] = append(m.declared[""], "neodesk-test-list")
	m.mu.Unlock()
	run = uninstall(t, s, c.ID)
	if m.file("lists", "neodesk-test-list") == nil || m.file("rules", "0013-neodesk_test.xml") != nil {
		t.Errorf("after removal:%s", dump(run))
	}
}

// On a cluster the declarations are read per node and the missing node is
// named.
func TestDeclarationsArePerNode(t *testing.T) {
	_, m, s, c := packWorld(t, "4.14.11")
	m.cluster = true
	m.declared["master"] = append(m.declared["master"], "neodesk-test-list")
	s.setPackSource(listPack(t, nil))
	run := install(t, s, c.ID)
	st := stage(run, PackStageDeclare, "")
	if run.Result != PackPartial || st == nil || !strings.Contains(st.Message, "missing on worker") {
		t.Fatalf("result %s:%s", run.Result, dump(run))
	}
}

// The final save fails: the state of before stays and the change is
// undone.
func TestAFailedFinalSaveUndoesTheChange(t *testing.T) {
	_, m, s, c := packWorld(t, "4.14.11")
	s.failCommit = true
	run := install(t, s, c.ID)
	s.failCommit = false
	if run.Result != PackFailed || !run.RolledBack || m.file("rules", pack.RulesFile) != nil {
		t.Fatalf("result %s:%s", run.Result, dump(run))
	}
	after, _ := s.Connection(t.Context(), c.ID)
	if after.Pack.Installed != nil || after.Pack.Journal != nil {
		t.Errorf("record: %+v", after.Pack)
	}
}

// The rule id base is a setting of the connection; an installed pack of
// another base is refused.
func TestTheBaseIsASetting(t *testing.T) {
	_, m, s, c := packWorld(t, "4.14.11")
	if _, _, err := s.Update(t.Context(), c.ID, Input{PackBase: ptr(119500)}); err == nil {
		t.Error("a base whose ids leave Wazuh's range was taken")
	}
	if _, _, err := s.Update(t.Context(), c.ID, Input{PackBase: ptr(101000)}); err != nil {
		t.Fatal(err)
	}
	m.base = 101000
	if run := install(t, s, c.ID); run.Result != PackInstalled || !bytes.Contains(m.file("rules", pack.RulesFile), []byte(`<rule id="101063"`)) {
		t.Fatalf("result %s:%s", run.Result, dump(run))
	}
	if _, _, err := s.Update(t.Context(), c.ID, Input{PackBase: ptr(117000)}); err != nil {
		t.Fatal(err)
	}
	if run := install(t, s, c.ID); run.Result != PackRefused || !strings.Contains(dump(run), "start at 101000") {
		t.Errorf("result %s:%s", run.Result, dump(run))
	}
}

// The role deletes only the pack's own files and reads every rule file
// (for the parents of a site rule); it never writes the manager's
// configuration. A role that still deletes every file is named.
func TestTheRoleIsNarrowedToThePacksFiles(t *testing.T) {
	roles := V4Roles()
	var files []string
	for _, p := range roles.API.Permissions {
		if strings.Contains(p.Resource, ":file:") {
			files = append(files, p.String())
		}
		if p.Action == "manager:update_config" {
			t.Error("the role writes the manager's configuration")
		}
	}
	want := []string{"rules:read on rule:file:*"}
	var lists []string
	for _, f := range shipped(t).Files {
		switch f.Dir {
		case "etc/rules":
			want = append(want, "rules:delete on rule:file:"+f.Name)
		case "etc/lists":
			lists = append(lists, f.Name)
		}
	}
	want = append(want, "decoders:read on decoder:file:0011-neodesk_decoders.xml", "decoders:delete on decoder:file:0011-neodesk_decoders.xml")
	for _, l := range lists {
		want = append(want, "lists:read on list:file:"+l, "lists:delete on list:file:"+l)
	}
	if !slices.Equal(files, want) {
		t.Errorf("file permissions %v", files)
	}
	f := newFake(t)
	var answer map[string]any
	_ = json.Unmarshal(load(t, "me_policies").Body, &answer)
	data := answer["data"].(map[string]any)
	data["rules:delete"] = map[string]any{"rule:file:*": "allow"}
	wideAnswer, _ := json.Marshal(answer)
	f.handle = func(w http.ResponseWriter, r *http.Request, _ []byte) bool {
		if r.URL.Path == "/security/users/me/policies" {
			f.reply(w, recorded{Status: 200, Body: wideAnswer})
			return true
		}
		return false
	}
	s := testService(t, nil)
	c := connect(t, s, f)
	res, err := s.Test(t.Context(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if st := stagesOf(res)["api.role_scope"]; st.State != StateWarning || !strings.Contains(st.Message, "rules:delete on rule:file:*") {
		t.Errorf("role scope: %+v", st)
	}
}

// A column another instance added a moment ago is no error: the add that
// loses the race still counts.
func TestColumnsAreAddedOnce(t *testing.T) {
	s := testService(t, nil)
	if err := addColumn(t.Context(), s.o.DB, "pack_state", "TEXT NOT NULL DEFAULT ''"); err != nil {
		t.Errorf("adding a column that is there: %v", err)
	}
	if err := addColumn(t.Context(), s.o.DB, "pack_bogus", "TEXT NOT NULL DEFAULT ''"); err != nil {
		t.Errorf("adding a new column: %v", err)
	}
}

// Wazuh's warnings are read by their numbers only.
func TestWarningsAreReadByNumber(t *testing.T) {
	got := parseWarnings("(7617): Signature ID '117575' was not found and will be ignored in the 'if_sid' option of rule '100100'., (7619): Empty 'if_sid' value. Rule '100100' will be ignored.")
	if len(got) != 2 || got[0].Key() != "7617:117575:100100" || got[1].Key() != "7619:100100" ||
		got[0].Message != "Rule 100100 hangs on rule 117575, which is not there: Wazuh drops it." {
		t.Errorf("%+v", got)
	}
	if got := parseWarnings("INFO: (7202): Session initialized with token 'deadbeef'"); len(got) != 0 {
		t.Errorf("session note read as a warning: %+v", got)
	}
}

// The spot check covers every category, the cases of the generator and
// the syslog decoder.
func TestTheSpotCheckCoversThePack(t *testing.T) {
	checks, err := spotChecks(shipped(t))
	if err != nil {
		t.Fatal(err)
	}
	cases, syslog := map[string]bool{}, 0
	for _, ch := range checks {
		cases[ch.v.Case] = true
		if ch.mode == pack.ModeSyslog {
			syslog++
		}
	}
	for _, c := range []string{pack.CaseRow, pack.CaseNearMiss, pack.CaseRegex, pack.CaseNoAction, pack.CaseNoType, pack.CaseForeign, pack.CaseTag, pack.CaseNUL} {
		if !cases[c] {
			t.Errorf("no check of case %s", c)
		}
	}
	if syslog < 3 || len(checks) < 25 || len(checks) > 50 {
		t.Errorf("%d checks, %d as syslog", len(checks), syslog)
	}
}

// The confirmation is saved as used before Wazuh is asked to restart: a
// crash right after the request leaves it used, and the next call only
// finds out what happened.
func TestAConfirmationIsSavedBeforeTheRestart(t *testing.T) {
	_, m, s, c := packWorld(t, "4.10.5")
	run := install(t, s, c.ID)
	s.crashAfter = PackStageRestart
	if _, err := s.ConfirmRestart(t.Context(), c.ID, run.RestartID, "olga"); err != nil {
		t.Fatal(err)
	}
	s.crashAfter = ""
	after, _ := s.Connection(t.Context(), c.ID)
	if j := after.Pack.Journal; j == nil || j.Restart == nil || !j.Restart.Requested || j.Restart.AnalysisdStarted == "" {
		t.Fatalf("journal: %+v", after.Pack.Journal)
	}
	if st, _ := s.PackStatus(t.Context(), c.ID, false); st.RestartPending != nil || st.RestartRequested == nil {
		t.Errorf("status: %+v", st)
	}
	// The manager is back from its restart
	m.mu.Lock()
	back := m.down
	m.mu.Unlock()
	time.Sleep(time.Until(back) + 10*time.Millisecond)
	done, err := s.ConfirmRestart(t.Context(), c.ID, run.RestartID, "olga")
	if err != nil || done.Result != PackInstalled {
		t.Fatalf("after the crash: %v %s%s", err, done.Result, dump(done))
	}
	if _, restarts, _ := m.counts(); restarts != 1 {
		t.Errorf("restarts %d", restarts)
	}
}

// A removal leaves a list the configuration declares (Wazuh would warn
// 1103 on every load without it) and removes it once the line is gone.
func TestADeclaredListOutlivesTheRemoval(t *testing.T) {
	_, m, s, c := packWorld(t, "4.14.11")
	s.setPackSource(listPack(t, nil))
	m.mu.Lock()
	m.declared[""] = append(m.declared[""], "neodesk-test-list")
	m.mu.Unlock()
	if run := install(t, s, c.ID); run.Result != PackInstalled {
		t.Fatalf("install: %s%s", run.Result, dump(run))
	}
	run := uninstall(t, s, c.ID)
	if st := stage(run, PackStageDeclare, "neodesk-test-list"); run.Result != PackRemoved || st == nil || st.State != StateWarning {
		t.Fatalf("removal: %s%s", run.Result, dump(run))
	}
	if m.file("lists", "neodesk-test-list") == nil || m.file("rules", pack.RulesFile) != nil {
		t.Error("files after the removal")
	}
	m.mu.Lock()
	m.declared[""] = []string{"audit-keys"}
	m.mu.Unlock()
	if run := uninstall(t, s, c.ID); run.Result != PackRemoved || m.file("lists", "neodesk-test-list") != nil {
		t.Fatalf("second removal: %s%s", run.Result, dump(run))
	}
	after, _ := s.Connection(t.Context(), c.ID)
	if after.Pack.Installed != nil {
		t.Errorf("record: %+v", after.Pack.Installed)
	}
}
