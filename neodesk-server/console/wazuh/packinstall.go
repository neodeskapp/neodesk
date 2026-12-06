package wazuh

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/httpx"
	"github.com/neodeskapp/neodesk/neodesk-server/console/wazuh/pack"
)

// A run works for at most packDeadline, in the server on a context of its
// own: the request that started it answers at once with the run's id.
// Putting files back, the terminal write and the audit entry get a
// context of their own (tailBudget), since the work's deadline may have
// passed by then. A run holds the installation's pack lease (leaseTTL,
// renewed every leaseEvery) and the connection's claim, the one the
// setup takes, so no setup, deletion or change of the address comes
// between.
const (
	packDeadline = 10 * time.Minute
	tailBudget   = 5 * time.Minute
	packClaim    = packDeadline + tailBudget + 5*time.Minute
	leaseTTL     = 2 * time.Minute
	leaseEvery   = 30 * time.Second
)

// ErrPackBusy is a run refused because another run of the content pack
// works now, on any connection of this NeoDesk, or one that stopped half
// way waits for its files to be put back.
var ErrPackBusy = errors.New("wazuh: another run of the content pack works now, or one that stopped half way waits to be restored")

// The points at which a test stops a run as if NeoDesk ended there: after
// the snapshot is saved and before the first write, between two writes,
// after the last write and before the validation, after the reload and
// before the terminal write, and in the middle of putting files back.
const (
	crashSnapshot = "snapshot"
	crashBetween  = "between_writes"
	crashWritten  = "written"
	crashReloaded = "reloaded"
	crashRestore  = "restoring"
)

// RestartCommand is what the admin runs on the manager (on every node of
// a cluster) to load a change on Wazuh before 4.13. NeoDesk never
// restarts a manager.
const RestartCommand = "systemctl restart wazuh-manager"

// setPackSource replaces how the installer builds the pack for a base;
// nil goes back to pack.Generate. Tests use it for a broken pack.
func (s *Service) setPackSource(fn func(base int) (*pack.Pack, error)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.packSource = fn
	s.packs = map[int]*pack.Pack{}
}

// packOf is the pack this server ships, built for a base.
func (s *Service) packOf(base int) (*pack.Pack, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p := s.packs[base]; p != nil {
		return p, nil
	}
	gen := s.packSource
	if gen == nil {
		gen = func(base int) (*pack.Pack, error) { return pack.Generate(pack.Options{Base: base}) }
	}
	p, err := gen(base)
	if err != nil {
		return nil, err
	}
	s.packs[base] = p
	return p, nil
}

// ---- the files on the manager

// Who a file under one of the pack's names belongs to, as a run and the
// status see it. A rule or decoder file is NeoDesk's by its name and the
// generator's header; a list is always the admin's.
const (
	OwnerNone    = "absent"
	OwnerNeoDesk = "neodesk"
	OwnerOther   = "other"
	OwnerAdmin   = "admin"
)

// text is a file as Wazuh's API gives it back: its API reads files in
// Python's text mode, which turns CRLF into LF.
func text(b []byte) string { return strings.ReplaceAll(string(b), "\r\n", "\n") }

// headerBase reads the first rule id from the header of a pack file
// ("Rule ids 117000 to 118999."); 0 when the header has none.
var headerBase = regexp.MustCompile(`(?m)^\s*Rule ids (\d+) to \d+\.`)

// ownerOf says whose a rule or decoder file under one of the pack's names
// is, and the base its header names.
func ownerOf(name string, data []byte, found bool) (string, int) {
	if !found {
		return OwnerNone, 0
	}
	t := strings.TrimLeft(strings.TrimPrefix(text(data), "\uFEFF"), " \t\n")
	if !pack.Ours(name, []byte(t)) {
		return OwnerOther, 0
	}
	head := t
	if len(head) > 2000 {
		head = head[:2000]
	}
	base := 0
	if m := headerBase.FindStringSubmatch(head); m != nil {
		base, _ = strconv.Atoi(m[1])
	}
	return OwnerNeoDesk, base
}

// packTarget is one rule or decoder file under a pack name: what the
// manager has, what the run does with it, and why.
type packTarget struct {
	name    string
	kind    FileKind
	present bool
	data    []byte
	owner   string
	// next is what the run writes; nil writes nothing. remove deletes
	// the file. keep: the file stays as it is and is the pack's.
	next   []byte
	remove bool
	keep   bool
	// needs are the lists a rule file uses
	needs []string
}

// kindOrder is the order of uploads: decoders before the rules that name
// them. Removals go the other way.
var kindOrder = map[FileKind]int{FileDecoders: 0, FileLists: 1, FileRules: 2}

func sortTargets(ts []*packTarget, reverse bool) {
	sort.SliceStable(ts, func(i, j int) bool {
		a, b := kindOrder[ts[i].kind], kindOrder[ts[j].kind]
		if reverse {
			return a > b
		}
		return a < b
	})
}

// ---- a run

type packRun struct {
	s   *Service
	c   *Connection
	cl  *v4
	rec *runRecord
	// parent is the run's context without a deadline; ctx is the work's,
	// with packDeadline, and ends when the lease is lost
	parent  context.Context
	ctx     context.Context
	cancel  context.CancelFunc
	start   time.Time
	info    Info
	cluster bool
	// lost: another holder took the lease (the recovery job, after this
	// run stopped renewing it); the run writes nothing more anywhere
	lost atomic.Bool
	// crashed: a test stopped the run as NeoDesk's end would
	crashed bool
	// snap is the snapshot saved before the first write; reloaded says
	// analysisd was asked to load the new files
	snap     []snapFile
	reloaded bool
	// lastWrite is when the run last wrote a file to the manager
	lastWrite time.Time
}

// crash stops the run here when a test asks for it: no cleanup, the
// lease and the claim are left to run out.
func (r *packRun) crash(point string) {
	if r.s.crashAt == point {
		r.crashed = true
		runtime.Goexit()
	}
}

// add appends a stage; a new stage is saved for the status.
func (r *packRun) add(st PackStage) {
	r.rec.Stages = append(r.rec.Stages, st)
	if r.rec.Stage != st.ID {
		r.rec.Stage = st.ID
		r.progress()
	}
}

// at marks the stage a step that takes a while is in, for the status.
func (r *packRun) at(id string) {
	if r.rec.Stage != id {
		r.rec.Stage = id
		r.progress()
	}
}

// progress saves the run's record (pack_run only). A lost lease stops the
// run.
func (r *packRun) progress() {
	if r.lost.Load() {
		return
	}
	ctx, cancel := context.WithTimeout(r.parent, 30*time.Second)
	defer cancel()
	if err := savePackRun(ctx, r.s.o.DB, r.c.ID, r.rec); errors.Is(err, ErrChanged) {
		r.lose()
	}
}

func (r *packRun) lose() {
	r.lost.Store(true)
	r.cancel()
}

func (r *packRun) fail(id, subject, msg string, err error) {
	st := PackStage{ID: id, Subject: subject, State: StateFailed, Message: msg + "."}
	var re *RequestError
	switch {
	case errors.As(err, &re):
		st.Code = re.Code
		st.Message = msg + ": " + re.Error() + "."
	case err != nil:
		st.Message = msg + ": " + err.Error() + "."
	}
	r.add(st)
}

// failLog is fail for Wazuh's refusals whose reason only the manager's
// log has: NeoDesk keeps none of Wazuh's text.
func (r *packRun) failLog(id, subject, msg string, err error) {
	r.fail(id, subject, msg, err)
	st := &r.rec.Stages[len(r.rec.Stages)-1]
	st.Message += " The reason is in the manager's log (/var/ossec/logs/ossec.log)."
}

// readInfo reads the version and whether Wazuh runs as a cluster.
func (r *packRun) readInfo() bool {
	info, err := r.cl.Info(r.ctx)
	if err != nil {
		r.fail(PackStageVersion, "", "NeoDesk could not read Wazuh's version", err)
		r.rec.Error = "NeoDesk could not read Wazuh's version."
		return false
	}
	r.info = info
	r.cluster = info.Cluster.Running
	return true
}

// StartPackInstall starts an install or update of the content pack this
// server ships on the connection's Wazuh, at the connection's rule id
// base, and answers the run as it starts: it works in the server, and
// the pack's status follows it. See the package doc for its stages.
func (s *Service) StartPackInstall(ctx context.Context, id string, who RunActor) (*PackRun, error) {
	return s.startPack(ctx, id, OpInstall, who)
}

// StartPackUninstall starts the removal of the pack's rule and decoder
// files from the connection's Wazuh. Lists stay.
func (s *Service) StartPackUninstall(ctx context.Context, id string, who RunActor) (*PackRun, error) {
	return s.startPack(ctx, id, OpUninstall, who)
}

// startPack takes the installation's lease and the connection's claim,
// saves the run as running and starts it.
func (s *Service) startPack(ctx context.Context, id, op string, who RunActor) (*PackRun, error) {
	c, err := loadConnection(ctx, s.o.DB, id)
	if err != nil {
		return nil, err
	}
	if s.orgMissing(ctx, c) {
		return nil, errOrgGone
	}
	token, err := newToken()
	if err != nil {
		return nil, err
	}
	ok, err := acquirePackLease(ctx, s.o.DB, token, id, leaseTTL)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrPackBusy
	}
	parent := context.WithoutCancel(ctx)
	letGo := func(claimed bool) {
		tail, end := context.WithTimeout(parent, 30*time.Second)
		defer end()
		if claimed {
			releaseSetup(tail, s.o.DB, id, token)
		}
		releasePackLease(tail, s.o.DB, token)
	}
	if err := claimSetup(ctx, s.o.DB, id, token, packClaim); err != nil {
		letGo(false)
		return nil, ErrBusy
	}
	// The connection as the claim found it
	if c, err = loadConnection(ctx, s.o.DB, id); err != nil {
		letGo(true)
		return nil, err
	}
	if c.PackSnapshot != "" {
		letGo(true)
		return nil, ErrPackBusy
	}
	cl, err := s.privateClient(c)
	if err != nil {
		letGo(true)
		return nil, err
	}
	runID, err := newToken()
	if err != nil {
		letGo(true)
		return nil, err
	}
	start := s.o.Now()
	rec := &runRecord{PackRun: PackRun{ID: runID[:16], Operation: op, State: RunRunning, Stage: "start", By: who.Name,
		StartedAt: httpx.MilliTimeOf(start), Stages: []PackStage{}, ToRestore: []string{}}, Actor: who, Lease: token}
	if err := savePackRun(ctx, s.o.DB, id, rec); err != nil {
		letGo(true)
		return nil, err
	}
	work, cancel := context.WithTimeout(parent, packDeadline)
	r := &packRun{s: s, c: c, cl: cl, rec: rec, parent: parent, ctx: work, cancel: cancel, start: start}
	answer := rec.PackRun
	answer.Stages = []PackStage{}
	s.runs.Add(1)
	go r.main(func() { letGo(true) })
	return &answer, nil
}

// main is the run in the server.
func (r *packRun) main(letGo func()) {
	defer r.s.runs.Done()
	stop := r.keepLease()
	defer func() {
		stop()
		r.cancel()
		if r.crashed {
			return
		}
		if p := recover(); p != nil {
			// A run that broke: its snapshot and record stay for the
			// recovery job, the lease goes so the job can start
			letGo()
			panic(p)
		}
		letGo()
	}()
	if r.rec.Operation == OpUninstall {
		r.uninstall()
		return
	}
	r.install()
}

// keepLease renews the lease until stop; a lease another holder took
// ends the run's work.
func (r *packRun) keepLease() (stop func()) {
	done := make(chan struct{})
	var once atomic.Bool
	go func() {
		t := time.NewTicker(leaseEvery)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				ctx, cancel := context.WithTimeout(r.parent, 10*time.Second)
				err := renewPackLease(ctx, r.s.o.DB, r.rec.Lease, leaseTTL)
				cancel()
				if errors.Is(err, ErrChanged) {
					r.lose()
					return
				}
			}
		}
	}()
	return func() {
		if once.CompareAndSwap(false, true) {
			close(done)
		}
	}
}

// ---- the end of a run

// fill ends the run's own record.
func (r *packRun) fill(result string) {
	r.rec.Result = result
	r.rec.State = RunDone
	now := r.s.o.Now()
	r.rec.EndedAt = httpx.MilliTimeOf(now)
	r.rec.Seconds = now.Sub(r.start).Seconds()
	r.rec.Requests = int(r.cl.api.sent.Load())
}

// terminal is the terminal write: what the manager runs, the run's end
// and the snapshot dropped, at once.
func (r *packRun) terminal(st PackState) error {
	if r.lost.Load() {
		return ErrChanged
	}
	if r.s.failTerminal > 0 {
		r.s.failTerminal--
		return errors.New("the database refused the write (test)")
	}
	ctx, cancel := context.WithTimeout(r.parent, 30*time.Second)
	defer cancel()
	return terminalWrite(ctx, r.s.o.DB, r.c.ID, st, r.rec)
}

// finish ends a run with a result and the state the manager runs now,
// then writes its audit entry. When the terminal write fails after the
// run wrote to the manager, the files of before go back and the run ends
// failed; when that write fails too, the snapshot stays for the recovery
// job.
func (r *packRun) finish(result string, st PackState) {
	r.fill(result)
	err := r.terminal(st)
	if err != nil && r.snap != nil && !r.lost.Load() {
		r.add(PackStage{ID: PackStageRecord, State: StateFailed, Message: "NeoDesk could not save the end of the run, so it puts the files of before back: " + err.Error() + "."})
		r.rec.Error = "NeoDesk could not save the end of the run, so it put the files of before back."
		if r.restore() {
			r.rec.Restored = true
			r.fill(PackFailed)
			err = r.terminal(r.c.Pack)
		} else {
			r.fill(PackFailed)
			r.keepSnapshot()
			err = nil
		}
	}
	if err != nil {
		// Nothing more can be saved: the record stays running and the
		// recovery job ends it
		return
	}
	r.audit()
}

// refuse ends a run that changed nothing.
func (r *packRun) refuse(msg string) {
	if msg != "" {
		r.rec.Error = msg
	}
	r.finish(PackRefused, r.c.Pack)
}

// failed ends a run that failed, after putting back the files of before
// when it wrote any.
func (r *packRun) failed(msg, result string) {
	r.rec.Error = msg
	if r.snap != nil && !r.restore() {
		r.fill(PackFailed)
		r.keepSnapshot()
		r.audit()
		return
	}
	r.rec.Restored = r.snap != nil
	r.finish(result, r.c.Pack)
}

// keepSnapshot ends a run whose files could not all be put back: the
// record says which, and the snapshot stays for the recovery job.
func (r *packRun) keepSnapshot() {
	r.rec.State = RunDone
	r.rec.Error = strings.TrimSpace(r.rec.Error + " NeoDesk could not put back every file of before; it keeps them and tries again every minute. Meanwhile, by hand: " +
		strings.Join(r.rec.ToRestore, "; ") + ".")
	r.progress()
}

// audit writes the run's audit entry as the person who started it, and
// saves whether that worked.
func (r *packRun) audit() {
	if r.lost.Load() {
		return
	}
	details := runDetails(r.c, &r.rec.PackRun)
	var err error
	switch {
	case r.s.o.AuditAs == nil:
		err = errors.New("this NeoDesk writes no audit entries for the content pack")
	case r.rec.Operation == OpInstall && slices.Contains([]string{PackInstalled, PackPartial, PackUnchanged}, r.rec.Result):
		err = r.auditAs("wazuh_pack_installed", details)
	case r.rec.Result == PackRestartNeeded:
		err = r.auditAs("wazuh_pack_staged", details)
	case r.rec.Operation == OpInstall:
		err = r.auditAs("wazuh_pack_install_failed", details)
	case r.rec.Result == PackRemoved:
		err = r.auditAs("wazuh_pack_uninstalled", details)
	default:
		err = r.auditAs("wazuh_pack_uninstall_failed", details)
	}
	r.rec.AuditWritten, r.rec.AuditError = err == nil, ""
	if err != nil {
		r.rec.AuditError = "The audit entry could not be written."
	}
	r.progress()
	r.s.metrics.packRun(r.c.ID, r.rec.Operation, r.rec.Result, r.rec.Restored)
}

func (r *packRun) auditAs(action, details string) error {
	ctx, cancel := context.WithTimeout(r.parent, 30*time.Second)
	defer cancel()
	return r.s.o.AuditAs(ctx, r.rec.Actor, action, details)
}

// runDetails is the audit entry's text for a run: what it did and how it
// ended, in NeoDesk's words, never Wazuh's.
func runDetails(c *Connection, run *PackRun) string {
	d := Label(c) + ": " + run.Operation + " " + run.Result
	if run.Version > 0 {
		d += fmt.Sprintf(", pack version %d, rule ids from %d", run.Version, run.Base)
	}
	if run.RestartNeeded {
		d += ", loads when the admin restarts the manager"
	}
	if run.Error != "" {
		d += "; " + run.Error
	}
	switch {
	case run.Recovered && run.Restored:
		d += "; it stopped half way and NeoDesk put the files of before back"
	case run.Restored:
		d += "; the files of before are back"
	}
	return d + fmt.Sprintf("; %d requests to Wazuh", run.Requests)
}

// ---- writes

// write uploads a file (overwriting one that is there) or deletes it.
func (r *packRun) write(t *packTarget) error {
	var err error
	if t.remove {
		_, err = r.cl.DeleteFile(r.ctx, t.kind, t.name)
	} else {
		err = r.cl.PutFile(r.ctx, t.kind, t.name, t.next, t.present)
	}
	r.lastWrite = r.s.o.Now()
	return err
}

// saveSnap saves the snapshot of the files the run writes, sealed, with
// the run in one write, before the first write to the manager.
func (r *packRun) saveSnap(targets []*packTarget) bool {
	snap := []snapFile{}
	for _, t := range targets {
		if t.next != nil || t.remove {
			f := snapFile{Name: t.name, Kind: t.kind, Present: t.present}
			if t.present {
				f.Text = text(t.data)
			}
			snap = append(snap, f)
		}
	}
	sealed, err := r.s.sealSnapshot(r.c, snap)
	if err == nil {
		r.rec.Stage = PackStageSnapshot
		ctx, cancel := context.WithTimeout(r.parent, 30*time.Second)
		err = saveSnapshot(ctx, r.s.o.DB, r.c.ID, r.rec, sealed)
		cancel()
	}
	if err != nil {
		r.fail(PackStageSnapshot, "", "NeoDesk could not keep the files of before, so it changed nothing", err)
		r.rec.Error = "NeoDesk could not save its record; nothing was changed."
		return false
	}
	r.snap = snap
	r.add(PackStage{ID: PackStageSnapshot, State: StateOK, Message: fmt.Sprintf("NeoDesk keeps the %d files as they were, sealed, until the run ends.", len(snap))})
	return true
}

// readBack reads each uploaded file again and compares it with what was
// sent, as Wazuh's API gives text back.
func (r *packRun) readBack(targets []*packTarget) bool {
	r.at(PackStageReadBack)
	n := 0
	for _, t := range targets {
		if t.next == nil {
			continue
		}
		n++
		data, found, err := r.cl.ReadFile(r.ctx, t.kind, t.name)
		switch {
		case err != nil:
			r.fail(PackStageReadBack, t.name, "NeoDesk could not read the file back", err)
			return false
		case !found || text(data) != text(t.next):
			r.add(PackStage{ID: PackStageReadBack, Subject: t.name, State: StateFailed, Message: "The manager doesn't have the file as NeoDesk sent it."})
			return false
		}
	}
	if n > 0 {
		r.add(PackStage{ID: PackStageReadBack, State: StateOK, Message: fmt.Sprintf("The manager has the %d files as NeoDesk sent them.", n)})
	}
	return true
}

// validate checks the configuration and the ruleset as they are on disk.
func (r *packRun) validate(with string) bool {
	r.at(PackStageValidate)
	val, err := r.cl.Validate(r.ctx, r.cluster)
	if err != nil {
		r.fail(PackStageValidate, "", "NeoDesk could not check the configuration", err)
		return false
	}
	if !val.OK {
		r.validationStages(PackStageValidate, val, "The configuration doesn't load "+with)
		return false
	}
	r.add(PackStage{ID: PackStageValidate, State: StateOK, Message: "The configuration and the ruleset load " + with + "."})
	return true
}

// load has analysisd run the files on disk: a reload from Wazuh 4.13 on,
// judged by its answer (Wazuh answers error 1914 when it fails) and the
// warnings it gives. Before 4.13 the run ends restart_needed: the admin
// restarts the manager. It reports whether the reload went well, and
// restart when the change waits for the admin.
func (r *packRun) load(before map[string]int) (ok, restart bool) {
	if !r.cl.CanReload(r.info.Version) {
		r.rec.RestartNeeded, r.rec.RestartCommand = true, RestartCommand
		where := "the manager"
		if r.cluster {
			where = "every node of the cluster"
		}
		r.add(PackStage{ID: PackStageLoad, State: StateWaiting, Message: fmt.Sprintf(
			"Wazuh %s loads changed rules only when it restarts, and NeoDesk never restarts a manager. Run %s on %s (or restart its container); until then it runs the rules of before. The pack's status shows when analysisd started with the new files.",
			r.info.Version, RestartCommand, where)})
		return true, true
	}
	r.at(PackStageLoad)
	r.reloaded = true
	rl, err := r.cl.Reload(r.ctx, r.cluster)
	r.crash(crashReloaded)
	if err != nil {
		r.failLog(PackStageLoad, "", "analysisd could not reload the rules", err)
		return false, false
	}
	if added := newWarnings(before, rl.Warnings); len(added) > 0 {
		r.add(PackStage{ID: PackStageLoad, State: StateFailed, Warnings: added,
			Message: "analysisd reloaded and drops or skips rules it didn't before: " + warningSentences(added)})
		return false, false
	}
	msg := "analysisd reloaded the rules and decoders."
	if r.cluster {
		msg = fmt.Sprintf("analysisd reloaded the rules and decoders on %d nodes of the cluster.", len(rl.Nodes))
	}
	r.add(PackStage{ID: PackStageLoad, State: StateOK, Message: msg})
	return true, false
}

// pendingRestart is the state's change that waits for a restart after a
// run that wrote on Wazuh before 4.13.
func (r *packRun) pendingRestart() *PendingRestart {
	return &PendingRestart{Operation: r.rec.Operation, RunID: r.rec.ID, LastWriteMS: r.lastWrite.UnixMilli(), Command: RestartCommand}
}

// loadedSince reports whether analysisd started after ms (a restart since
// the change was written), by its start time.
func loadedSince(ctx context.Context, cl Client, ms int64) (bool, error) {
	started, err := cl.AnalysisdStarted(ctx)
	if err != nil {
		return false, err
	}
	at, err := time.Parse(time.RFC3339, started)
	if err != nil {
		return false, err
	}
	return at.UnixMilli() > ms, nil
}

// ---- install

// installTargets reads every rule and decoder file under the pack's
// names, and those of an older pack NeoDesk installed, and decides what
// the install does with each.
func (r *packRun) installTargets(p *pack.Pack) ([]*packTarget, bool) {
	byName := map[string]*packTarget{}
	var targets []*packTarget
	for _, f := range p.Files {
		kind, ok := fileKindOfDir(f.Dir)
		if !ok || kind == FileLists {
			if f.Dir != "" && !ok {
				r.add(PackStage{ID: PackStageRead, Subject: f.Name, State: StateFailed,
					Message: "The pack has a file for " + f.Dir + ", which this NeoDesk can't install."})
				r.rec.Error = "The pack has a file this NeoDesk can't install."
				return nil, false
			}
			continue
		}
		t := &packTarget{name: f.Name, kind: kind, next: f.Data}
		if kind == FileRules {
			t.needs = neededLists(f.Data)
		}
		byName[f.Name] = t
		targets = append(targets, t)
	}
	if in := r.c.Pack.Installed; in != nil {
		for _, f := range in.Files {
			if byName[f.Name] == nil && f.Kind != FileLists {
				t := &packTarget{name: f.Name, kind: f.Kind}
				byName[f.Name] = t
				targets = append(targets, t)
			}
		}
	}
	var refused []string
	for _, t := range targets {
		data, found, err := r.cl.ReadFile(r.ctx, t.kind, t.name)
		if err != nil {
			r.fail(PackStageRead, t.name, "NeoDesk could not read the file", err)
			r.rec.Error = "NeoDesk could not read what the manager has under the pack's names."
			return nil, false
		}
		t.present, t.data = found, data
		owner, base := ownerOf(t.name, data, found)
		t.owner = owner
		switch {
		case owner == OwnerOther:
			refused = append(refused, t.name)
			t.next = nil
			r.add(PackStage{ID: PackStageRead, Subject: t.name, State: StateFailed, Message: "The manager has a file of this name without the pack's header: " +
				"it isn't NeoDesk's, and NeoDesk doesn't touch it. Move it to a name of your own, then install again."})
		case owner == OwnerNeoDesk && base != 0 && base != r.c.PackBase:
			refused = append(refused, t.name)
			t.next = nil
			r.add(PackStage{ID: PackStageRead, Subject: t.name, State: StateFailed, Message: fmt.Sprintf(
				"The pack on the manager has rule ids from %d, the connection from %d: remove it first, or set the connection's rule id base to %d.", base, r.c.PackBase, base)})
		case t.next == nil && owner == OwnerNeoDesk:
			t.remove = true
			r.add(PackStage{ID: PackStageRead, Subject: t.name, State: StateOK, Message: "A file of an older pack; the new pack has none, so NeoDesk removes it."})
		case t.next == nil:
			r.add(PackStage{ID: PackStageRead, Subject: t.name, State: StateOK, Message: "A file of an older pack, not on the manager any more."})
		case !found:
			r.add(PackStage{ID: PackStageRead, Subject: t.name, State: StateOK, Message: "Not on the manager."})
		case text(data) == text(t.next):
			t.next, t.keep = nil, true
			r.add(PackStage{ID: PackStageRead, Subject: t.name, State: StateOK, Message: "The manager has this file of the pack already."})
		default:
			r.add(PackStage{ID: PackStageRead, Subject: t.name, State: StateOK, Message: "A file of the pack in another version, or edited: NeoDesk replaces it, and edits in it are lost."})
		}
	}
	if len(refused) > 0 {
		r.rec.Error = "The manager has files under the pack's names that NeoDesk doesn't replace: " + strings.Join(refused, ", ") + "."
		return nil, false
	}
	return targets, true
}

// declared checks which of the lists the pack's rules use the manager
// declares. A rule file that uses an undeclared list is left out, and one
// the manager has already stays as it is; the stage names the lines the
// admin adds. It answers the files left out and the lists missing.
func (r *packRun) declared(targets []*packTarget) (left, missing []string, ok bool) {
	var need []string
	for _, t := range targets {
		for _, n := range t.needs {
			if !slices.Contains(need, n) {
				need = append(need, n)
			}
		}
	}
	if len(need) == 0 {
		return nil, nil, true
	}
	sort.Strings(need)
	r.at(PackStageDeclare)
	byNode, err := r.cl.DeclaredLists(r.ctx, r.cluster)
	if err != nil {
		r.fail(PackStageDeclare, "", "NeoDesk could not read which lists the manager declares", err)
		r.rec.Error = "NeoDesk could not read which lists the manager declares."
		return nil, nil, false
	}
	gone := map[string]bool{}
	var where []string
	for node, lists := range byNode {
		for _, n := range need {
			if !slices.Contains(lists, n) {
				gone[n] = true
				if node != "" && !slices.Contains(where, node) {
					where = append(where, node)
				}
			}
		}
	}
	if len(gone) == 0 {
		r.add(PackStage{ID: PackStageDeclare, State: StateOK, Message: fmt.Sprintf("The manager declares the %d lists the pack's rules use.", len(need))})
		return nil, nil, true
	}
	for _, t := range targets {
		for _, n := range t.needs {
			if gone[n] {
				left = append(left, t.name)
				if t.next != nil && t.present {
					// The manager's file stays as it is
					t.keep = true
				}
				t.next = nil
				break
			}
		}
	}
	var lines []string
	for _, n := range need {
		if gone[n] {
			missing = append(missing, n)
			lines = append(lines, "<list>etc/lists/"+n+"</list>")
		}
	}
	sort.Strings(where)
	place := "the <ruleset> section of the manager's /var/ossec/etc/ossec.conf"
	if r.cluster {
		place = "the <ruleset> section of ossec.conf on every node of the cluster (missing on " + strings.Join(where, ", ") + ")"
	}
	msg := fmt.Sprintf("Wazuh loads a list only when its configuration declares it. Add %s to %s, then install again: that install completes the pack.",
		strings.Join(lines, " "), place)
	if len(left) > 0 {
		msg = "Left out or left as they are for now: " + strings.Join(left, ", ") + ". " + msg
	}
	r.add(PackStage{ID: PackStageDeclare, State: StateWaiting, Message: msg})
	return left, missing, true
}

// createLists uploads the pack's lists where the manager has none, with
// an upload that doesn't overwrite: a list of that name, whatever it
// holds, is the admin's and stays. It reports whether it created any.
func (r *packRun) createLists(p *pack.Pack) (created bool, ok bool) {
	r.at(PackStageUpload)
	for _, f := range p.Files {
		if kind, k := fileKindOfDir(f.Dir); !k || kind != FileLists {
			continue
		}
		err := r.cl.PutFile(r.ctx, FileLists, f.Name, f.Data, false)
		switch {
		case failedWith(err, v4FileExists):
			r.add(PackStage{ID: PackStageUpload, Subject: f.Name, State: StateSkipped, Message: "The manager has a list of this name: it is the admin's, and NeoDesk leaves it as it is."})
		case err != nil:
			r.failLog(PackStageUpload, f.Name, "Wazuh refused the list", err)
			return created, false
		default:
			created = true
			r.lastWrite = r.s.o.Now()
			r.add(PackStage{ID: PackStageUpload, Subject: f.Name, State: StateOK, Message: "Created: the manager had no list of this name. It is the admin's from now on; NeoDesk never changes or removes it."})
		}
	}
	return created, true
}

func (r *packRun) install() {
	if !r.readInfo() {
		r.finish(PackFailed, r.c.Pack)
		return
	}
	v := r.info.Version
	minV, _ := ParseVersion(pack.MinWazuh)
	below, _ := ParseVersion(pack.BelowWazuh)
	switch {
	case !v.AtLeast(minV):
		msg := fmt.Sprintf("Wazuh %s is older than the pack needs (%s).", v, pack.MinWazuh)
		r.add(PackStage{ID: PackStageVersion, State: StateFailed, Message: msg})
		r.refuse(msg)
		return
	case v.AtLeast(below):
		msg := fmt.Sprintf("Wazuh %s has no XML rules; this pack is for Wazuh 4.x.", v)
		r.add(PackStage{ID: PackStageVersion, State: StateFailed, Message: msg})
		r.refuse(msg)
		return
	}
	base := r.c.PackBase
	if in := r.c.Pack.Installed; in != nil && in.Base != base {
		r.add(PackStage{ID: PackStageVersion, State: StateFailed, Message: fmt.Sprintf(
			"The installed pack's rule ids start at %d, the connection's at %d: remove the installed pack first, or set the connection's rule id base to %d.", in.Base, base, in.Base)})
		r.refuse("The installed pack has another rule id base.")
		return
	}
	p, err := r.s.packOf(base)
	if err != nil {
		r.fail(PackStageVersion, "", "The pack doesn't build", err)
		r.refuse("The pack doesn't build.")
		return
	}
	r.rec.Version, r.rec.Base = p.Version, p.Base
	checks, err := spotChecks(p)
	if err != nil {
		r.fail(PackStageVersion, "", "The pack's checks can't be read", err)
		r.refuse("The pack's checks can't be read.")
		return
	}
	how := "reloads changed rules without a restart"
	if !r.cl.CanReload(v) {
		how = "loads changed rules only when the admin restarts the manager"
	}
	r.add(PackStage{ID: PackStageVersion, State: StateOK, Message: fmt.Sprintf("Wazuh %s takes pack version %d; it %s.", v, p.Version, how)})

	r.at(PackStageRead)
	targets, ok := r.installTargets(p)
	if !ok {
		r.refuse("")
		return
	}
	left, missing, ok := r.declared(targets)
	if !ok {
		r.finish(PackFailed, r.c.Pack)
		return
	}
	sortTargets(targets, false)
	target := &InstalledPack{Version: p.Version, SHA256: p.SHA256, Base: p.Base, Partial: left, Missing: missing}
	files := false
	for _, t := range targets {
		switch {
		case t.next != nil:
			target.Files = append(target.Files, PackFile{Name: t.name, Kind: t.kind})
			files = true
		case t.remove:
			files = true
		case t.keep:
			target.Files = append(target.Files, PackFile{Name: t.name, Kind: t.kind})
		}
	}
	result := PackInstalled
	if len(left) > 0 {
		result = PackPartial
	}
	r.at(PackStageBaseline)
	before, ok := r.baseline(checks[0].event())
	if !ok {
		r.refuse("")
		return
	}

	// The snapshot of the files the run replaces or removes, then the
	// writes: lists where none is, decoders, rules, then the files of an
	// older pack
	if !r.saveSnap(targets) {
		r.finish(PackFailed, r.c.Pack)
		return
	}
	r.crash(crashSnapshot)
	created, ok := r.createLists(p)
	if !ok {
		r.failed("Wazuh refused a list of the pack.", PackFailed)
		return
	}
	wrote := 0
	for _, t := range targets {
		if t.next == nil {
			if t.keep {
				r.add(PackStage{ID: PackStageUpload, Subject: t.name, State: StateSkipped, Message: "Unchanged."})
			}
			continue
		}
		if wrote == 1 {
			r.crash(crashBetween)
		}
		if err := r.write(t); err != nil {
			r.failLog(PackStageUpload, t.name, "Wazuh refused the file", err)
			r.failed("Wazuh refused a file of the pack.", PackFailed)
			return
		}
		wrote++
		r.add(PackStage{ID: PackStageUpload, Subject: t.name, State: StateOK, Message: fmt.Sprintf("Uploaded (%d bytes).", len(t.next))})
	}
	for i := len(targets) - 1; i >= 0; i-- {
		t := targets[i]
		if !t.remove {
			continue
		}
		if wrote == 1 {
			r.crash(crashBetween)
		}
		if err := r.write(t); err != nil {
			r.fail(PackStageRemove, t.name, "NeoDesk could not remove the file of the older pack", err)
			r.failed("NeoDesk could not remove a file of the older pack.", PackFailed)
			return
		}
		wrote++
		r.add(PackStage{ID: PackStageRemove, Subject: t.name, State: StateOK, Message: "Removed: the new pack has no such file."})
	}
	r.crash(crashWritten)
	if files && !r.readBack(targets) {
		r.failed("The manager doesn't have the files as NeoDesk sent them.", PackFailed)
		return
	}
	changed := files || created
	if changed && !r.validate("with the new files") {
		r.failed("Wazuh's configuration doesn't load with the new files.", PackFailed)
		return
	}
	// The check runs also when nothing changed: it confirms the files on
	// the manager raise the pack's rules before NeoDesk says so
	if !r.check(checks, base, before) {
		r.failed("The pack's files don't raise the rules the pack expects.", PackFailed)
		return
	}
	state := PackState{Installed: target, Restart: r.c.Pack.Restart}
	if !changed {
		if in := r.c.Pack.Installed; in != nil && in.SHA256 == target.SHA256 {
			target.InstalledMS, target.InstalledBy = in.InstalledMS, in.InstalledBy
		} else {
			target.InstalledMS, target.InstalledBy = r.s.o.Now().UnixMilli(), r.rec.By
		}
		r.add(PackStage{ID: PackStageLoad, State: StateSkipped, Message: "Nothing changed on the manager."})
		if result == PackInstalled {
			result = PackUnchanged
		}
		// A change of before that waits for a restart still waits, until
		// analysisd started after it
		if w := state.Restart; w != nil {
			if loaded, err := loadedSince(r.ctx, r.cl, w.LastWriteMS); err == nil && loaded {
				state.Restart = nil
			} else {
				r.rec.RestartNeeded, r.rec.RestartCommand = true, w.Command
				result = PackRestartNeeded
			}
		}
		r.finish(result, state)
		return
	}
	target.InstalledMS, target.InstalledBy = r.s.o.Now().UnixMilli(), r.rec.By
	ok, restart := r.load(before)
	if !ok {
		r.failed("The manager could not load the new files.", PackFailed)
		return
	}
	state.Restart = nil
	if restart {
		state.Restart = r.pendingRestart()
		result = PackRestartNeeded
	}
	r.finish(result, state)
}

// ---- uninstall

// uninstall removes the pack's rule and decoder files: those NeoDesk
// recorded and those under the shipped pack's names that carry the
// pack's header. Lists stay, named with their <list> lines. It refuses
// and puts the files back when the configuration doesn't load without
// them or Wazuh would drop a rule of the site that hangs on one of the
// pack's (new warnings 7617, 7619, 7616).
func (r *packRun) uninstall() {
	if !r.readInfo() {
		r.finish(PackFailed, r.c.Pack)
		return
	}
	r.add(PackStage{ID: PackStageVersion, State: StateOK, Message: "Wazuh " + r.info.Version.String() + "."})
	in := r.c.Pack.Installed
	if in != nil {
		r.rec.Version, r.rec.Base = in.Version, in.Base
	}
	names := map[string]FileKind{}
	var order []string
	add := func(name string, kind FileKind) {
		if _, ok := names[name]; !ok && kind != FileLists {
			names[name] = kind
			order = append(order, name)
		}
	}
	if in != nil {
		for _, f := range in.Files {
			add(f.Name, f.Kind)
		}
	}
	var lists []string
	if p, err := r.s.packOf(r.c.PackBase); err == nil {
		for _, f := range p.Files {
			if kind, ok := fileKindOfDir(f.Dir); ok {
				if kind == FileLists {
					lists = append(lists, ListName(f.Name))
				}
				add(f.Name, kind)
			}
		}
	}
	r.at(PackStageRead)
	var targets []*packTarget
	for _, name := range order {
		t := &packTarget{name: name, kind: names[name]}
		data, found, err := r.cl.ReadFile(r.ctx, t.kind, name)
		if err != nil {
			r.fail(PackStageRead, name, "NeoDesk could not read the file", err)
			r.rec.Error = "NeoDesk could not read the pack's files."
			r.finish(PackFailed, r.c.Pack)
			return
		}
		t.present, t.data = found, data
		owner, _ := ownerOf(name, data, found)
		switch owner {
		case OwnerNone:
			r.add(PackStage{ID: PackStageRead, Subject: name, State: StateOK, Message: "Not on the manager."})
		case OwnerOther:
			r.add(PackStage{ID: PackStageRead, Subject: name, State: StateWarning, Message: "A file of this name without the pack's header: it isn't NeoDesk's and stays."})
		default:
			t.remove = true
			targets = append(targets, t)
			r.add(PackStage{ID: PackStageRead, Subject: name, State: StateOK, Message: "A file of the pack; it is removed."})
		}
	}
	r.listsStay(lists)
	sortTargets(targets, true)
	state := PackState{Restart: r.c.Pack.Restart}
	if len(targets) == 0 {
		r.add(PackStage{ID: PackStageRemove, State: StateSkipped, Message: "The manager has no rule or decoder file of the pack."})
		r.finish(PackRemoved, state)
		return
	}
	r.at(PackStageBaseline)
	before, ok := r.baseline(probe)
	if !ok {
		r.refuse("")
		return
	}
	if !r.saveSnap(targets) {
		r.finish(PackFailed, r.c.Pack)
		return
	}
	r.crash(crashSnapshot)
	r.at(PackStageRemove)
	for i, t := range targets {
		if i == 1 {
			r.crash(crashBetween)
		}
		if err := r.write(t); err != nil {
			r.fail(PackStageRemove, t.name, "NeoDesk could not remove the file", err)
			r.failed("NeoDesk could not remove a file of the pack.", PackFailed)
			return
		}
		r.add(PackStage{ID: PackStageRemove, Subject: t.name, State: StateOK, Message: "Removed."})
	}
	r.crash(crashWritten)
	if !r.validate("without the pack") {
		r.failed("Wazuh's configuration doesn't load without the pack: a rule or decoder of the site uses one of the pack's. Change it first.", PackRefused)
		return
	}
	warnings, broken, err := r.session(probe)
	switch {
	case err != nil:
		r.fail(PackStageWarnings, "", "NeoDesk could not start a logtest session", err)
		r.failed("NeoDesk could not read Wazuh's warnings without the pack.", PackFailed)
		return
	case broken:
		r.add(PackStage{ID: PackStageWarnings, State: StateFailed, Warnings: warnings,
			Message: "Wazuh's ruleset doesn't load without the pack. The reason is in the manager's log (/var/ossec/logs/ossec.log)."})
		r.failed("Wazuh's ruleset doesn't load without the pack.", PackRefused)
		return
	}
	if added := newWarnings(before, warnings); len(added) > 0 {
		r.add(PackStage{ID: PackStageWarnings, State: StateFailed, Warnings: added,
			Message: "Without the pack Wazuh drops rules of the site that hang on the pack's: " + warningSentences(added)})
		r.failed("Rules of the site hang on the pack's rules: change or remove them first.", PackRefused)
		return
	}
	r.add(PackStage{ID: PackStageWarnings, State: StateOK, Message: "No rule of the site hangs on the pack's."})
	ok, restart := r.load(before)
	if !ok {
		r.failed("The manager could not load the ruleset without the pack.", PackFailed)
		return
	}
	result := PackRemoved
	state.Restart = nil
	if restart {
		state.Restart = r.pendingRestart()
		result = PackRestartNeeded
	}
	r.finish(result, state)
}

// listsStay names the pack's lists, which a removal leaves, and the
// <list> lines of the manager's configuration that name them.
func (r *packRun) listsStay(lists []string) {
	if len(lists) == 0 {
		return
	}
	sort.Strings(lists)
	msg := "NeoDesk never removes a list: etc/lists/" + strings.Join(lists, ", etc/lists/") + " stay on the manager where they are."
	byNode, err := r.cl.DeclaredLists(r.ctx, r.cluster)
	if err != nil {
		r.add(PackStage{ID: PackStageDeclare, State: StateWarning, Message: msg + " NeoDesk could not read which of them the configuration declares."})
		return
	}
	var lines []string
	for _, declared := range byNode {
		for _, n := range lists {
			line := "<list>etc/lists/" + n + "</list>"
			if slices.Contains(declared, n) && !slices.Contains(lines, line) {
				lines = append(lines, line)
			}
		}
	}
	sort.Strings(lines)
	if len(lines) > 0 {
		msg += " These lines of the <ruleset> section stay too: " + strings.Join(lines, " ") + "."
	}
	r.add(PackStage{ID: PackStageDeclare, State: StateWarning, Message: msg})
}
