package wazuh

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/httpx"
	"github.com/neodeskapp/neodesk/neodesk-server/console/wazuh/catalogue"
	"github.com/neodeskapp/neodesk/neodesk-server/console/wazuh/pack"
)

// An install, a removal or a restart works for at most packDeadline, on a
// context of its own, and holds the connection's claim (the one the setup
// takes) a while longer, so no setup, change or second run comes between.
// Undoing a change, the final save and the end of a run get a context of
// their own (tailBudget): the work's deadline may have passed by then.
const (
	packDeadline = 10 * time.Minute
	tailBudget   = 5 * time.Minute
	packClaim    = packDeadline + tailBudget + 5*time.Minute
)

// How a confirmed restart waits for the manager: a first pause, then a
// look every poll until analysisd has a new start, at most wait.
type restartTiming struct{ first, poll, wait time.Duration }

var defaultRestartTiming = restartTiming{first: 10 * time.Second, poll: 5 * time.Second, wait: 3 * time.Minute}

// maxListedFailures is how many failed checks a run lists by name.
const maxListedFailures = 10

// afterRestartChecks is how many checks run after a restart.
const afterRestartChecks = 5

// blocking are Wazuh's warnings that a rule is dropped or skipped: a new
// one fails a change, as it does in the hand installer. 7616 (a rule's
// list is not loaded) and 1103 (a declared list is missing) count too.
var blocking = map[int]bool{1103: true, 7612: true, 7616: true, 7617: true, 7619: true}

// ErrManagerBusy is a run refused because another connection to the same
// Wazuh manager has a change of the pack that is not finished.
var ErrManagerBusy = errors.New("wazuh: another connection to this manager has an unfinished change of the content pack")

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

// ---- checks

// packCheck is one event of the spot check, in one way of sending it.
type packCheck struct {
	v    pack.Vector
	mode string
}

// The way the checks are sent, as the hand installer sends them.
const (
	checkJSONLocation   = "/var/lib/neodesk/wazuh/neodesk.json"
	checkSyslogHeader   = "Dec  5 10:15:00 desk-01 "
	checkSyslogLocation = "198.51.100.10"
)

func (ch packCheck) event() LogtestEvent {
	if ch.mode == pack.ModeSyslog {
		program := ch.v.Program
		if program == "" {
			program = "neodesk"
		}
		return LogtestEvent{Event: checkSyslogHeader + program + ": " + ch.v.Event, Format: "syslog", Location: checkSyslogLocation}
	}
	return LogtestEvent{Event: ch.v.Event, Format: "json", Location: checkJSONLocation}
}

func (ch packCheck) name() string { return "[" + ch.mode + "] " + ch.v.Name }

// spotChecks picks the vectors an install sends through Wazuh's API. All
// of them (about 1800, each as a JSON line and as a syslog line) would
// take two hours at the default budget of 30 requests a minute, and
// Wazuh's API runs one event per request. CI sends every vector to both
// tested versions for the same bytes (contrib/wazuh/check.sh), so the
// install checks what only the real manager can show: that its ruleset
// takes the files, that the decoder answers, and that each part of the
// rule tree raises its rules. The pick: the first event row and the first
// audit row of each category, every row of level 10 and up, the first
// vector of every other case, and the first rows and the foreign event
// also as syslog lines.
func spotChecks(p *pack.Pack) ([]packCheck, error) {
	f, ok := p.File(pack.VectorsFile)
	if !ok {
		return nil, errors.New("the pack has no vectors")
	}
	var all []pack.Vector
	sc := bufio.NewScanner(bytes.NewReader(f.Data))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		var v pack.Vector
		if err := json.Unmarshal(sc.Bytes(), &v); err != nil {
			return nil, fmt.Errorf("a vector can't be read: %w", err)
		}
		all = append(all, v)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	var out []packCheck
	seen := map[string]bool{}
	add := func(v pack.Vector, mode string) {
		if len(v.Modes) > 0 && !slices.Contains(v.Modes, mode) {
			return
		}
		if key := mode + " " + v.Name; !seen[key] {
			seen[key] = true
			out = append(out, packCheck{v, mode})
		}
	}
	firstOf := map[string]bool{}
	for _, v := range all {
		category := ""
		if len(v.Groups) > 1 {
			category = v.Groups[1]
		}
		kind, _, _ := strings.Cut(v.Name, " ")
		var key string
		switch {
		case v.Case == pack.CaseRow:
			key = "row " + kind + " " + category
		default:
			key = "case " + v.Case
		}
		if !firstOf[key] {
			firstOf[key] = true
			add(v, pack.ModeJSON)
			if len(v.Modes) == 1 {
				add(v, v.Modes[0])
			}
		}
		if v.Case == pack.CaseRow && v.Level >= 10 {
			add(v, pack.ModeJSON)
		}
	}
	// The syslog decoder: the first event row, the first audit row, the
	// foreign event
	var firstEvent, firstAudit, foreign bool
	for _, v := range all {
		kind, _, _ := strings.Cut(v.Name, " ")
		switch {
		case v.Case == pack.CaseRow && kind == "event" && !firstEvent:
			firstEvent = true
			add(v, pack.ModeSyslog)
		case v.Case == pack.CaseRow && kind != "event" && !firstAudit:
			firstAudit = true
			add(v, pack.ModeSyslog)
		case v.Case == pack.CaseForeign && !foreign:
			foreign = true
			add(v, pack.ModeSyslog)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("the pack has no vectors")
	}
	return out, nil
}

// judge compares logtest's answer with what a check expects: the rule id,
// level, groups, compliance tags, MITRE ids and decoder. A site rule
// (inside Wazuh's range for custom rules, outside the pack's ids) that
// answers instead of the expected rule comes back as site: the caller
// passes it only when it hangs on the expected rule. A stock rule (below
// 100000) or none fails.
func judge(ch packCheck, out *LogtestResult, base int) (problem string, site int) {
	want := "json"
	if ch.mode == pack.ModeSyslog {
		want = "neodesk"
	}
	ours := func(id int) bool { return id >= base && id < base+catalogue.Size }
	got := describeAnswer(out)
	if !ch.v.AnyDecoder && out.Decoder != want {
		return "want decoder " + want + "; Wazuh answered " + got, 0
	}
	if ch.v.Offset == pack.NoRule {
		if out.Rule != nil && ours(out.Rule.ID) {
			return fmt.Sprintf("want no rule from %d to %d; Wazuh answered %s", base, base+catalogue.Size-1, got), 0
		}
		return "", 0
	}
	id := base + ch.v.Offset
	expect := fmt.Sprintf("want rule %d level %d groups %s", id, ch.v.Level, strings.Join(ch.v.Groups, ","))
	r := out.Rule
	if r == nil {
		return expect + "; Wazuh answered " + got, 0
	}
	if r.ID != id {
		if !ours(r.ID) && r.ID >= pack.CustomFirst && r.ID <= pack.CustomLast {
			return "", r.ID
		}
		return expect + "; Wazuh answered " + got, 0
	}
	same := func(a, b []string) bool { return slices.Equal(nonNil(a), nonNil(b)) }
	if r.Level != ch.v.Level || !same(r.Groups, ch.v.Groups) || !same(r.PCIDSS, ch.v.PCIDSS) || !same(r.GDPR, ch.v.GDPR) ||
		!same(r.HIPAA, ch.v.HIPAA) || !same(r.NIST80053, ch.v.NIST80053) || !same(r.TSC, ch.v.TSC) || !same(r.MITRE, ch.v.MITRE) {
		return expect + "; Wazuh answered " + got, 0
	}
	return "", 0
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func describeAnswer(out *LogtestResult) string {
	dec := out.Decoder
	if dec == "" {
		dec = "none"
	}
	if out.Rule == nil {
		return "no rule, decoder " + dec
	}
	return fmt.Sprintf("rule %d level %d groups %s, decoder %s", out.Rule.ID, out.Rule.Level, strings.Join(out.Rule.Groups, ","), dec)
}

// ---- the files on the manager

// Who a file under one of the pack's names belongs to, as a run and the
// status see it.
const (
	OwnerNone    = "absent"  // no such file
	OwnerNeoDesk = "neodesk" // the bytes this connection recorded writing
	OwnerPack    = "pack"    // the bytes of the pack this server ships for the base
	OwnerOther   = "other"   // anything else: a site's file, a pack installed by hand, an edited copy
)

// packTarget is one file under a pack name: what the manager has, what
// the change does with it, and why.
type packTarget struct {
	name    string
	kind    FileKind
	present bool
	data    []byte
	hash    string
	owner   string
	// next is what the change writes; nil writes nothing. remove deletes
	// the file.
	next   []byte
	remove bool
	// keep: the file stays in NeoDesk's record as it is (recorded and
	// unchanged, or a recorded list left alone)
	keep bool
	// adopted: an install named this file's hash to replace it
	adopted bool
	// needs are the lists a rule file uses
	needs []string
}

// kindOrder is the order of uploads: decoders before the rules that name
// them, lists before the rules that look them up. Removals go the other
// way.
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

func sum(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// listUse finds the lists a rule file looks up.
var listUse = regexp.MustCompile(`<list\b[^>]*>\s*etc/lists/([A-Za-z0-9_.-]+)\s*</list>`)

func neededLists(data []byte) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range listUse.FindAllSubmatch(data, -1) {
		if n := string(m[1]); !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// recordedHash is the hash NeoDesk recorded writing for a file name, ""
// for none.
func recordedHash(in *InstalledPack, name string) string {
	if in == nil {
		return ""
	}
	for _, f := range in.Files {
		if f.Name == name {
			return f.SHA256
		}
	}
	return ""
}

// ---- a run

type packRun struct {
	s     *Service
	c     *Connection
	cl    *v4
	token string
	// parent is the request's context without its cancel; ctx is the
	// work's, with packDeadline
	parent context.Context
	ctx    context.Context
	run    *PackRun
	start  time.Time
	info   Info
	// cluster: Wazuh runs as a cluster, so validation, reload and restart
	// go to every node
	cluster bool
}

func (r *packRun) add(st PackStage) {
	r.run.Stages = append(r.run.Stages, st)
	// The console follows a run by its current stage
	if run := r.c.Pack.Running; run != nil && run.Stage != st.ID {
		run.Stage = st.ID
		_ = r.save()
	}
}

// at marks the stage the run is in before a step that takes a while, for
// the console.
func (r *packRun) at(id string) {
	if run := r.c.Pack.Running; run != nil && run.Stage != id {
		run.Stage = id
		_ = r.save()
	}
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
	st := &r.run.Stages[len(r.run.Stages)-1]
	st.Message += " The reason is in the manager's log (/var/ossec/logs/ossec.log)."
}

// dbctx is a context for a save, bounded and independent of the work's
// deadline.
func (r *packRun) dbctx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.parent, 30*time.Second)
}

func (r *packRun) save() error {
	ctx, cancel := r.dbctx()
	defer cancel()
	return savePack(ctx, r.s.o.DB, r.c, r.token, r.s.o.Now().UnixMilli())
}

// beginPack claims the connection, checks that no other connection to the
// same manager has an unfinished change of the pack, reads the connection
// as the claim found it and makes a client that signs in afresh.
func (s *Service) beginPack(ctx context.Context, id, op, by string) (*packRun, func(), error) {
	c, err := loadConnection(ctx, s.o.DB, id)
	if err != nil {
		return nil, nil, err
	}
	if s.orgMissing(ctx, c) {
		return nil, nil, errOrgGone
	}
	token, err := newToken()
	if err != nil {
		return nil, nil, err
	}
	if err := claimSetup(ctx, s.o.DB, id, token, packClaim); err != nil {
		return nil, nil, ErrBusy
	}
	parent := context.WithoutCancel(ctx)
	work, cancel := context.WithTimeout(parent, packDeadline)
	done := func() {
		cancel()
		tail, end := context.WithTimeout(parent, 30*time.Second)
		defer end()
		releaseSetup(tail, s.o.DB, id, token)
	}
	if c, err = loadConnection(work, s.o.DB, id); err != nil {
		done()
		return nil, nil, err
	}
	// One manager, one change: another connection to the same API address
	// that holds a journal or runs now refuses this run
	all, err := listConnections(work, s.o.DB)
	if err != nil {
		done()
		return nil, nil, err
	}
	now := s.o.Now().UnixMilli()
	for _, o := range all {
		if o.ID == c.ID || !strings.EqualFold(o.APIURL, c.APIURL) {
			continue
		}
		if o.Pack.Journal != nil || (o.Pack.Running != nil && o.ClaimToken != "" && o.ClaimUntilMS > now) {
			done()
			return nil, nil, ErrManagerBusy
		}
	}
	cl, err := s.privateClient(c)
	if err != nil {
		done()
		return nil, nil, err
	}
	runID, err := newToken()
	if err != nil {
		done()
		return nil, nil, err
	}
	start := s.o.Now()
	r := &packRun{s: s, c: c, cl: cl, token: token, parent: parent, ctx: work, start: start,
		run: &PackRun{ID: runID[:16], Operation: op, By: by, StartedAt: httpx.MilliTimeOf(start), Stages: []PackStage{}, Conflicts: []string{}}}
	c.Pack.Running = &RunningOp{ID: r.run.ID, Op: op, Stage: "start", StartedMS: start.UnixMilli(), By: by}
	if err := r.save(); err != nil {
		done()
		return nil, nil, err
	}
	return r, done, nil
}

// fillRun ends the run's own record.
func (r *packRun) fillRun(result string) {
	r.run.Result = result
	now := r.s.o.Now()
	r.run.EndedAt = httpx.MilliTimeOf(now)
	r.run.Seconds = now.Sub(r.start).Seconds()
	r.run.Requests = int(r.cl.api.sent.Load())
}

// finish ends the run with a result, keeps it as the connection's last
// run (in the same save as whatever the caller changed in the state) and
// counts it.
func (r *packRun) finish(result string) *PackRun {
	r.fillRun(result)
	last := *r.run
	r.c.Pack.Last, r.c.Pack.Running = &last, nil
	if err := r.save(); err != nil {
		r.run.Stages = append(r.run.Stages, PackStage{ID: PackStageRecord, State: StateFailed, Message: "NeoDesk could not keep this run's record: " + err.Error() + "."})
	}
	r.s.metrics.packRun(r.c.ID, r.run.Operation, result, r.run.RolledBack, r.run.RollbackFailed)
	return r.run
}

func (r *packRun) refuse(msg string) *PackRun {
	r.run.Error = msg
	return r.finish(PackRefused)
}

// readInfo reads the version and whether Wazuh runs as a cluster.
func (r *packRun) readInfo() bool {
	info, err := r.cl.Info(r.ctx)
	if err != nil {
		r.fail(PackStageVersion, "", "NeoDesk could not read Wazuh's version", err)
		r.run.Error = "NeoDesk could not read Wazuh's version."
		return false
	}
	r.info = info
	r.cluster = info.Cluster.Running
	return true
}

// stopped ends a run that a step already ended, or ends it as failed.
func (r *packRun) stopped() *PackRun {
	if r.run.Result != "" {
		return r.run
	}
	return r.finish(PackFailed)
}

// ---- the journal

// write makes one mutation: it saves the mutation in the journal first,
// then writes (data nil deletes). The previous bytes are kept only when
// the mutation overwrites or deletes a file.
func (r *packRun) write(t *packTarget, data []byte) error {
	j := r.c.Pack.Journal
	m := Mutation{Name: t.name, Kind: t.kind}
	if t.present {
		m.Before, m.Previous = t.hash, t.data
	}
	if data != nil {
		m.After = sum(data)
	}
	j.Mutations = append(j.Mutations, m)
	if err := r.save(); err != nil {
		j.Mutations = j.Mutations[:len(j.Mutations)-1]
		return fmt.Errorf("NeoDesk could not save what it is about to change, so it changed nothing: %w", err)
	}
	if data == nil {
		_, err := r.cl.DeleteFile(r.ctx, t.kind, t.name)
		return err
	}
	return r.cl.PutFile(r.ctx, t.kind, t.name, data, t.present)
}

// undo puts back what the journal's mutations changed, newest first, but
// only where the manager still has what the mutation wrote: a file that
// changed since is a conflict, named and left alone. record, when set,
// gets the undo's own writes as mutations (saved before each), for a
// change that then waits for a restart. It reports whether every
// mutation is resolved and whether anything was written.
func (r *packRun) undo(ctx context.Context, j *Journal, stage string, record *Journal) (ok, wrote bool) {
	ok = true
	for i := len(j.Mutations) - 1; i >= 0; i-- {
		m := j.Mutations[i]
		data, found, err := r.cl.ReadFile(ctx, m.Kind, m.Name)
		if err != nil {
			r.fail(stage, m.Name, "NeoDesk could not read the file to put it back", err)
			ok = false
			continue
		}
		cur := ""
		if found {
			cur = sum(data)
		}
		switch {
		case cur == m.Before:
			r.add(PackStage{ID: stage, Subject: m.Name, State: StateOK, Message: "As it was before; nothing to put back."})
			continue
		case cur != m.After:
			r.run.Conflicts = append(r.run.Conflicts, m.Name)
			r.add(PackStage{ID: stage, Subject: m.Name, State: StateWarning, Message: fmt.Sprintf(
				"Changed by someone else since NeoDesk wrote it (now sha256 %s): left alone.", shortHash(cur))})
			continue
		}
		if record != nil {
			back := Mutation{Name: m.Name, Kind: m.Kind, Before: cur, After: m.Before}
			if found {
				back.Previous = data
			}
			record.Mutations = append(record.Mutations, back)
			if err := r.save(); err != nil {
				r.fail(stage, m.Name, "NeoDesk could not save what it is about to change", err)
				ok = false
				continue
			}
		}
		if m.Before == "" {
			_, err = r.cl.DeleteFile(ctx, m.Kind, m.Name)
		} else {
			err = r.cl.PutFile(ctx, m.Kind, m.Name, m.Previous, found)
		}
		if err != nil {
			r.fail(stage, m.Name, "NeoDesk could not put the file back", err)
			ok = false
			continue
		}
		wrote = true
		what := "Put back as it was."
		if m.Before == "" {
			what = "Removed: it wasn't there before."
		}
		r.add(PackStage{ID: stage, Subject: m.Name, State: StateOK, Message: what})
	}
	return ok, wrote
}

func shortHash(h string) string {
	if h == "" {
		return "none, the file is gone"
	}
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

// manual names what a person puts back by hand when the manager can't be
// reached.
func manual(j *Journal) string {
	var parts []string
	for _, m := range j.Mutations {
		if m.Before == "" {
			parts = append(parts, "remove "+string(m.Kind)+" file "+m.Name+" (it wasn't there before)")
		} else {
			parts = append(parts, "put back "+string(m.Kind)+" file "+m.Name+" (NeoDesk keeps its previous bytes, sha256 "+shortHash(m.Before)+", and puts them back on the next run)")
		}
	}
	return strings.Join(parts, "; ")
}

// recover undoes a change an earlier run left unverified: cut off half
// way, or waiting for a restart nobody confirmed. A change whose restart
// was asked for is first resolved (did the manager restart?).
func (r *packRun) recover() bool {
	j := r.c.Pack.Journal
	if j == nil {
		return true
	}
	if j.Restart != nil && j.Restart.Requested {
		return r.resolve()
	}
	ok, wrote := r.undo(r.ctx, j, PackStageRecover, nil)
	if !ok {
		r.run.Error = "An earlier " + j.Op + " is not finished and NeoDesk could not undo all of it; it keeps the journal and tries again on the next run."
		return false
	}
	// Before 4.13 the manager never loaded unconfirmed files; from 4.13
	// on it may have, so it reloads what is back
	if wrote && r.cl.CanReload(r.info.Version) {
		if _, err := r.cl.Reload(r.ctx, r.cluster); err != nil {
			r.failLog(PackStageRecover, "", "The files of before are back, but analysisd could not reload them", err)
			r.run.Error = "The files of before an earlier change are back, but the manager didn't reload them."
			return false
		}
	}
	r.c.Pack.Installed = dropConflicts(j.Previous, r.run.Conflicts)
	r.c.Pack.Journal = nil
	if err := r.save(); err != nil {
		r.fail(PackStageRecover, "", "NeoDesk could not save that the earlier change is undone", err)
		r.run.Error = "NeoDesk could not save its record."
		return false
	}
	what := "stopped half way"
	if j.Restart != nil {
		what = "waited for a restart that nobody confirmed"
	}
	r.add(PackStage{ID: PackStageRecover, State: StateOK, Message: fmt.Sprintf("An earlier %s %s (started %s): it is undone.",
		j.Op, what, time.UnixMilli(j.StartedMS).UTC().Format(time.RFC3339))})
	return true
}

// dropConflicts is the record without the files that changed meanwhile:
// they are not what NeoDesk wrote any more.
func dropConflicts(in *InstalledPack, names []string) *InstalledPack {
	if in == nil || len(names) == 0 {
		return in
	}
	out := *in
	out.Files = nil
	for _, f := range in.Files {
		if !slices.Contains(names, f.Name) {
			out.Files = append(out.Files, f)
		}
	}
	return &out
}

// rollback undoes the run's own change on a context of its own and says
// how that went. reloaded says whether the manager may have loaded the
// new files.
func (r *packRun) rollback(reloaded bool) {
	j := r.c.Pack.Journal
	if j == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.parent, tailBudget)
	defer cancel()
	ok, _ := r.undo(ctx, j, PackStageRollback, nil)
	switch {
	case ok && reloaded && r.cl.CanReload(r.info.Version):
		if _, err := r.cl.Reload(ctx, r.cluster); err != nil {
			r.failLog(PackStageRollLoad, "", "The files are back, but analysisd could not reload them", err)
			ok = false
		} else {
			r.add(PackStage{ID: PackStageRollLoad, State: StateOK, Message: "analysisd reloaded the files of before."})
		}
	case ok:
		r.add(PackStage{ID: PackStageRollLoad, State: StateSkipped, Message: "The manager never loaded the new files."})
	}
	if !ok {
		r.run.RollbackFailed = true
		r.add(PackStage{ID: PackStageRollRecord, State: StateFailed,
			Message: "NeoDesk keeps the journal of the change and undoes the rest on the next install or removal."})
		return
	}
	r.c.Pack.Installed = dropConflicts(r.c.Pack.Installed, r.run.Conflicts)
	r.c.Pack.Journal = nil
	r.run.RolledBack = true
}

// startJournal begins the journal of a change before its first write.
func (r *packRun) startJournal(op string, target *InstalledPack) bool {
	r.c.Pack.Journal = &Journal{ID: r.run.ID, Op: op, Target: target, Previous: r.c.Pack.Installed,
		Mutations: []Mutation{}, StartedMS: r.start.UnixMilli(), By: r.run.By}
	if err := r.save(); err != nil {
		r.c.Pack.Journal = nil
		r.fail(PackStageUpload, "", "NeoDesk could not start the journal of the change; nothing was changed", err)
		r.run.Error = "NeoDesk could not save its record; nothing was changed."
		return false
	}
	return true
}

// ---- checks before and after

// baseline checks that the manager's configuration loads before any
// change and reads the warnings of its ruleset as it is: a change is
// judged by the warnings it adds, not by those a site has already.
func (r *packRun) baseline(probe LogtestEvent) (map[string]bool, bool) {
	v, err := r.cl.Validate(r.ctx, r.cluster)
	if err != nil {
		r.fail(PackStageBaseline, "", "NeoDesk could not check the configuration", err)
		r.run.Error = "NeoDesk could not check the configuration before the change."
		return nil, false
	}
	if !v.OK {
		r.validationStages(PackStageBaseline, v, "The configuration doesn't load before any change")
		r.run.Error = "Wazuh's configuration doesn't load before any change: fix that first."
		return nil, false
	}
	warnings, failed, err := r.session(probe)
	if err != nil {
		r.fail(PackStageBaseline, "", "NeoDesk could not start a logtest session", err)
		r.run.Error = "NeoDesk could not read Wazuh's warnings before the change."
		return nil, false
	}
	if failed {
		r.add(PackStage{ID: PackStageBaseline, State: StateFailed, Warnings: warnings,
			Message: "Wazuh's ruleset doesn't load before any change: fix that first. The reason is in the manager's log (/var/ossec/logs/ossec.log)."})
		r.run.Error = "Wazuh's ruleset doesn't load before any change: fix that first."
		return nil, false
	}
	seen := map[string]bool{}
	for _, w := range warnings {
		seen[w.Key()] = true
	}
	msg := "The configuration loads; the ruleset loads without warnings."
	if len(warnings) > 0 {
		msg = fmt.Sprintf("The configuration loads; the ruleset loads with %d warnings of its own, which NeoDesk leaves as they are.", len(warnings))
	}
	r.add(PackStage{ID: PackStageBaseline, State: StateOK, Message: msg})
	return seen, true
}

// session starts a logtest session with one event, reads the warnings of
// the ruleset it loaded from disk, and closes it.
func (r *packRun) session(ev LogtestEvent) ([]Warning, bool, error) {
	out, err := r.cl.Logtest(r.ctx, ev)
	if err != nil {
		return nil, false, err
	}
	if out.Token != "" {
		_ = r.cl.CloseLogtest(r.ctx, out.Token)
	}
	return out.Warnings, out.Errors, nil
}

func (r *packRun) validationStages(id string, v *Validation, msg string) {
	for _, n := range v.Nodes {
		if n.OK {
			continue
		}
		st := PackStage{ID: id, Subject: n.Node, State: StateFailed, Code: n.Code,
			Message: msg + ". The reason is in the manager's log (/var/ossec/logs/ossec.log)."}
		if n.Code != 0 {
			st.Message = fmt.Sprintf("%s (Wazuh error %d: %s). The reason is in the manager's log (/var/ossec/logs/ossec.log).", msg, n.Code, codeText(TargetAPI, n.Code, 200))
		}
		r.add(st)
	}
}

// newWarnings are the blocking warnings that weren't there before.
func newWarnings(before map[string]bool, after []Warning) []Warning {
	var out []Warning
	for _, w := range after {
		if blocking[w.Code] && !before[w.Key()] {
			out = append(out, w)
		}
	}
	return out
}

func warningSentences(ws []Warning) string {
	parts := make([]string, 0, len(ws))
	for _, w := range ws {
		parts = append(parts, fmt.Sprintf("%s (Wazuh warning %d)", strings.TrimSuffix(w.Message, "."), w.Code))
	}
	return strings.Join(parts, "; ") + "."
}

// descends reports whether a site's rule hangs on want through site
// rules, by the rules' parents as Wazuh lists them. cache keeps what was
// read.
func (r *packRun) descends(id, want, base int, cache map[int][]int) bool {
	ours := func(n int) bool { return n >= base && n < base+catalogue.Size }
	seen := map[int]bool{}
	todo := []int{id}
	for depth := 0; len(todo) > 0 && depth < 8; depth++ {
		var ask []int
		for _, n := range todo {
			if _, ok := cache[n]; !ok {
				ask = append(ask, n)
			}
		}
		if len(ask) > 0 {
			got, err := r.cl.RuleParents(r.ctx, ask)
			if err != nil {
				return false
			}
			for _, n := range ask {
				cache[n] = got[n]
			}
		}
		var next []int
		for _, n := range todo {
			for _, p := range cache[n] {
				switch {
				case p == want:
					return true
				case seen[p] || ours(p) || p < pack.CustomFirst:
				default:
					seen[p] = true
					next = append(next, p)
				}
			}
		}
		todo = next
	}
	return false
}

// check runs the spot check through one logtest session: the first event
// starts it (so it loads the files as they are on disk now, also before
// a reload or restart) and gives the ruleset's warnings.
func (r *packRun) check(checks []packCheck, base int, before map[string]bool, limit int) bool {
	if limit > 0 && limit < len(checks) {
		checks = checks[:limit]
	}
	token := ""
	defer func() {
		if token != "" {
			_ = r.cl.CloseLogtest(r.ctx, token)
		}
	}()
	var failures, overrides []string
	parents := map[int][]int{}
	for i, ch := range checks {
		ev := ch.event()
		ev.Token = token
		out, err := r.cl.Logtest(r.ctx, ev)
		if err != nil {
			r.fail(PackStageLogtest, ch.name(), "NeoDesk could not run the event through logtest", err)
			return false
		}
		token = out.Token
		if i == 0 || len(out.Warnings) > 0 {
			// A session that ended starts again and loads the ruleset anew
			if out.Errors {
				r.add(PackStage{ID: PackStageWarnings, State: StateFailed, Warnings: out.Warnings,
					Message: "Wazuh's ruleset doesn't load with the change. The reason is in the manager's log (/var/ossec/logs/ossec.log)."})
				return false
			}
			if added := newWarnings(before, out.Warnings); len(added) > 0 {
				r.add(PackStage{ID: PackStageWarnings, State: StateFailed, Warnings: added,
					Message: "With the change Wazuh drops or skips rules it didn't before: " + warningSentences(added)})
				return false
			}
			if i == 0 {
				r.add(PackStage{ID: PackStageWarnings, State: StateOK, Message: "No new warning that Wazuh drops or skips a rule."})
			}
		}
		problem, site := judge(ch, out, base)
		if problem == "" && site != 0 {
			want := base + ch.v.Offset
			if r.descends(site, want, base, parents) {
				overrides = append(overrides, fmt.Sprintf("%s: site rule %d on %d", ch.name(), site, want))
			} else {
				problem = fmt.Sprintf("want rule %d; Wazuh answered rule %d, a rule of the site that doesn't hang on it", want, site)
			}
		}
		if problem != "" {
			failures = append(failures, ch.name())
			if len(failures) <= maxListedFailures {
				r.add(PackStage{ID: PackStageLogtest, Subject: ch.name(), State: StateFailed, Message: problem + "."})
			}
		}
	}
	if len(failures) > maxListedFailures {
		r.add(PackStage{ID: PackStageLogtest, State: StateFailed, Message: fmt.Sprintf("And %d more checks failed.", len(failures)-maxListedFailures)})
	}
	if len(failures) > 0 {
		return false
	}
	st := PackStage{ID: PackStageLogtest, State: StateOK, Message: fmt.Sprintf("%d checks raised the rules the pack expects.", len(checks))}
	if len(overrides) > 0 {
		st.State = StateWarning
		st.Message = fmt.Sprintf("%d checks raised the rules the pack expects; in %d a rule of the site that hangs on the pack's answered instead (%s).",
			len(checks), len(overrides), strings.Join(overrides, "; "))
	}
	r.add(st)
	return true
}

// readBack reads each written file again and compares its hash.
func (r *packRun) readBack(targets []*packTarget) bool {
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
		case !found || sum(data) != sum(t.next):
			r.add(PackStage{ID: PackStageReadBack, Subject: t.name, State: StateFailed, Message: "The manager doesn't have the bytes NeoDesk sent."})
			return false
		}
	}
	if n > 0 {
		r.add(PackStage{ID: PackStageReadBack, State: StateOK, Message: fmt.Sprintf("The manager has the %d files as NeoDesk sent them.", n)})
	}
	return true
}

// load has the manager run the files on disk: a reload of analysisd on
// Wazuh 4.13 and later, judged by the warnings it gives; before that the
// change waits for a confirmed restart (restart is then true).
func (r *packRun) load(before map[string]bool) (ok, restart bool) {
	if !r.cl.CanReload(r.info.Version) {
		return true, true
	}
	rl, err := r.cl.Reload(r.ctx, r.cluster)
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
		msg = "Reload requested on the cluster: the master reloaded; workers reload when the request reaches them."
	}
	r.add(PackStage{ID: PackStageLoad, State: StateOK, Message: msg})
	return true, false
}

// waitForRestart keeps the change as one that waits for a confirmed
// restart: the files are on the manager and checked.
func (r *packRun) waitForRestart(result string) *PackRun {
	j := r.c.Pack.Journal
	j.Restart = &RestartState{}
	r.run.RestartNeeded, r.run.RestartID = true, j.ID
	what := "the new files"
	if j.Op == OpUninstall {
		what = "the ruleset without the pack"
	}
	r.add(PackStage{ID: PackStageLoad, State: StateWaiting, Message: fmt.Sprintf(
		"Wazuh %s loads %s only when the manager restarts. Confirm the restart with restart id %s; until then the manager runs the files of before.",
		r.info.Version, what, j.ID)})
	r.fillRun(result)
	last := *r.run
	r.c.Pack.Last, r.c.Pack.Running = &last, nil
	if err := r.save(); err != nil {
		j.Restart = nil
		r.run.RestartNeeded, r.run.RestartID = false, ""
		r.fail(PackStageRecord, "", "NeoDesk could not save the change that waits for a restart", err)
		r.run.Error = "NeoDesk could not save its record, so it undoes the change."
		r.rollback(false)
		return r.finish(PackFailed)
	}
	r.s.metrics.packRun(r.c.ID, r.run.Operation, result, false, false)
	return r.run
}

// commit records what the manager runs now, the run's end and the end of
// the journal in one save. When that save fails, the state of before is
// restored in memory and the change is undone.
func (r *packRun) commit(target *InstalledPack, result string) *PackRun {
	before := r.c.Pack
	if target != nil {
		t := *target
		t.InstalledMS, t.InstalledBy = r.s.o.Now().UnixMilli(), r.run.By
		r.c.Pack.Installed = &t
	} else {
		r.c.Pack.Installed = nil
	}
	r.c.Pack.Journal = nil
	r.add(PackStage{ID: PackStageRecord, State: StateOK, Message: "NeoDesk saved what the manager runs."})
	r.fillRun(result)
	last := *r.run
	r.c.Pack.Last, r.c.Pack.Running = &last, nil
	err := r.save()
	if r.s.failCommit {
		err = errors.New("the save failed (test)")
	}
	if err != nil {
		r.c.Pack = before
		r.run.Stages[len(r.run.Stages)-1] = PackStage{ID: PackStageRecord, State: StateFailed,
			Message: "NeoDesk could not save what the manager runs, so it undoes the change: " + err.Error() + "."}
		r.run.Error = "NeoDesk could not save its record, so it undid the change."
		r.rollback(r.cl.CanReload(r.info.Version))
		return r.finish(PackFailed)
	}
	r.s.metrics.packRun(r.c.ID, r.run.Operation, result, false, false)
	return r.run
}

// ---- install

// InstallPack installs the content pack this server ships on the
// connection's Wazuh at the connection's rule id base, or updates it.
// adopt names the SHA-256 of files under the pack's names that NeoDesk
// didn't write and may replace (a pack installed by hand, a site's
// copy). See the package doc for the stages. The error is for a run that
// could not start.
func (s *Service) InstallPack(ctx context.Context, id, by string, adopt []string) (*PackRun, error) {
	r, done, err := s.beginPack(ctx, id, OpInstall, by)
	if err != nil {
		return nil, err
	}
	defer done()
	return r.install(adopt), nil
}

// installTargets reads every file under the pack's names and decides
// what the install does with it.
func (r *packRun) installTargets(p *pack.Pack, adopt []string) ([]*packTarget, bool) {
	in := r.c.Pack.Installed
	byName := map[string]*packTarget{}
	var targets []*packTarget
	for _, f := range p.Files {
		if f.Dir == "" {
			continue
		}
		kind, ok := fileKindOfDir(f.Dir)
		if !ok {
			r.add(PackStage{ID: PackStageRead, Subject: f.Name, State: StateFailed,
				Message: "The pack has a file for " + f.Dir + ", which this NeoDesk can't install."})
			r.run.Error = "The pack has a file this NeoDesk can't install."
			return nil, false
		}
		t := &packTarget{name: f.Name, kind: kind, next: f.Data}
		if kind == FileRules {
			t.needs = neededLists(f.Data)
		}
		byName[f.Name] = t
		targets = append(targets, t)
	}
	// Files of an older pack that NeoDesk wrote
	if in != nil {
		for _, f := range in.Files {
			if byName[f.Name] == nil {
				t := &packTarget{name: f.Name, kind: f.Kind}
				byName[f.Name] = t
				targets = append(targets, t)
			}
		}
	}
	ok := true
	for _, t := range targets {
		data, found, err := r.cl.ReadFile(r.ctx, t.kind, t.name)
		if err != nil {
			r.fail(PackStageRead, t.name, "NeoDesk could not read the file", err)
			r.run.Error = "NeoDesk could not read what the manager has under the pack's names."
			return nil, false
		}
		t.present, t.data = found, data
		if found {
			t.hash = sum(data)
		}
		rec := recordedHash(in, t.name)
		switch {
		case !found:
			t.owner = OwnerNone
		case rec != "" && t.hash == rec:
			t.owner = OwnerNeoDesk
		case t.next != nil && t.hash == sum(t.next):
			t.owner = OwnerPack
		default:
			t.owner = OwnerOther
		}
		switch {
		case t.next == nil && t.owner == OwnerNeoDesk:
			t.remove = true
			r.add(PackStage{ID: PackStageRead, Subject: t.name, State: StateOK, Message: "A file of the older pack that NeoDesk wrote; the new pack has none, so NeoDesk removes it."})
		case t.next == nil:
			r.add(PackStage{ID: PackStageRead, Subject: t.name, State: StateWarning, Message: "A file of the older pack that changed since NeoDesk wrote it, or is gone: left alone."})
		case t.kind == FileLists && found:
			// A list's contents are the site's: NeoDesk uploads a list only
			// where the manager has none
			t.next, t.keep = nil, t.owner == OwnerNeoDesk
			r.add(PackStage{ID: PackStageRead, Subject: t.name, State: StateOK, Message: "The manager has a list of this name; NeoDesk doesn't change a list's contents."})
		case !found:
			r.add(PackStage{ID: PackStageRead, Subject: t.name, State: StateOK, Message: "Not on the manager."})
		case t.owner == OwnerNeoDesk && t.hash == sum(t.next):
			t.next, t.keep = nil, true
			r.add(PackStage{ID: PackStageRead, Subject: t.name, State: StateOK, Message: "The file NeoDesk wrote, unchanged in the new pack."})
		case t.owner == OwnerPack:
			t.next, t.keep = nil, true
			r.add(PackStage{ID: PackStageRead, Subject: t.name, State: StateOK, Message: "The manager has this file of the pack already."})
		case t.owner == OwnerNeoDesk:
			r.add(PackStage{ID: PackStageRead, Subject: t.name, State: StateOK, Message: "The file NeoDesk wrote; it is replaced."})
		case slices.Contains(adopt, t.hash):
			t.adopted = true
			r.add(PackStage{ID: PackStageRead, Subject: t.name, State: StateOK, Message: fmt.Sprintf("A file NeoDesk didn't write (sha256 %s); the install named its hash, so NeoDesk takes it over and replaces it.", t.hash)})
		default:
			ok = false
			r.add(PackStage{ID: PackStageRead, Subject: t.name, State: StateFailed, Message: fmt.Sprintf(
				"The manager has a file of this name that NeoDesk didn't write (sha256 %s): NeoDesk doesn't replace it. "+
					"Move it away on the manager, or install again naming its hash to have NeoDesk take it over.", t.hash)})
		}
	}
	if !ok {
		r.run.Error = "The manager has files under the pack's names that NeoDesk didn't write."
		return nil, false
	}
	return targets, true
}

// declared checks which of the lists the pack's rules use the manager
// declares. A rule file that uses an undeclared list is left out (an
// existing one stays as it is, never removed); the stage names the lines
// the admin adds. It answers the files left out.
func (r *packRun) declared(targets []*packTarget) ([]string, bool) {
	var need []string
	for _, t := range targets {
		for _, n := range t.needs {
			if !slices.Contains(need, n) {
				need = append(need, n)
			}
		}
	}
	if len(need) == 0 {
		return nil, true
	}
	sort.Strings(need)
	byNode, err := r.cl.DeclaredLists(r.ctx, r.cluster)
	if err != nil {
		r.fail(PackStageDeclare, "", "NeoDesk could not read which lists the manager declares", err)
		r.run.Error = "NeoDesk could not read which lists the manager declares."
		return nil, false
	}
	missing := map[string]bool{}
	var where []string
	for node, lists := range byNode {
		for _, n := range need {
			if !slices.Contains(lists, n) {
				missing[n] = true
				if node != "" && !slices.Contains(where, node) {
					where = append(where, node)
				}
			}
		}
	}
	if len(missing) == 0 {
		r.add(PackStage{ID: PackStageDeclare, State: StateOK, Message: fmt.Sprintf("The manager declares the %d lists the pack's rules use.", len(need))})
		return nil, true
	}
	var left []string
	for _, t := range targets {
		for _, n := range t.needs {
			if missing[n] && t.next != nil {
				t.next = nil
				t.keep = t.owner == OwnerNeoDesk
				left = append(left, t.name)
				break
			}
		}
	}
	var lines []string
	for _, n := range need {
		if missing[n] {
			lines = append(lines, "<list>etc/lists/"+n+"</list>")
		}
	}
	sort.Strings(where)
	place := "the <ruleset> section of the manager's /var/ossec/etc/ossec.conf"
	if r.cluster {
		place = "the <ruleset> section of ossec.conf on every node of the cluster (missing on " + strings.Join(where, ", ") + ")"
	}
	msg := fmt.Sprintf("Wazuh loads a list only when its configuration declares it. Add %s to %s, then reload or restart the manager and install again: that install completes the pack.",
		strings.Join(lines, " "), place)
	if len(left) > 0 {
		msg = "Left out for now: " + strings.Join(left, ", ") + ". " + msg
	}
	r.add(PackStage{ID: PackStageDeclare, State: StateWaiting, Message: msg})
	return left, true
}

func (r *packRun) install(adopt []string) *PackRun {
	if !r.readInfo() {
		return r.finish(PackFailed)
	}
	if !r.recover() {
		return r.stopped()
	}
	v := r.info.Version
	minV, _ := ParseVersion(pack.MinWazuh)
	below, _ := ParseVersion(pack.BelowWazuh)
	switch {
	case !v.AtLeast(minV):
		r.add(PackStage{ID: PackStageVersion, State: StateFailed, Message: fmt.Sprintf("Wazuh %s is older than the pack needs (%s).", v, pack.MinWazuh)})
		return r.refuse(fmt.Sprintf("Wazuh %s is older than the pack needs (%s).", v, pack.MinWazuh))
	case v.AtLeast(below):
		r.add(PackStage{ID: PackStageVersion, State: StateFailed, Message: fmt.Sprintf("Wazuh %s has no XML rules; this pack is for Wazuh 4.x.", v)})
		return r.refuse(fmt.Sprintf("Wazuh %s has no XML rules; this pack is for Wazuh 4.x.", v))
	}
	base := r.c.PackBase
	if in := r.c.Pack.Installed; in != nil && in.Base != base {
		r.add(PackStage{ID: PackStageVersion, State: StateFailed, Message: fmt.Sprintf(
			"The installed pack's rule ids start at %d, the connection's at %d: remove the installed pack first, or set the connection's rule id base to %d.", in.Base, base, in.Base)})
		return r.refuse("The installed pack has another rule id base.")
	}
	p, err := r.s.packOf(base)
	if err != nil {
		r.fail(PackStageVersion, "", "The pack doesn't build", err)
		return r.refuse("The pack doesn't build.")
	}
	r.run.Version, r.run.Base = p.Version, p.Base
	checks, err := spotChecks(p)
	if err != nil {
		r.fail(PackStageVersion, "", "The pack's checks can't be read", err)
		return r.refuse("The pack's checks can't be read.")
	}
	how := "reloads changed rules without a restart"
	if !r.cl.CanReload(v) {
		how = "loads changed rules only when the manager restarts"
	}
	r.add(PackStage{ID: PackStageVersion, State: StateOK, Message: fmt.Sprintf("Wazuh %s takes pack version %d; it %s.", v, p.Version, how)})

	targets, ok := r.installTargets(p, adopt)
	if !ok {
		return r.finish(PackRefused)
	}
	left, ok := r.declared(targets)
	if !ok {
		return r.finish(PackRefused)
	}
	sortTargets(targets, false)
	target := &InstalledPack{Version: p.Version, SHA256: p.SHA256, Base: p.Base, Partial: left}
	writes := false
	for _, t := range targets {
		switch {
		case t.next != nil:
			target.Files = append(target.Files, PackFile{Name: t.name, Kind: t.kind, SHA256: sum(t.next)})
			if t.adopted || t.owner == OwnerOther {
				target.TookOver++
			}
			writes = true
		case t.remove:
			writes = true
		case t.keep:
			target.Files = append(target.Files, PackFile{Name: t.name, Kind: t.kind, SHA256: t.hash})
			if t.owner == OwnerPack && recordedHash(r.c.Pack.Installed, t.name) != t.hash {
				target.TookOver++
			}
		}
	}
	result := PackInstalled
	if len(left) > 0 {
		result = PackPartial
	}

	before, ok := r.baseline(checks[0].event())
	if !ok {
		return r.finish(PackRefused)
	}
	if !writes {
		// The manager has every file the pack can have now: the check
		// confirms it before NeoDesk says so
		for _, t := range targets {
			if t.keep {
				r.add(PackStage{ID: PackStageUpload, Subject: t.name, State: StateSkipped, Message: "Unchanged."})
			}
		}
		if !r.check(checks, base, before, 0) {
			r.run.Error = "The pack on the manager doesn't raise the rules it should; the reason is in the stages above."
			return r.finish(PackFailed)
		}
		r.add(PackStage{ID: PackStageLoad, State: StateSkipped, Message: "Nothing changed, and a logtest session confirmed the files on the manager raise the pack's rules."})
		if result == PackInstalled {
			result = PackUnchanged
		}
		if in := r.c.Pack.Installed; in != nil && in.SHA256 == target.SHA256 && len(in.Partial) == len(target.Partial) {
			target.InstalledMS, target.InstalledBy = in.InstalledMS, in.InstalledBy
		}
		return r.commit(target, result)
	}

	if !r.startJournal(OpInstall, target) {
		return r.finish(PackRefused)
	}
	failed := func(msg string, reloaded bool) *PackRun {
		r.run.Error = msg
		r.rollback(reloaded)
		return r.finish(PackFailed)
	}
	r.at(PackStageUpload)
	for _, t := range targets {
		switch {
		case t.next != nil:
			if err := r.write(t, t.next); err != nil {
				r.failLog(PackStageUpload, t.name, "Wazuh refused the file", err)
				return failed("Wazuh refused a file of the pack.", false)
			}
			r.add(PackStage{ID: PackStageUpload, Subject: t.name, State: StateOK, Message: fmt.Sprintf("Uploaded (%d bytes).", len(t.next))})
		case t.keep:
			r.add(PackStage{ID: PackStageUpload, Subject: t.name, State: StateSkipped, Message: "Unchanged."})
		}
	}
	for i := len(targets) - 1; i >= 0; i-- {
		if t := targets[i]; t.remove {
			if err := r.write(t, nil); err != nil {
				r.fail(PackStageRemove, t.name, "NeoDesk could not remove the file of the older pack", err)
				return failed("NeoDesk could not remove a file of the older pack.", false)
			}
			r.add(PackStage{ID: PackStageRemove, Subject: t.name, State: StateOK, Message: "Removed: the new pack has no such file."})
		}
	}
	if r.s.crashAfter == PackStageUpload {
		return r.run
	}
	r.at(PackStageReadBack)
	if !r.readBack(targets) {
		return failed("The manager doesn't have the files as NeoDesk sent them.", false)
	}
	r.at(PackStageValidate)
	val, err := r.cl.Validate(r.ctx, r.cluster)
	if err != nil {
		r.fail(PackStageValidate, "", "NeoDesk could not check the configuration", err)
		return failed("NeoDesk could not check the configuration with the new files.", false)
	}
	if !val.OK {
		r.validationStages(PackStageValidate, val, "The configuration doesn't load with the new files")
		return failed("Wazuh's configuration doesn't load with the new files.", false)
	}
	r.add(PackStage{ID: PackStageValidate, State: StateOK, Message: "The configuration and the ruleset load with the new files."})
	if !r.check(checks, base, before, 0) {
		return failed("The new files don't raise the rules the pack expects.", false)
	}
	ok, restart := r.load(before)
	if !ok {
		return failed("The manager could not load the new files.", true)
	}
	if restart {
		return r.waitForRestart(PackRestartNeeded)
	}
	return r.commit(target, result)
}

// ---- uninstall

// UninstallPack removes the files this connection wrote to the manager
// and that are still the bytes it wrote; anything else is left and named.
// It refuses and puts the files back when Wazuh would drop a rule of the
// site that hangs on one of the pack's (new warnings 7617, 7619, 7616),
// or when the configuration doesn't load without them. Then it reloads,
// or on Wazuh before 4.13 waits for a confirmed restart.
func (s *Service) UninstallPack(ctx context.Context, id, by string) (*PackRun, error) {
	r, done, err := s.beginPack(ctx, id, OpUninstall, by)
	if err != nil {
		return nil, err
	}
	defer done()
	return r.uninstall(), nil
}

func (r *packRun) uninstall() *PackRun {
	if !r.readInfo() {
		return r.finish(PackFailed)
	}
	if !r.recover() {
		return r.stopped()
	}
	r.add(PackStage{ID: PackStageVersion, State: StateOK, Message: "Wazuh " + r.info.Version.String() + "."})
	in := r.c.Pack.Installed
	if in == nil || len(in.Files) == 0 {
		r.add(PackStage{ID: PackStageRemove, State: StateSkipped, Message: "NeoDesk wrote no file of the pack to this manager."})
		return r.commit(nil, PackRemoved)
	}
	var targets []*packTarget
	for _, f := range in.Files {
		t := &packTarget{name: f.Name, kind: f.Kind}
		data, found, err := r.cl.ReadFile(r.ctx, f.Kind, f.Name)
		if err != nil {
			r.fail(PackStageRead, f.Name, "NeoDesk could not read the file", err)
			r.run.Error = "NeoDesk could not read the pack's files."
			return r.finish(PackFailed)
		}
		t.present, t.data = found, data
		switch {
		case !found:
			r.add(PackStage{ID: PackStageRead, Subject: f.Name, State: StateOK, Message: "Not on the manager any more."})
		case sum(data) != f.SHA256:
			t.hash = sum(data)
			r.add(PackStage{ID: PackStageRead, Subject: f.Name, State: StateWarning, Message: fmt.Sprintf(
				"Changed since NeoDesk wrote it (now sha256 %s): NeoDesk leaves it on the manager.", shortHash(t.hash))})
		default:
			t.hash, t.remove = f.SHA256, true
			r.add(PackStage{ID: PackStageRead, Subject: f.Name, State: StateOK, Message: "As NeoDesk wrote it; it is removed."})
			targets = append(targets, t)
		}
	}
	// A list the manager's configuration declares stays: without its file
	// Wazuh warns (1103) on every load. It goes once the admin took the
	// line out, by a later removal.
	var remaining *InstalledPack
	var lists []*packTarget
	for _, t := range targets {
		if t.kind == FileLists {
			lists = append(lists, t)
		}
	}
	if len(lists) > 0 {
		byNode, err := r.cl.DeclaredLists(r.ctx, r.cluster)
		if err != nil {
			r.fail(PackStageDeclare, "", "NeoDesk could not read which lists the manager declares", err)
			r.run.Error = "NeoDesk could not read which lists the manager declares."
			return r.finish(PackFailed)
		}
		kept := map[string]bool{}
		for _, t := range lists {
			for _, declared := range byNode {
				if slices.Contains(declared, t.name) {
					kept[t.name] = true
				}
			}
		}
		if len(kept) > 0 {
			var left []*packTarget
			remaining = &InstalledPack{Version: in.Version, SHA256: in.SHA256, Base: in.Base}
			for _, t := range targets {
				if kept[t.name] {
					remaining.Files = append(remaining.Files, PackFile{Name: t.name, Kind: t.kind, SHA256: t.hash})
					r.add(PackStage{ID: PackStageDeclare, Subject: t.name, State: StateWarning, Message: "The manager's configuration declares this list, " +
						"and Wazuh warns on every load when a declared list is missing: NeoDesk leaves it. Take <list>etc/lists/" + t.name +
						"</list> out of the <ruleset> section, then remove the pack again to remove the list."})
					continue
				}
				left = append(left, t)
			}
			targets = left
		}
	}
	sortTargets(targets, true)
	if len(targets) == 0 {
		return r.commit(remaining, PackRemoved)
	}
	probe := LogtestEvent{Event: `{"integration":"neodesk","neodesk":{"schema":1}}`, Format: "json", Location: checkJSONLocation}
	before, ok := r.baseline(probe)
	if !ok {
		return r.finish(PackRefused)
	}
	if !r.startJournal(OpUninstall, remaining) {
		return r.finish(PackRefused)
	}
	failed := func(msg string, reloaded bool) *PackRun {
		r.run.Error = msg
		r.rollback(reloaded)
		return r.finish(PackFailed)
	}
	for _, t := range targets {
		if err := r.write(t, nil); err != nil {
			r.fail(PackStageRemove, t.name, "NeoDesk could not remove the file", err)
			return failed("NeoDesk could not remove a file of the pack.", false)
		}
		r.add(PackStage{ID: PackStageRemove, Subject: t.name, State: StateOK, Message: "Removed."})
	}
	val, err := r.cl.Validate(r.ctx, r.cluster)
	if err != nil {
		r.fail(PackStageValidate, "", "NeoDesk could not check the configuration", err)
		return failed("NeoDesk could not check the configuration without the pack.", false)
	}
	if !val.OK {
		r.validationStages(PackStageValidate, val, "The configuration doesn't load without the pack")
		return failed("Wazuh's configuration doesn't load without the pack: a rule or decoder of the site uses one of the pack's. Change it first.", false)
	}
	r.add(PackStage{ID: PackStageValidate, State: StateOK, Message: "The configuration and the ruleset load without the pack."})
	warnings, broken, err := r.session(probe)
	switch {
	case err != nil:
		r.fail(PackStageWarnings, "", "NeoDesk could not start a logtest session", err)
		return failed("NeoDesk could not read Wazuh's warnings without the pack.", false)
	case broken:
		r.add(PackStage{ID: PackStageWarnings, State: StateFailed, Warnings: warnings,
			Message: "Wazuh's ruleset doesn't load without the pack. The reason is in the manager's log (/var/ossec/logs/ossec.log)."})
		return failed("Wazuh's ruleset doesn't load without the pack.", false)
	}
	if added := newWarnings(before, warnings); len(added) > 0 {
		r.add(PackStage{ID: PackStageWarnings, State: StateFailed, Warnings: added,
			Message: "Without the pack Wazuh drops rules of the site that hang on the pack's: " + warningSentences(added)})
		return failed("Rules of the site hang on the pack's rules: change or remove them first.", false)
	}
	r.add(PackStage{ID: PackStageWarnings, State: StateOK, Message: "No rule of the site hangs on the pack's."})
	ok, restart := r.load(before)
	if !ok {
		return failed("The manager could not load the ruleset without the pack.", true)
	}
	if restart {
		return r.waitForRestart(PackRestartNeeded)
	}
	return r.commit(remaining, PackRemoved)
}

// ---- restart

// ErrNoRestart is a confirmation that names no change waiting for a
// restart, or another one than waits.
var ErrNoRestart = &InvalidError{Field: "restart_id", Message: "No change of the content pack waits for a restart under this restart id."}

// ErrNoConfirm is a confirmation of a restart without the word restart.
var ErrNoConfirm = &InvalidError{Field: "confirm", Message: "Confirm the restart of the Wazuh manager with confirm: restart."}

// ConfirmRestart restarts the manager (every node of a cluster) for the
// change that waits for it under restartID. The confirmation is used
// once: it is saved before Wazuh is asked. A change whose restart was
// asked for earlier with an unknown outcome is resolved instead, never
// restarted again with the same id.
func (s *Service) ConfirmRestart(ctx context.Context, id, restartID, by string) (*PackRun, error) {
	c, err := loadConnection(ctx, s.o.DB, id)
	if err != nil {
		return nil, err
	}
	j := c.Pack.Journal
	if j == nil || j.Restart == nil || restartID == "" || j.ID != restartID {
		return nil, ErrNoRestart
	}
	r, done, err := s.beginPack(ctx, id, OpRestart, by)
	if err != nil {
		return nil, err
	}
	defer done()
	return r.restart(restartID), nil
}

func (r *packRun) restart(restartID string) *PackRun {
	j := r.c.Pack.Journal
	if j == nil || j.Restart == nil || j.ID != restartID {
		return r.refuse(ErrNoRestart.Message)
	}
	if j.Target != nil {
		r.run.Version, r.run.Base = j.Target.Version, j.Target.Base
	}
	if !r.readInfo() {
		return r.finish(PackFailed)
	}
	if j.Restart.Requested {
		// Asked for earlier: find out what happened, never ask again
		r.resolve()
		if r.run.Result != "" {
			return r.run
		}
		return r.finish(PackFailed)
	}
	// The files are still those the change wrote, and the configuration
	// loads with them
	for _, m := range j.Mutations {
		data, found, err := r.cl.ReadFile(r.ctx, m.Kind, m.Name)
		if err != nil {
			r.fail(PackStageRead, m.Name, "NeoDesk could not read the file", err)
			r.run.Error = "NeoDesk could not read the files before the restart."
			return r.finish(PackFailed)
		}
		cur := ""
		if found {
			cur = sum(data)
		}
		if cur != m.After {
			r.add(PackStage{ID: PackStageRead, Subject: m.Name, State: StateFailed,
				Message: "The file changed since NeoDesk checked it: run the " + j.Op + " again."})
			return r.refuse("The files on the manager changed since NeoDesk checked them: run the " + j.Op + " again.")
		}
		r.add(PackStage{ID: PackStageRead, Subject: m.Name, State: StateOK, Message: "As NeoDesk checked it."})
	}
	val, err := r.cl.Validate(r.ctx, r.cluster)
	if err != nil || !val.OK {
		if err != nil {
			r.fail(PackStageValidate, "", "NeoDesk could not check the configuration", err)
		} else {
			r.validationStages(PackStageValidate, val, "The configuration doesn't load")
		}
		return r.refuse("Wazuh's configuration doesn't load now; NeoDesk doesn't restart the manager.")
	}
	r.add(PackStage{ID: PackStageValidate, State: StateOK, Message: "The configuration and the ruleset load."})
	started, err := r.cl.AnalysisdStarted(r.ctx)
	if err != nil {
		r.fail(PackStageRestart, "", "NeoDesk could not read when analysisd started, which tells afterwards whether the manager restarted", err)
		return r.refuse("NeoDesk can't tell a restart apart; it doesn't restart the manager.")
	}
	// The confirmation is used before Wazuh is asked
	j.Restart = &RestartState{Requested: true, RequestedMS: r.s.o.Now().UnixMilli(), AnalysisdStarted: started, RequestedBy: r.run.By}
	if err := r.save(); err != nil {
		j.Restart = &RestartState{}
		r.fail(PackStageRestart, "", "NeoDesk could not save the confirmation", err)
		return r.refuse("NeoDesk could not save the confirmation; it doesn't restart the manager.")
	}
	err = r.cl.Restart(r.ctx, r.cluster)
	if r.s.crashAfter == PackStageRestart {
		return r.run
	}
	if err != nil {
		var re *RequestError
		if errors.As(err, &re) && re.Status != 0 && re.Kind != KindRateLimited {
			// Wazuh answered no: nothing restarted, a new confirmation
			// is needed
			j.ID = r.run.ID
			j.Restart = &RestartState{}
			r.run.RestartNeeded, r.run.RestartID = true, j.ID
			r.failLog(PackStageRestart, "", "Wazuh refused the restart; confirm again with restart id "+j.ID, err)
			r.run.Error = "Wazuh refused the restart; the change still waits for one."
			return r.finish(PackFailed)
		}
		r.fail(PackStageRestart, "", "Wazuh's answer to the restart was lost; NeoDesk looks whether the manager restarts", err)
	} else {
		where := "The manager"
		if r.cluster {
			where = "Every node of the cluster"
		}
		r.add(PackStage{ID: PackStageRestart, State: StateOK, Message: where + " was asked to restart."})
	}
	// Wait for analysisd's new start
	tm := r.s.restartTiming
	waitStart := r.s.o.Now()
	sleep := func(d time.Duration) bool {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-t.C:
			return true
		case <-r.ctx.Done():
			return false
		}
	}
	if sleep(tm.first) {
		for r.s.o.Now().Sub(waitStart) < tm.wait {
			if now, err := r.cl.AnalysisdStarted(r.ctx); err == nil && now != started {
				break
			}
			if !sleep(tm.poll) {
				break
			}
		}
	}
	r.resolve()
	if r.run.Result != "" {
		return r.run
	}
	return r.finish(PackFailed)
}

// resolve finds out what a requested restart did and acts on it: the
// manager restarted (analysisd has a new start) and the checks pass:
// the change is recorded; restarted but the checks fail: the files are
// put back and the change of putting them back waits for a new
// confirmation; not restarted: the confirmation can be given again
// under a new id; the manager doesn't answer: the journal stays, with
// what to put back by hand. It reports whether the run may go on.
func (r *packRun) resolve() bool {
	j := r.c.Pack.Journal
	now, err := r.cl.AnalysisdStarted(r.ctx)
	if err != nil {
		r.fail(PackStageBack, "", "The manager doesn't answer after the restart asked for at "+
			time.UnixMilli(j.Restart.RequestedMS).UTC().Format(time.RFC3339), err)
		r.run.Error = "The manager doesn't answer. NeoDesk keeps the journal and finds out on the next run whether the manager restarted. " +
			"To undo the change by hand: " + manual(j) + "."
		r.finish(PackFailed)
		return false
	}
	if now == j.Restart.AnalysisdStarted {
		j.ID, j.Restart = r.run.ID, &RestartState{}
		r.run.RestartNeeded, r.run.RestartID = true, j.ID
		r.add(PackStage{ID: PackStageBack, State: StateWaiting, Message: "The manager did not restart. The change still waits: confirm the restart again with restart id " + j.ID + "."})
		r.run.Error = "The manager did not restart."
		r.finish(PackFailed)
		return false
	}
	r.add(PackStage{ID: PackStageBack, State: StateOK, Message: "The manager restarted (analysisd started " + now + ")."})
	if t := j.Target; t != nil && j.Op == OpInstall {
		p, err := r.s.packOf(t.Base)
		var checks []packCheck
		if err == nil && p.SHA256 == t.SHA256 {
			checks, err = spotChecks(p)
		}
		if err != nil || checks == nil || !r.check(checks, t.Base, map[string]bool{}, afterRestartChecks) {
			if err != nil || checks == nil {
				r.add(PackStage{ID: PackStageLogtest, State: StateFailed, Message: "NeoDesk can't check this pack after the restart: it isn't the pack this server ships."})
			}
			// Put the files back; loading them needs another restart, with
			// a new confirmation
			back := &Journal{ID: r.run.ID, Op: j.Op, Target: j.Previous, Previous: t, Mutations: []Mutation{}, StartedMS: r.start.UnixMilli(), By: r.run.By}
			r.c.Pack.Installed = t
			r.c.Pack.Journal = back
			if err := r.save(); err != nil {
				r.fail(PackStageRollback, "", "NeoDesk could not save the journal of putting the files back", err)
			}
			ctx, cancel := context.WithTimeout(r.parent, tailBudget)
			ok, _ := r.undo(ctx, j, PackStageRollback, back)
			cancel()
			if !ok {
				r.run.RollbackFailed = true
				r.run.Error = "After the restart the pack's rules don't answer, and NeoDesk could not put all files back; it keeps the journal."
				r.finish(PackFailed)
				return false
			}
			back.Restart = &RestartState{}
			r.run.RolledBack, r.run.RestartNeeded, r.run.RestartID = true, true, back.ID
			r.add(PackStage{ID: PackStageLoad, State: StateWaiting, Message: "The files of before are back on the manager; it loads them after a restart: confirm it with restart id " + back.ID + "."})
			r.run.Error = "After the restart the pack's rules don't answer; the files of before are back and wait for a restart."
			r.finish(PackFailed)
			return false
		}
	}
	result := PackInstalled
	if j.Op == OpUninstall {
		result = PackRemoved
	} else if j.Target != nil && len(j.Target.Partial) > 0 {
		result = PackPartial
	}
	if r.run.Operation == OpRestart {
		r.commit(j.Target, result)
		return false
	}
	// Another run found the restart done: record it and go on
	t := j.Target
	r.c.Pack.Installed, r.c.Pack.Journal = t, nil
	if err := r.save(); err != nil {
		r.fail(PackStageRecord, "", "NeoDesk could not save that the restart loaded the change", err)
		r.finish(PackFailed)
		return false
	}
	return true
}

// ---- status

// PackStatus is the content pack of a connection: what this server
// ships, what the connection's Wazuh runs, and what runs, waits or broke
// off.
type PackStatus struct {
	Shipped ShippedPack `json:"shipped"`
	// Base is the connection's rule id base, which an install uses.
	Base      int            `json:"base_rule_id"`
	Installed *InstalledView `json:"installed"`
	// UpdateAvailable: the shipped pack is newer than the installed one.
	UpdateAvailable bool `json:"update_available"`
	// Running is the install, removal or restart that works now, with its
	// stage; null when none does (a setup is not shown here).
	Running *RunningView `json:"running"`
	// RestartPending is a change that waits for a confirmed restart;
	// RestartRequested one whose restart was asked for and whose outcome
	// the next run finds out.
	RestartPending   *ChangeView `json:"restart_pending"`
	RestartRequested *ChangeView `json:"restart_requested"`
	// Interrupted is a change that stopped half way: the next install or
	// removal undoes it first.
	Interrupted *ChangeView `json:"interrupted"`
	// Reload says how the connection's Wazuh loads changed rules, by the
	// version its last test found: reload, restart, or unknown.
	Reload  string   `json:"reload"`
	LastRun *PackRun `json:"last_run"`
	// ManagerFiles are the files under the pack's names on the manager,
	// read when the status is asked for with live; null otherwise.
	ManagerFiles []ManagerFile `json:"manager_files"`
}

// ShippedPack is the pack this server ships.
type ShippedPack struct {
	Version    int      `json:"version"`
	SHA256     string   `json:"sha256"`
	MinWazuh   string   `json:"min_wazuh_version"`
	BelowWazuh string   `json:"below_wazuh_version"`
	Files      []string `json:"files"`
	Vectors    int      `json:"vector_count"`
	// Checks is how many events an install sends through logtest.
	Checks int `json:"check_count"`
}

// InstalledView is the installed pack as the routes answer it.
type InstalledView struct {
	Version     int             `json:"version"`
	SHA256      string          `json:"sha256"`
	Base        int             `json:"base_rule_id"`
	Files       []PackFile      `json:"files"`
	Partial     []string        `json:"partial"`
	InstalledAt httpx.MilliTime `json:"installed_at"`
	InstalledBy string          `json:"installed_by"`
	TookOver    int             `json:"took_over_count"`
}

// RunningView is the run that works now.
type RunningView struct {
	ID        string          `json:"id"`
	Operation string          `json:"operation"`
	Stage     string          `json:"stage"`
	StartedAt httpx.MilliTime `json:"started_at"`
	By        string          `json:"by"`
}

// ChangeView is a change that waits or stopped, as the routes answer it.
type ChangeView struct {
	RestartID string          `json:"restart_id"`
	Operation string          `json:"operation"`
	Version   int             `json:"version"`
	Files     []string        `json:"files"`
	StartedAt httpx.MilliTime `json:"started_at"`
	By        string          `json:"by"`
}

// ManagerFile is a file under one of the pack's names on the manager.
type ManagerFile struct {
	Name  string   `json:"name"`
	Kind  FileKind `json:"kind"`
	Owner string   `json:"owner"`
	// SHA256 is the file's hash, for an install that adopts it; "" when
	// there is no file.
	SHA256 string `json:"sha256"`
}

func changeView(j *Journal) *ChangeView {
	v := &ChangeView{RestartID: j.ID, Operation: j.Op, StartedAt: httpx.MilliTime(j.StartedMS), By: j.By, Files: []string{}}
	if j.Target != nil {
		v.Version = j.Target.Version
	}
	for _, m := range j.Mutations {
		v.Files = append(v.Files, m.Name)
	}
	return v
}

// PackStatus reads a connection's pack state. With live it also reads the
// files under the pack's names from Wazuh (one request each) and says
// whose they are, with their hashes for an install that adopts them.
func (s *Service) PackStatus(ctx context.Context, id string, live bool) (*PackStatus, error) {
	c, err := loadConnection(ctx, s.o.DB, id)
	if err != nil {
		return nil, err
	}
	if s.orgMissing(ctx, c) {
		return nil, errOrgGone
	}
	p, err := s.packOf(c.PackBase)
	if err != nil {
		return nil, err
	}
	checks, err := spotChecks(p)
	if err != nil {
		return nil, err
	}
	claimed := c.ClaimToken != "" && c.ClaimUntilMS > s.o.Now().UnixMilli()
	st := &PackStatus{Base: c.PackBase, Reload: "unknown", LastRun: c.Pack.Last,
		Shipped: ShippedPack{Version: p.Version, SHA256: p.SHA256, MinWazuh: pack.MinWazuh, BelowWazuh: pack.BelowWazuh,
			Files: []string{}, Checks: len(checks)}}
	if run := c.Pack.Running; run != nil && claimed {
		st.Running = &RunningView{ID: run.ID, Operation: run.Op, Stage: run.Stage, StartedAt: httpx.MilliTime(run.StartedMS), By: run.By}
	}
	if j := c.Pack.Journal; j != nil {
		switch {
		case j.Restart != nil && j.Restart.Requested:
			st.RestartRequested = changeView(j)
		case j.Restart != nil:
			st.RestartPending = changeView(j)
		case st.Running == nil:
			st.Interrupted = changeView(j)
		}
	}
	for _, f := range p.Files {
		if f.Dir != "" {
			st.Shipped.Files = append(st.Shipped.Files, f.Name)
		}
		if f.Kind == pack.Vectors {
			st.Shipped.Vectors = bytes.Count(f.Data, []byte("\n"))
		}
	}
	if v, ok := ParseVersion(c.Version); ok {
		st.Reload = "restart"
		if newestClient().CanReload(v) {
			st.Reload = "reload"
		}
	}
	if in := c.Pack.Installed; in != nil {
		st.Installed = &InstalledView{Version: in.Version, SHA256: in.SHA256, Base: in.Base, Files: in.Files, Partial: in.Partial,
			InstalledAt: httpx.MilliTime(in.InstalledMS), InstalledBy: in.InstalledBy, TookOver: in.TookOver}
		if st.Installed.Partial == nil {
			st.Installed.Partial = []string{}
		}
		st.UpdateAvailable = in.Version < p.Version
	}
	if live {
		cl, err := s.client(c, s.tokens)
		if err != nil {
			return nil, err
		}
		st.ManagerFiles = []ManagerFile{}
		for _, f := range p.Files {
			kind, ok := fileKindOfDir(f.Dir)
			if !ok {
				continue
			}
			data, found, err := cl.ReadFile(ctx, kind, f.Name)
			if err != nil {
				return nil, err
			}
			mf := ManagerFile{Name: f.Name, Kind: kind, Owner: OwnerNone}
			if found {
				mf.SHA256 = sum(data)
				switch {
				case mf.SHA256 == recordedHash(c.Pack.Installed, f.Name):
					mf.Owner = OwnerNeoDesk
				case mf.SHA256 == sum(f.Data):
					mf.Owner = OwnerPack
				default:
					mf.Owner = OwnerOther
				}
			}
			st.ManagerFiles = append(st.ManagerFiles, mf)
		}
	}
	return st, nil
}
