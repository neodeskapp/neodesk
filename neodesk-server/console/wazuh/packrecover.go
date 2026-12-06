package wazuh

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
)

// A run saves one snapshot before its first write to the manager: each
// rule or decoder file it replaces or removes, with its earlier text or
// as absent. Putting it back is by name and idempotent (a file already
// as it was is left), so a run that stopped anywhere goes forward to the
// same target: the files of before. Lists are never in it: NeoDesk never
// changes or removes a list, also not to undo a run.

const snapshotField = "pack_snapshot"

func (s *Service) sealSnapshot(c *Connection, snap []snapFile) (string, error) {
	raw, err := json.Marshal(snap)
	if err != nil {
		return "", err
	}
	return s.seal(c, snapshotField, string(raw))
}

func (s *Service) openSnapshot(c *Connection) ([]snapFile, error) {
	if c.PackSnapshot == "" {
		return nil, nil
	}
	raw, err := s.open(c, snapshotField, c.PackSnapshot)
	if err != nil {
		return nil, err
	}
	snap := []snapFile{}
	if err := json.Unmarshal([]byte(raw), &snap); err != nil {
		return nil, err
	}
	return snap, nil
}

// byHand is what a person does on the manager for a file NeoDesk could
// not put back.
func byHand(f snapFile) string {
	what := "rule"
	if f.Kind == FileDecoders {
		what = "decoder"
	}
	if f.Present {
		return "put back " + what + " file " + f.Name + " as it was before the run (NeoDesk does it itself once the manager takes it)"
	}
	return "remove " + what + " file " + f.Name + " (it wasn't there before the run)"
}

// restore puts the snapshot's files back, then checks the configuration,
// and reloads analysisd when the run asked it to load the new files (the
// recovery job always does, from Wazuh 4.13 on). It reports whether all
// is as before; ToRestore names what isn't.
func (r *packRun) restore() bool {
	if r.lost.Load() {
		return false
	}
	ctx, cancel := context.WithTimeout(r.parent, tailBudget)
	defer cancel()
	r.at(PackStageRestore)
	r.rec.ToRestore = []string{}
	for i, f := range r.snap {
		if i == 1 {
			r.crash(crashRestore)
		}
		data, found, err := r.cl.ReadFile(ctx, f.Kind, f.Name)
		if err == nil {
			switch {
			case f.Present && found && text(data) == f.Text, !f.Present && !found:
				r.add(PackStage{ID: PackStageRestore, Subject: f.Name, State: StateOK, Message: "As it was before."})
				continue
			case f.Present:
				err = r.cl.PutFile(ctx, f.Kind, f.Name, []byte(f.Text), found)
			default:
				_, err = r.cl.DeleteFile(ctx, f.Kind, f.Name)
			}
		}
		if err != nil {
			r.fail(PackStageRestore, f.Name, "NeoDesk could not put the file back", err)
			r.rec.ToRestore = append(r.rec.ToRestore, byHand(f))
			continue
		}
		msg := "Put back as it was."
		if !f.Present {
			msg = "Removed: it wasn't there before."
		}
		r.add(PackStage{ID: PackStageRestore, Subject: f.Name, State: StateOK, Message: msg})
	}
	if len(r.rec.ToRestore) > 0 {
		if r.reloaded {
			r.rec.ToRestore = append(r.rec.ToRestore, "then reload analysisd or restart the manager: it may run the files NeoDesk wrote")
		}
		return false
	}
	if v, err := r.cl.Validate(ctx, r.cluster); err == nil && !v.OK {
		r.validationStages(PackStageRestore, v, "The files of before are back, but the configuration doesn't load with them")
	}
	if r.reloaded && r.cl.CanReload(r.info.Version) {
		if _, err := r.cl.Reload(ctx, r.cluster); err != nil {
			r.failLog(PackStageRestore, "", "The files of before are back, but analysisd could not reload them", err)
			r.rec.ToRestore = append(r.rec.ToRestore, "reload analysisd or restart the manager: it may run the files NeoDesk wrote, which are gone from disk")
			return false
		}
		r.add(PackStage{ID: PackStageRestore, State: StateOK, Message: "analysisd reloaded the files of before."})
	}
	return true
}

// RunPackRecovery ends, every minute, the runs that stopped half way.
func (s *Service) RunPackRecovery(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		s.RecoverPackRuns(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// RecoverPackRuns ends the runs that stopped half way: a run whose record
// still says running while no run holds the lease (NeoDesk stopped, or
// the run lost its lease), or that left its snapshot because files could
// not be put back. For each it takes the lease, puts the snapshot back,
// checks the configuration, reloads on Wazuh 4.13 and later, writes the
// terminal state and the audit entry, and drops the snapshot. When the
// files can't be put back the snapshot stays, the run's record says what
// to do by hand, and the next minute tries again.
func (s *Service) RecoverPackRuns(ctx context.Context) {
	all, err := listConnections(ctx, s.o.DB)
	if err != nil {
		return
	}
	for _, c := range all {
		if packInWork(c) {
			s.recoverRun(ctx, c.ID)
		}
	}
}

// packInWork: a run works on the connection, stopped half way, or left
// files to put back.
func packInWork(c *Connection) bool {
	return c.PackSnapshot != "" || (c.PackRun != nil && c.PackRun.State == RunRunning)
}

func (s *Service) recoverRun(ctx context.Context, id string) {
	token, err := newToken()
	if err != nil {
		return
	}
	if ok, err := acquirePackLease(ctx, s.o.DB, token, id, leaseTTL); err != nil || !ok {
		return
	}
	parent := context.WithoutCancel(ctx)
	var r *packRun
	claimed := false
	defer func() {
		if r != nil && r.crashed {
			return
		}
		tail, end := context.WithTimeout(parent, 30*time.Second)
		defer end()
		if claimed {
			releaseSetup(tail, s.o.DB, id, token)
		}
		releasePackLease(tail, s.o.DB, token)
	}()
	c, err := loadConnection(ctx, s.o.DB, id)
	if err != nil || !packInWork(c) {
		return
	}
	old := ""
	if c.PackRun != nil {
		old = c.PackRun.Lease
	}
	// The stopped run's claim is taken over; a setup's is waited for
	if takeClaim(ctx, s.o.DB, id, token, old, packClaim) != nil {
		return
	}
	claimed = true
	if c, err = loadConnection(ctx, s.o.DB, id); err != nil || !packInWork(c) {
		return
	}
	cl, err := s.privateClient(c)
	if err != nil {
		return
	}
	rec := c.PackRun
	if rec == nil {
		rec = &runRecord{PackRun: PackRun{ID: "unknown", Operation: OpInstall}}
	}
	// One attempt's stages: those of an earlier attempt go
	for i, st := range rec.Stages {
		if st.ID == PackStageRecover {
			rec.Stages = rec.Stages[:i]
			break
		}
	}
	if rec.Stages == nil {
		rec.Stages = []PackStage{}
	}
	rec.Lease, rec.State, rec.Recovered = token, RunRunning, true
	work, cancel := context.WithTimeout(parent, packDeadline)
	r = &packRun{s: s, c: c, cl: cl, rec: rec, parent: parent, ctx: work, cancel: cancel, start: s.o.Now()}
	stop := r.keepLease()
	defer func() {
		stop()
		cancel()
	}()
	r.add(PackStage{ID: PackStageRecover, State: StateOK, Message: "The run stopped half way (NeoDesk stopped, or the run lost its lease): NeoDesk puts back the files of before."})
	audited := rec.AuditWritten
	if r.snap, err = s.openSnapshot(c); err != nil {
		r.fail(PackStageRecover, "", "NeoDesk can't open the files of before it kept", err)
		r.rec.Error = "NeoDesk can't open the files of before it kept."
		r.fill(PackFailed)
		r.progress()
		return
	}
	if r.snap == nil {
		// Nothing was written: the record only ends
		r.rec.Error = "The run stopped before it wrote anything to the manager."
		r.finish(PackFailed, c.Pack)
		return
	}
	if !r.readInfo() {
		r.rec.ToRestore = []string{}
		for _, f := range r.snap {
			r.rec.ToRestore = append(r.rec.ToRestore, byHand(f))
		}
		r.fill(PackFailed)
		r.keepSnapshot()
		if !audited {
			r.audit()
		}
		return
	}
	// The run may have asked for the reload before it stopped
	r.reloaded = true
	r.rec.RestartNeeded, r.rec.RestartCommand = false, ""
	if !r.restore() {
		r.fill(PackFailed)
		r.keepSnapshot()
		if !audited {
			r.audit()
		}
		return
	}
	r.rec.Restored = true
	r.rec.Error = "The run stopped half way; the files of before are back."
	r.finish(PackFailed, c.Pack)
}

// takeClaim takes the connection's claim for d with token: a free one, or
// the one old holds (a run that stopped).
func takeClaim(ctx context.Context, db *store.DB, id, token, old string, d time.Duration) error {
	if old == "" {
		return claimSetup(ctx, db, id, token, d)
	}
	err := affected(db.Exec(ctx, `UPDATE wazuh_connections SET setup_claim_token = ?, setup_claim_until_ms = `+dbNow(db)+` + ?
		WHERE id = ? AND (`+unclaimed(db)+` OR setup_claim_token = ?)`, token, d.Milliseconds(), id, old))
	if errors.Is(err, ErrChanged) {
		return ErrBusy
	}
	return err
}
