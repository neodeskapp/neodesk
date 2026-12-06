package wazuh

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
)

// A device's report proves only an agent whose own data fits the device
// (W60, point 5 of the brief): registered by NeoDesk for it, or named
// <host>-<its id>. A device that names another device's agent, two
// devices that name the same agent, a report about an agent of another
// organization's connection and an old report link nothing.
func TestReportsProveOnlyAgentsThatFitTheDevice(t *testing.T) {
	eachWithOrganizations(t, func(t *testing.T, db *store.DB) {
		fl := newFleet(t, db)
		fl.device("100000001", "pc-01", "", "acme")
		fl.device("100000002", "pc-02", "", "acme")
		fl.device("100000003", "pc-03", "", "globex")
		c, _ := fl.connection(ScopeServer, "",
			active("010", "pc-01-100000001", ""), active("011", "pc-02-100000002", ""),
			active("012", "stranger", ""), active("014", "custom-name", ""))
		g, _ := fl.connection(ScopeOrganization, "globex", active("010", "pc-01-100000001", ""))
		fl.sync(c)
		fl.sync(g)
		fl.register(c, "014", "100000002")

		// Device 2 names device 1's agent, device 1 names its own: only
		// device 1 links it
		fl.report("100000002", "010")
		fl.next()
		fl.sync(c)
		if a := fl.agent(c, "010"); a.DeviceID != "" || a.ReportedDeviceID != "" {
			t.Errorf("another device's report linked agent 010: %+v", a)
		}
		fl.report("100000001", "010")
		fl.next()
		fl.sync(c)
		if a := fl.agent(c, "010"); a.DeviceID != "100000001" || a.LinkKind != LinkReported || a.ReportedDeviceID != "100000001" {
			t.Errorf("own report: %+v", a)
		}
		// Both report it: the one it fits keeps it
		fl.report("100000002", "010")
		fl.next()
		fl.sync(c)
		if a := fl.agent(c, "010"); a.DeviceID != "100000001" || a.ReportedDeviceID != "100000001" {
			t.Errorf("two devices report 010: %+v", a)
		}
		// An agent whose name fits nobody links to nobody by a report
		fl.report("100000002", "012")
		fl.next()
		fl.sync(c)
		if a := fl.agent(c, "012"); a.DeviceID != "" || a.ReportedDeviceID != "" {
			t.Errorf("a report linked an agent whose name fits no device: %+v", a)
		}
		// NeoDesk's registration fits whatever the name
		fl.report("100000002", "014")
		fl.next()
		fl.sync(c)
		if a := fl.agent(c, "014"); a.DeviceID != "100000002" || a.LinkKind != LinkReported {
			t.Errorf("registered and reported: %+v", a)
		}
		// Globex's connection has an agent 010 named for device 1, which is
		// Acme's: the connection doesn't see the device, nothing links
		fl.sync(g)
		if a := fl.agent(g, "010"); a.DeviceID != "" || a.ReportedDeviceID != "" {
			t.Errorf("another organization's connection took the report: %+v", a)
		}
		// A report older than ReportFresh counts no more
		fl.reportAt("100000001", "010", fl.now.Add(-ReportFresh-time.Minute))
		fl.next()
		fl.sync(c)
		if a := fl.agent(c, "010"); a.ReportedDeviceID != "" || a.LinkKind == LinkReported {
			t.Errorf("an old report still proves: %+v", a)
		}
	})
}

// fakeRollout is the fleet for InstallAgent.
type fakeRollout struct {
	mu       sync.Mutex
	capable  bool
	restrict string
	jobs     []json.RawMessage
	accounts []string
	next     int64
}

func (f *fakeRollout) Capable(string) bool       { return f.capable }
func (f *fakeRollout) Restriction(string) string { return f.restrict }
func (f *fakeRollout) Queue(account, orgID, deviceID, name string, job json.RawMessage) (int64, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.next++
	f.jobs = append(f.jobs, append(json.RawMessage(nil), job...))
	f.accounts = append(f.accounts, account)
	return f.next, 100 + f.next, nil
}

// The fake Wazuh's registration: names it holds, keys it hands out.
type fakeRegistry struct {
	mu        sync.Mutex
	registers []string
	keys      map[string]string
	groups    []string
}

var testKeys = map[int]string{1: strings.Repeat("a1", 32), 2: strings.Repeat("b2", 32), 3: strings.Repeat("c3", 32)}

func (f *fakeAgents) Info(ctx context.Context) (Info, error) {
	return Info{Version: Version{4, 14, 11}}, nil
}

func (f *fakeAgents) Supported(v Version) string { return "" }

func (f *fakeAgents) RegisterAgent(ctx context.Context, name string) (*Registration, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, a := range f.agents {
		if a.Name == name {
			return nil, ErrAgentNameTaken
		}
	}
	f.reg.registers = append(f.reg.registers, name)
	id := fmt.Sprintf("%03d", 100+len(f.reg.registers))
	key := testKeys[len(f.reg.registers)]
	if f.reg.keys == nil {
		f.reg.keys = map[string]string{}
	}
	f.reg.keys[id] = key
	a := Agent{ID: id, Name: name, Status: "never_connected", RegisterIP: "any", IP: "any", DateAdd: "2027-01-01T00:00:00+00:00"}
	f.agents = append(f.agents, a)
	line := base64.StdEncoding.EncodeToString([]byte(id + " " + name + " any " + key))
	return registrationOf(id, name, line)
}

func (f *fakeAgents) AgentKey(ctx context.Context, id, name string) (*Registration, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key, ok := f.reg.keys[id]
	if !ok {
		return nil, &RequestError{Target: TargetAPI, Kind: KindFailed, Status: 400, Code: 1701, Message: "no agent"}
	}
	return &Registration{ID: id, Name: name, Key: key}, nil
}

func (f *fakeAgents) AssignAgentGroup(ctx context.Context, id, group string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reg.groups = append(f.reg.groups, id+":"+group)
	return nil
}

func rolloutFleet(t *testing.T, db *store.DB) (*fleet, *Connection, *fakeAgents, *fakeRollout) {
	t.Helper()
	fl := newFleet(t, db)
	fl.device("100000001", "PC 01", "", "acme")
	fl.exec(`UPDATE peers SET os = 'Windows 11' WHERE id = '100000001'`)
	fl.device("100000002", "srv", "", "acme")
	fl.exec(`UPDATE peers SET os = 'Linux' WHERE id = '100000002'`)
	c, f := fl.connection(ScopeServer, "")
	fl.sync(c)
	ro := &fakeRollout{capable: true}
	fl.s.SetAgentFleet(ro)
	// The tests sync themselves
	fl.s.syncAfterAnswer = func(string) {}
	fl.s.fetchPackageFile = fakePackageFiles(nil)
	return fl, c, f, ro
}

// Installing registers the agent under <host>-<id>, links it as
// registered at once, keeps the key only sealed and only until the
// device's answer names the agent, and puts it into no task, view or
// audit entry.
func TestInstallAgentRegistersSealsAndForgetsTheKey(t *testing.T) {
	eachWithOrganizations(t, func(t *testing.T, db *store.DB) {
		fl, c, f, ro := rolloutFleet(t, db)
		ctx := t.Context()
		view, err := fl.s.InstallAgent(ctx, InstallRequest{ConnectionID: c.ID, DeviceID: "100000001", Account: "admin",
			PublicURL: "https://desk.example.com/"})
		if err != nil {
			t.Fatal(err)
		}
		key := testKeys[1]
		if len(f.reg.registers) != 1 || f.reg.registers[0] != "PC-01-100000001" {
			t.Fatalf("registered %q", f.reg.registers)
		}
		if view.State != AgentInstalling || view.AgentID != "101" || view.TaskID != 1 || view.RunID != 101 || view.RequestedBy != "admin" {
			t.Errorf("view %+v", view)
		}
		if a := fl.agent(c, "101"); a.RegisteredDeviceID != "100000001" || a.DeviceID != "100000001" || a.LinkKind != LinkRegistered {
			t.Errorf("the registration doesn't link at once: %+v", a)
		}
		var job agentJobJSON
		if err := json.Unmarshal(ro.jobs[0], &job); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(ro.jobs[0]), key) || strings.Contains(string(ro.jobs[0]), "enrolment") {
			t.Fatalf("the task holds the key: %s", ro.jobs[0])
		}
		if job.Manager.Address != "wazuh.example.org" || job.Manager.Port != 1514 || job.Manager.Version != "4.14.11" ||
			job.Labels["neodesk.device_id"] != "100000001" || job.Labels["neodesk.org"] != "acme" ||
			job.Labels["neodesk.url"] != "https://desk.example.com/devices?open=100000001" || len(job.Packages) != 1 || job.Packages[0].Format != "msi" {
			t.Errorf("job %+v", job)
		}
		var sealed string
		if err := fl.db.QueryRow(ctx, `SELECT key_sealed FROM wazuh_enrolments WHERE connection_id = ? AND device_id = ?`, c.ID, "100000001").Scan(&sealed); err != nil {
			t.Fatal(err)
		}
		if sealed == "" || strings.Contains(sealed, key) {
			t.Fatalf("the key is stored as %q", sealed)
		}
		got := fl.s.Enrolment(ctx, "100000001", ro.jobs[0])
		var e map[string]string
		_ = json.Unmarshal(got, &e)
		if e["key"] != key || e["agent_id"] != "101" || e["agent_name"] != "PC-01-100000001" {
			t.Fatalf("enrolment %s", got)
		}
		if fl.s.Enrolment(ctx, "100000002", ro.jobs[0]) != nil {
			t.Error("another device gets the enrolment")
		}
		// A second install while the first waits is refused
		if _, err := fl.s.InstallAgent(ctx, InstallRequest{ConnectionID: c.ID, DeviceID: "100000001"}); !errors.Is(err, ErrAgentJobBusy) {
			t.Errorf("second install: %v", err)
		}

		// The device starts: the key stays; its answer names the agent: the key goes
		fl.s.RunAnswered(ctx, "100000001", 101, "running", json.RawMessage(`{"run_id":101}`))
		if fl.s.Enrolment(ctx, "100000001", ro.jobs[0]) == nil {
			t.Fatal("the key went before the device confirmed")
		}
		fl.s.RunAnswered(ctx, "100000001", 101, "success", json.RawMessage(`{"run_id":101,"output":"connected",
			"changes":["installed","config","keys","service"],"wazuh_agent":{"agent_id":"101","version":"4.14.11","state":"connected"}}`))
		var n int
		_ = fl.db.QueryRow(ctx, `SELECT COUNT(*) FROM wazuh_enrolments`).Scan(&n)
		if n != 0 || fl.s.Enrolment(ctx, "100000001", ro.jobs[0]) != nil {
			t.Fatalf("%d enrolments left after the confirmation", n)
		}
		// Wazuh was last read before the device's answer: the answer stands
		states, err := fl.s.DeviceAgentStates(ctx, "100000001")
		if err != nil || len(states) != 1 || states[0].State != AgentConnected || states[0].Version != "4.14.11" {
			t.Errorf("states %+v %v", states, err)
		}
		// Read after it, Wazuh's pending is an agent that is connecting
		f.set(Agent{ID: "101", Name: "PC-01-100000001", Status: "pending", Version: "Wazuh v4.14.11", DateAdd: "2027-01-01T00:00:00+00:00"})
		fl.next()
		fl.sync(c)
		if states, _ = fl.s.DeviceAgentStates(ctx, "100000001"); len(states) != 1 || states[0].State != AgentConnected {
			t.Errorf("Wazuh says pending after the answer: %+v", states)
		}
		// and its disconnected counts, as does its active
		f.set(Agent{ID: "101", Name: "PC-01-100000001", Status: "disconnected", Version: "Wazuh v4.14.11", DateAdd: "2027-01-01T00:00:00+00:00"})
		fl.next()
		fl.sync(c)
		if states, _ = fl.s.DeviceAgentStates(ctx, "100000001"); len(states) != 1 || states[0].State != AgentDisconnected {
			t.Errorf("Wazuh says disconnected after the answer: %+v", states)
		}
		f.set(Agent{ID: "101", Name: "PC-01-100000001", Status: "active", Version: "Wazuh v4.14.11", DateAdd: "2027-01-01T00:00:00+00:00"})
		fl.next()
		fl.sync(c)
		if states, _ = fl.s.DeviceAgentStates(ctx, "100000001"); len(states) != 1 || states[0].State != AgentConnected {
			t.Errorf("after the sync: %+v", states)
		}
		for _, entry := range fl.audit {
			if strings.Contains(entry, key) {
				t.Fatalf("the key is in the audit entry %q", entry)
			}
		}
		if len(fl.audit) == 0 || !strings.HasPrefix(fl.audit[len(fl.audit)-1], "wazuh_agent_install_finished|") {
			t.Errorf("audit %q", fl.audit)
		}

		// A key nobody confirms goes after EnrolmentWait, and the install
		// says why
		if _, err := fl.s.InstallAgent(ctx, InstallRequest{ConnectionID: c.ID, DeviceID: "100000002"}); err != nil {
			t.Fatal(err)
		}
		fl.now = fl.now.Add(EnrolmentWait + 2*time.Hour)
		fl.s.expireEnrolments(ctx)
		_ = fl.db.QueryRow(ctx, `SELECT COUNT(*) FROM wazuh_enrolments`).Scan(&n)
		if n != 0 {
			t.Errorf("%d enrolments left after their time", n)
		}
		if states, _ := fl.s.DeviceAgentStates(ctx, "100000002"); len(states) != 1 || states[0].State != AgentFailed || states[0].Code != "not_picked_up" {
			t.Errorf("expired: %+v", states)
		}
	})
}

// Before anything is registered in Wazuh, InstallAgent refuses a device
// whose client can't take the task, one with an agent NeoDesk didn't
// install, one of an unsupported system, and a name another agent has.
func TestInstallAgentRefusesBeforeRegistering(t *testing.T) {
	eachWithOrganizations(t, func(t *testing.T, db *store.DB) {
		fl, c, f, ro := rolloutFleet(t, db)
		ctx := t.Context()
		ro.capable = false
		if _, err := fl.s.InstallAgent(ctx, InstallRequest{ConnectionID: c.ID, DeviceID: "100000001"}); !errors.Is(err, ErrClientTooOld) {
			t.Errorf("old client: %v", err)
		}
		ro.capable = true
		ro.restrict = "support_agent_restricted"
		var restricted *DeviceRestrictedError
		if _, err := fl.s.InstallAgent(ctx, InstallRequest{ConnectionID: c.ID, DeviceID: "100000001"}); !errors.As(err, &restricted) {
			t.Errorf("restricted: %v", err)
		}
		ro.restrict = ""
		fl.exec(`DELETE FROM device_telemetry_snapshots WHERE device_id = '100000001'`)
		fl.exec(`INSERT INTO device_telemetry_snapshots (device_id, kind, sample_id, status, payload, collected_at, received_at)
			VALUES ('100000001', 'wazuh_agent', 's', 'ok', `+fl.db.Pick("?", "CAST(? AS JSONB)")+`, ?, ?)`,
			`{"installed":true,"managed":false,"agent_id":"055"}`, fl.now.UTC().Format(time.RFC3339), fl.now.UTC().Format(time.RFC3339))
		if _, err := fl.s.InstallAgent(ctx, InstallRequest{ConnectionID: c.ID, DeviceID: "100000001"}); !errors.Is(err, ErrAgentNotManaged) {
			t.Errorf("unmanaged agent: %v", err)
		}
		fl.exec(`UPDATE peers SET os = 'macOS 15' WHERE id = '100000002'`)
		if _, err := fl.s.InstallAgent(ctx, InstallRequest{ConnectionID: c.ID, DeviceID: "100000002"}); !errors.Is(err, ErrAgentOSUnsupported) {
			t.Errorf("macOS: %v", err)
		}
		fl.exec(`UPDATE peers SET os = 'Linux' WHERE id = '100000002'`)
		// Someone else's agent has the name NeoDesk would give
		f.set(active("077", "srv-100000002", ""))
		fl.next()
		fl.sync(c)
		if _, err := fl.s.InstallAgent(ctx, InstallRequest{ConnectionID: c.ID, DeviceID: "100000002"}); !errors.Is(err, ErrAgentNameTaken) {
			t.Errorf("name taken: %v", err)
		}
		if _, err := fl.s.InstallAgent(ctx, InstallRequest{ConnectionID: c.ID, DeviceID: "100000002", ManagerAddress: "wazuh lan"}); !errors.Is(err, ErrManagerAddress) {
			t.Errorf("address: %v", err)
		}
		if len(f.reg.registers) != 0 || len(ro.jobs) != 0 {
			t.Errorf("registered %q, queued %d", f.reg.registers, len(ro.jobs))
		}
	})
}

// A repeated install takes the agent NeoDesk registered for the device
// before instead of registering another.
func TestInstallAgentAgainKeepsTheRegistration(t *testing.T) {
	eachWithOrganizations(t, func(t *testing.T, db *store.DB) {
		fl, c, f, ro := rolloutFleet(t, db)
		ctx := t.Context()
		if _, err := fl.s.InstallAgent(ctx, InstallRequest{ConnectionID: c.ID, DeviceID: "100000002"}); err != nil {
			t.Fatal(err)
		}
		fl.s.RunAnswered(ctx, "100000002", 101, "failed", json.RawMessage(`{"code":"hash_mismatch","output":"The package's SHA-512 is not the one the server named."}`))
		if states, _ := fl.s.DeviceAgentStates(ctx, "100000002"); len(states) != 1 || states[0].State != AgentFailed || states[0].Code != "hash_mismatch" {
			t.Errorf("failed: %+v", states)
		}
		if _, err := fl.s.InstallAgent(ctx, InstallRequest{ConnectionID: c.ID, DeviceID: "100000002"}); err != nil {
			t.Fatal(err)
		}
		if len(f.reg.registers) != 1 {
			t.Errorf("registered again: %q", f.reg.registers)
		}
		e := fl.s.Enrolment(ctx, "100000002", ro.jobs[1])
		if !strings.Contains(string(e), `"agent_id":"101"`) {
			t.Errorf("enrolment %s", e)
		}
	})
}

// The name NeoDesk gives a device's agent, and what counts as fitting.
func TestAgentNames(t *testing.T) {
	for host, want := range map[string]string{
		"pc-01": "pc-01-123", "PC 01": "PC-01-123", "büro.lan": "b-ro.lan-123", "": "device-123", "--": "device-123",
		strings.Repeat("h", 200): strings.Repeat("h", 124) + "-123",
	} {
		if got := AgentNameFor(host, "123"); got != want || !agentNamePattern.MatchString(got) {
			t.Errorf("%q: %q, want %q", host, got, want)
		}
	}
	if !nameFits("pc-01-123", "123") || nameFits("pc-01-1234", "123") || nameFits("-123", "123") || nameFits("123", "123") || nameFits("x-123", "") {
		t.Error("nameFits")
	}
}

// fakePackageFiles answers Wazuh's checksum files and apt index;
// override replaces a file's body by URL suffix.
func fakePackageFiles(override map[string]string) func(ctx context.Context, url string, max int64) ([]byte, error) {
	return func(ctx context.Context, url string, max int64) ([]byte, error) {
		for suffix, body := range override {
			if strings.HasSuffix(url, suffix) {
				if body == "" {
					return nil, errors.New("404")
				}
				return []byte(body), nil
			}
		}
		file := url[strings.LastIndex(url, "/")+1:]
		switch {
		case strings.HasSuffix(url, "Packages.gz"):
			return gzipped(aptIndexFor(url)), nil
		case strings.HasSuffix(file, ".sha512"):
			name := strings.TrimSuffix(file, ".sha512")
			return []byte(testHash(name) + "  " + name + "\n"), nil
		}
		return nil, errors.New("404")
	}
}
