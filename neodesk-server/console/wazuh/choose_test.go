package wazuh

import (
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// baseHolders are the files besides the chooser and the v4 client's own
// that hold a connection's 4.x client directly, and why that can't walk
// around the choice by version. A new one must be named here.
var baseHolders = map[string]string{
	"service.go":     "makes the base through newV4 and hands it to the chooser (Client) or to the callers below",
	"check.go":       "the connection test picks its client with clientByAnswer from the version the server answers",
	"setup.go":       "setupRefusal reads the version and refuses Wazuh 5 before the setup, which then goes through chooseClient",
	"packrun.go":     "readInfo refuses Wazuh 5 after the API's root, before a pack run asks or writes anything else (TestPackRunsNeverWriteToWazuh5)",
	"packrecover.go": "the recovery's run starts with readInfo too (TestPackRecoveryNeverWritesToWazuh5)",
	"packstatus.go":  "reads only: whether the manager loaded the pack's files since its last write",
	"event_sink.go":  "refuses through eventAPIReason (Supported) before POST /events (TestEventWriterNeverPostsToWazuh5)",
	"v5.go":          "v5 makes its sign-in and its read of the API's root through the base",
}

// No file but v4.go and the chooser makes a v4, and no other file holds
// one except those baseHolders names: a caller that made or kept its own
// would walk around the choice by version.
func TestOnlyTheChooserMakesV4(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	checked, held := 0, map[string]bool{}
	accessors := map[string]bool{"client": true, "clientOf": true, "privateClient": true, "storedClient": true}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") || name == "v4.go" || name == "choose.go" || strings.HasPrefix(name, "v4_") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		checked++
		isV4 := func(e ast.Expr) bool {
			id, ok := e.(*ast.Ident)
			return ok && id.Name == "v4"
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CompositeLit:
				if isV4(x.Type) {
					t.Errorf("%s makes a v4: use chooseClient (choose.go)", fset.Position(x.Pos()))
				}
			case *ast.CallExpr:
				if fn, ok := x.Fun.(*ast.Ident); ok && fn.Name == "new" && len(x.Args) == 1 && isV4(x.Args[0]) {
					t.Errorf("%s makes a v4: use chooseClient (choose.go)", fset.Position(x.Pos()))
				}
			case *ast.StarExpr:
				if isV4(x.X) {
					held[name] = true
				}
			case *ast.SelectorExpr:
				if accessors[x.Sel.Name] {
					held[name] = true
				}
			}
			return true
		})
	}
	if checked < 10 {
		t.Fatalf("checked %d files: the test reads the wrong folder", checked)
	}
	for name := range held {
		if baseHolders[name] == "" {
			t.Errorf("%s holds a connection's v4 directly: go through chooseClient, or name it in baseHolders with the reason it can't reach Wazuh 5", name)
		}
	}
	for name := range baseHolders {
		if !held[name] {
			t.Errorf("baseHolders names %s, which holds no v4 any more", name)
		}
	}
}

func TestChooseClientByMajorVersion(t *testing.T) {
	base := &v4{}
	for _, tc := range []struct {
		v    Version
		want string
	}{
		{Version{}, "v4"},
		{V(4, 8, 0), "v4"},
		{V(4, 14, 11), "v4"},
		{V(5, 0, 0), "v5"},
		{V(5, 2, 1), "v5"},
		// v4 refuses every other major itself
		{V(3, 13, 0), "v4"},
		{V(6, 0, 0), "v4"},
	} {
		switch cl := chooseClient(tc.v, base).(type) {
		case *v4:
			if tc.want != "v4" || cl != base {
				t.Errorf("%s: v4 %p, want %s on base %p", tc.v, cl, tc.want, base)
			}
		case *v5:
			if tc.want != "v5" || cl.base != base {
				t.Errorf("%s: v5 on %p, want %s on base %p", tc.v, cl.base, tc.want, base)
			}
		default:
			t.Errorf("%s: %T", tc.v, cl)
		}
	}
}

// The connection's client follows the version its last test stored,
// release candidates included.
func TestConnectionClientFollowsTheStoredVersion(t *testing.T) {
	f := newFake(t)
	s := testService(t, nil)
	c := connect(t, s, f)
	for version, want := range map[string]string{"": "*wazuh.v4", "4.14.11": "*wazuh.v4", "5.0.0": "*wazuh.v5", "5.0.0-rc2": "*wazuh.v5"} {
		c.Version = version
		cl, err := s.Client(c)
		if err != nil {
			t.Fatal(err)
		}
		if got := reflect.TypeOf(cl).String(); got != want {
			t.Errorf("version %q: %s, want %s", version, got, want)
		}
	}
}

// v5 signs in and reads the version through the API; every other call
// that can fail answers ErrNotInWazuh5, as a RequestError, and sends
// nothing. The methods are read from the interface, so a method added to
// Client later is checked too.
func TestV5AnswersOnlyWhatIsSafeToSay(t *testing.T) {
	f := newFake(t)
	s := testService(t, nil)
	f.handle = func(w http.ResponseWriter, r *http.Request, _ []byte) bool {
		if r.URL.Path == "/" {
			f.reply(w, recorded{Status: 200, Body: rootAnswering(t, "5.0.0")})
			return true
		}
		return false
	}
	c := connect(t, s, f)
	c.Version = "5.0.0"
	cl, err := s.Client(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := cl.(*v5); !ok {
		t.Fatalf("%T, want *v5", cl)
	}
	if err := cl.Login(t.Context()); err != nil {
		t.Fatalf("login: %v", err)
	}
	info, err := cl.Info(t.Context())
	if err != nil || info.Version != V(5, 0, 0) || info.Cluster.Known {
		t.Fatalf("info: %+v %v", info, err)
	}
	v := V(5, 0, 0)
	if got, want := cl.Supported(v), "Wazuh 5.0.0 is not supported yet: NeoDesk works with Wazuh 4.x from 4.8.0 on."; got != want {
		t.Errorf("supported: %q, want %q", got, want)
	}
	if cl.Untested(v) != "" || cl.ManagerAgent() != "" || cl.CanReload(v) || cl.DeviceStateAvailable(v, SyncVulnerabilities) {
		t.Error("v5 claims something of 4.x")
	}
	if ok, why := cl.PatternAvailable(IndexPattern{Pattern: "wazuh-alerts-*"}, v); ok || !strings.Contains(why, "Wazuh 5") {
		t.Errorf("pattern: %v %q", ok, why)
	}
	caps := cl.Capabilities(v)
	if len(caps) != len(v4Capabilities) {
		t.Errorf("%d capabilities, want %d", len(caps), len(v4Capabilities))
	}
	for _, cp := range caps {
		if cp.Available || cp.Reason == "" || !strings.Contains(cp.Reason, "Wazuh 5") {
			t.Errorf("capability %s: %+v", cp.ID, cp)
		}
	}
	if r := cl.Roles(v); len(r.API.Permissions) != 0 || len(r.Indexer.Indices) != 0 {
		t.Errorf("roles: %+v", r)
	}

	f.mu.Lock()
	before := len(f.calls)
	f.mu.Unlock()
	safe := map[string]bool{"Login": true, "Info": true}
	errType := reflect.TypeFor[error]()
	ctxType := reflect.TypeFor[context.Context]()
	it := reflect.TypeFor[Client]()
	value := reflect.ValueOf(cl)
	checked := 0
	for i := range it.NumMethod() {
		m := it.Method(i)
		if safe[m.Name] || m.Type.NumOut() == 0 || m.Type.Out(m.Type.NumOut()-1) != errType {
			continue
		}
		args := make([]reflect.Value, m.Type.NumIn())
		for j := range args {
			if in := m.Type.In(j); in == ctxType {
				args[j] = reflect.ValueOf(t.Context())
			} else {
				args[j] = reflect.Zero(in)
			}
		}
		out := value.MethodByName(m.Name).Call(args)
		err, _ := out[len(out)-1].Interface().(error)
		var re *RequestError
		if !errors.Is(err, ErrNotInWazuh5) || !errors.As(err, &re) || !strings.Contains(err.Error(), "NeoDesk doesn't work with Wazuh 5 yet") {
			t.Errorf("%s: %v, want ErrNotInWazuh5 as a RequestError", m.Name, err)
		}
		checked++
	}
	if checked < 30 {
		t.Errorf("checked %d methods", checked)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if after := f.calls[before:]; len(after) != 0 {
		t.Errorf("v5 sent %v", after)
	}
}

// A manager that answers 5.0.0 ends the connection test with one failed
// stage, the version's "not supported yet"; nothing of 4.x is asked, the
// indexer stages are skipped, and the syncs afterwards say the same
// without a request to Wazuh.
func TestConnectionTestOnWazuh5(t *testing.T) {
	f := newFake(t)
	s := testService(t, nil)
	f.handle = func(w http.ResponseWriter, r *http.Request, _ []byte) bool {
		if r.URL.Path == "/" {
			f.reply(w, recorded{Status: 200, Body: rootAnswering(t, "5.0.0")})
			return true
		}
		return false
	}
	c := connect(t, s, f)
	if _, _, err := s.Update(t.Context(), c.ID, Input{Sync: syncAgents(true)}); err != nil {
		t.Fatal(err)
	}
	res, err := s.Test(t.Context(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if res.OK || res.Version != "5.0.0" || len(res.Capabilities) != 0 {
		t.Errorf("result: ok %v version %q capabilities %d", res.OK, res.Version, len(res.Capabilities))
	}
	var failed []string
	for _, st := range res.Stages {
		if st.State == StateFailed {
			failed = append(failed, st.ID+": "+st.Message)
		}
	}
	if want := "api.version: Wazuh 5.0.0 is not supported yet: NeoDesk works with Wazuh 4.x from 4.8.0 on."; len(failed) != 1 || failed[0] != want {
		t.Errorf("failed stages %q, want only %q", failed, want)
	}
	stages := stagesOf(res)
	for _, id := range []string{StageIndexerLogin, StageIndexerHealth} {
		if st := stages[id]; st.State != StateSkipped || st.Message != "NeoDesk doesn't support this version of Wazuh." {
			t.Errorf("%s: %+v", id, st)
		}
	}
	for _, st := range res.Stages {
		if st.ID == StageAPIPermission || st.ID == StageIndexerIndex {
			t.Errorf("a 4.x stage on Wazuh 5: %+v", st)
		}
	}
	for _, key := range []string{"GET /cluster/status", "GET /security/users/me/policies", "GET /_plugins/_security/authinfo", "GET /_cluster/health"} {
		if n := f.count(key); n != 0 {
			t.Errorf("%s asked %d times", key, n)
		}
	}
	after, err := s.Connection(t.Context(), c.ID)
	if err != nil || after.Version != "5.0.0" || after.LastTestOK {
		t.Fatalf("kept: %+v %v", after, err)
	}

	sync, err := s.SyncAgentsNow(t.Context(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sync.Error, "NeoDesk doesn't work with Wazuh 5 yet") {
		t.Errorf("sync error %q", sync.Error)
	}
	if n := f.count("GET /agents"); n != 0 {
		t.Errorf("the sync read the agents through 4.x %d times", n)
	}
}

// rootAnswering is the recorded answer of GET / with another version.
func rootAnswering(t *testing.T, version string) []byte {
	t.Helper()
	var a struct {
		Data  map[string]any `json:"data"`
		Error int            `json:"error"`
	}
	if err := json.Unmarshal(load(t, "root").Body, &a); err != nil {
		t.Fatal(err)
	}
	a.Data["api_version"] = version
	out, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
