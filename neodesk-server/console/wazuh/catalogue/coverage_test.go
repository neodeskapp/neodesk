package catalogue_test

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/console/integrations"
	"github.com/neodeskapp/neodesk/neodesk-server/console/wazuh/catalogue"
)

// The server's source tree, from this package's folder.
const serverRoot = "../../.."

// eventTypes are the event types integrations declares: every constant
// of type integrations.Type in its Go files. That is integrations.Types
// and the types outside it, like webhook.test.
func eventTypes(t *testing.T) map[string]bool {
	t.Helper()
	dir := filepath.Join(serverRoot, "console", "integrations")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, e.Name()), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			g, ok := d.(*ast.GenDecl)
			if !ok || g.Tok != token.CONST {
				continue
			}
			for _, s := range g.Specs {
				vs := s.(*ast.ValueSpec)
				if id, ok := vs.Type.(*ast.Ident); !ok || id.Name != "Type" {
					continue
				}
				for _, v := range vs.Values {
					if s, ok := stringLit(v); ok {
						out[s] = true
					}
				}
			}
		}
	}
	for _, ty := range integrations.Types {
		if !out[string(ty)] {
			t.Fatalf("integrations.Types has %s, which the scan of its constants missed", ty)
		}
	}
	if len(out) < len(integrations.Types)+1 {
		t.Fatalf("found only %d event types", len(out))
	}
	return out
}

func TestEveryEventTypeHasARow(t *testing.T) {
	for ty := range eventTypes(t) {
		if _, ok := catalogue.Lookup(catalogue.Event, ty); !ok {
			t.Errorf("event type %s has no row in eventRows (events.go); add one with offset %d",
				ty, nextFree(catalogue.EventBlock))
		}
	}
}

// labelledActions are the audit actions with a label in the console's
// English language file (audit.action_*).
func labelledActions(t *testing.T) map[string]bool {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(serverRoot, "console", "static", "files", "lang", "en.json"))
	if err != nil {
		t.Fatal(err)
	}
	var en struct {
		Audit map[string]any `json:"audit"`
	}
	if err := json.Unmarshal(b, &en); err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for k := range en.Audit {
		if a, ok := strings.CutPrefix(k, "action_"); ok {
			out[a] = true
		}
	}
	if len(out) < 400 {
		t.Fatalf("found only %d labelled actions", len(out))
	}
	return out
}

// notAuditActions are texts the scan finds in the place of an audit
// action that are something else: arguments named action of functions
// that don't write the audit log.
var notAuditActions = map[string]string{
	"acknowledge": "goapi help request verb",
	"resolve":     "goapi help request verb",
	"desktop":     "MeshCentral device action",
	"exec":        "MeshCentral device action",
	"files":       "MeshCentral device action",
	"group":       "MeshCentral device action",
	"power":       "MeshCentral device action",
	"share":       "MeshCentral device action",
	"tcp":         "MeshCentral device action",
	"terminal":    "MeshCentral device action",
	"udp":         "MeshCentral device action",
	"run":         "MeshCentral agent command",
}

var actionText = regexp.MustCompile(`^[a-z0-9][a-z0-9_.]*$`)

// labelKey is an action as its label's key names it: what is not a
// letter, digit or underscore becomes an underscore, as the console does.
func labelKey(action string) string { return notLabelChar.ReplaceAllString(action, "_") }

var notLabelChar = regexp.MustCompile(`[^a-zA-Z0-9_]`)

var (
	scanOnce   sync.Once
	scanResult map[string][]string
	scanErr    error
)

// writtenActions are the audit actions the server's Go code writes as
// literals, with where:
//
//   - a text passed for a parameter named action, of any function or
//     method of that name in the tree (h.audit(r, "x", ...),
//     d.LogAccountAction(r, id, "x", ...), Audit.Write(ctx, 0, "x", ...),
//     auditLog.Log("x", ...), also through audit.Action("x"))
//   - Action: "x" in a composite literal
//   - a constant whose name starts with Action
//   - a text assigned to a variable named action
//
// Test files, test data, the contract suite and the avatar sync (whose
// Action is a result) are left out, as the console's audit-language test
// leaves them out.
func writtenActions(t *testing.T) map[string][]string {
	t.Helper()
	scanOnce.Do(func() { scanResult, scanErr = scanActions(serverRoot) })
	if scanErr != nil {
		t.Fatal(scanErr)
	}
	if len(scanResult) < 400 {
		t.Fatalf("found only %d written actions", len(scanResult))
	}
	return scanResult
}

func scanActions(root string) (map[string][]string, error) {
	type file struct {
		f   *ast.File
		rel string
	}
	var files []file
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case "testdata", "contract", "avatars", "node_modules", "catalogue":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, 0)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		files = append(files, file{f, filepath.ToSlash(rel)})
		return nil
	})
	if err != nil {
		return nil, err
	}
	// Which argument of which function name is a parameter named action.
	params := map[string]map[int]bool{}
	note := func(name string, ft *ast.FuncType) {
		i := 0
		for _, fl := range ft.Params.List {
			if len(fl.Names) == 0 {
				i++
				continue
			}
			for _, n := range fl.Names {
				if n.Name == "action" {
					if params[name] == nil {
						params[name] = map[int]bool{}
					}
					params[name][i] = true
				}
				i++
			}
		}
	}
	for _, fl := range files {
		ast.Inspect(fl.f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.FuncDecl:
				note(n.Name.Name, n.Type)
			case *ast.Field:
				if ft, ok := n.Type.(*ast.FuncType); ok {
					for _, nm := range n.Names {
						note(nm.Name, ft)
					}
				}
			}
			return true
		})
	}
	found := map[string][]string{}
	add := func(e ast.Expr, where string) {
		if s, ok := stringLit(unwrapAction(e)); ok && actionText.MatchString(s) {
			found[s] = append(found[s], where)
		}
	}
	for _, fl := range files {
		ast.Inspect(fl.f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				for i := range params[funcName(n.Fun)] {
					if i < len(n.Args) {
						add(n.Args[i], fl.rel)
					}
				}
			case *ast.KeyValueExpr:
				if id, ok := n.Key.(*ast.Ident); ok && id.Name == "Action" {
					add(n.Value, fl.rel)
				}
			case *ast.ValueSpec:
				for i, nm := range n.Names {
					if strings.HasPrefix(nm.Name, "Action") && i < len(n.Values) {
						add(n.Values[i], fl.rel)
					}
				}
			case *ast.AssignStmt:
				for i, l := range n.Lhs {
					if id, ok := l.(*ast.Ident); ok && id.Name == "action" && i < len(n.Rhs) {
						add(n.Rhs[i], fl.rel)
					}
				}
			}
			return true
		})
	}
	for k := range notAuditActions {
		delete(found, k)
	}
	return found, nil
}

func funcName(e ast.Expr) string {
	switch f := e.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		return f.Sel.Name
	}
	return ""
}

// unwrapAction takes the text out of a conversion audit.Action("x").
func unwrapAction(e ast.Expr) ast.Expr {
	if c, ok := e.(*ast.CallExpr); ok && len(c.Args) == 1 && funcName(c.Fun) == "Action" {
		return c.Args[0]
	}
	return e
}

func stringLit(e ast.Expr) (string, bool) {
	b, ok := e.(*ast.BasicLit)
	if !ok || b.Kind != token.STRING {
		return "", false
	}
	s, err := strconv.Unquote(b.Value)
	return s, err == nil
}

func TestEveryAuditActionHasARow(t *testing.T) {
	labelled := map[string]bool{}
	for _, r := range catalogue.Rows() {
		if r.Kind == catalogue.AuditAction {
			labelled[labelKey(r.Key)] = true
		}
	}
	for a := range labelledActions(t) {
		if !labelled[a] {
			t.Errorf("audit action %s (audit.action_%s in en.json) has no row in auditRows (audit.go); add one with offset %d,"+
				" under the action as the code writes it (with a dot where it has one)", a, a, nextFree(catalogue.AuditActionBlock))
		}
	}
	for a, where := range writtenActions(t) {
		if _, ok := catalogue.Lookup(catalogue.AuditAction, a); !ok {
			t.Errorf("audit action %s (written in %s) has no row in auditRows (audit.go); add one with offset %d,"+
				" or if it is no audit action add it to notAuditActions", a, where[0], nextFree(catalogue.AuditActionBlock))
		}
	}
}

// A row whose event type or audit action is gone would keep a rule that
// never fires and hide that the thing was renamed.
func TestNoRowForWhatIsGone(t *testing.T) {
	types := eventTypes(t)
	labelled := labelledActions(t)
	written := writtenActions(t)
	for _, r := range catalogue.Rows() {
		switch r.Kind {
		case catalogue.Event:
			if !types[r.Key] {
				t.Errorf("event type %s has a row but integrations doesn't declare it: delete the row and retire offset %d",
					r.Key, r.Offset)
			}
		case catalogue.AuditAction:
			if !labelled[labelKey(r.Key)] && written[r.Key] == nil {
				t.Errorf("audit action %s has a row but neither en.json nor the code has it: delete the row and retire offset %d",
					r.Key, r.Offset)
			}
		}
	}
}

// Audit action rows hang under the rule of the event type
// integrations sends the entry as.
func TestAuditRowsHangUnderTheirType(t *testing.T) {
	for _, r := range catalogue.Rows() {
		if r.Kind != catalogue.AuditAction {
			continue
		}
		if want := string(integrations.AuditType(r.Key)); r.Type != want {
			t.Errorf("audit action %s: type %s, integrations sends it as %s", r.Key, r.Type, want)
		}
		if _, ok := catalogue.Lookup(catalogue.Event, r.Type); !ok {
			t.Errorf("audit action %s: its type %s has no row", r.Key, r.Type)
		}
	}
}

// nextFree is the offset after the highest one a block's rows use. The
// ledger test names a free offset that was never given, if this one was.
func nextFree(b catalogue.Block) int {
	high := b.First - 1
	for _, r := range catalogue.Rows() {
		if b.Contains(r.Offset) && r.Offset > high {
			high = r.Offset
		}
	}
	if high+1 > b.Last {
		return -1
	}
	return high + 1
}
