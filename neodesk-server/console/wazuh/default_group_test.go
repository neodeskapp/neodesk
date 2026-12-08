package wazuh

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

// The one-group role may move an agent out of Wazuh's default group
// (W97). The only code that puts an agent into a group is the install's
// own registration: registerFor, on the agent it registered a moment
// before. No route or job (a link, a confirmed suggestion, "manage", the
// rollout) can have NeoDesk move another agent out of default.
func TestOnlyTheInstallsRegistrationAssignsAGroup(t *testing.T) {
	files, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var calls []string
	for _, f := range files {
		if !strings.HasSuffix(f.Name(), ".go") || strings.HasSuffix(f.Name(), "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, f.Name(), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			registered := map[string]bool{}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				// reg, err := cl.RegisterAgent(...) names the agent just made
				if as, ok := n.(*ast.AssignStmt); ok && len(as.Rhs) == 1 {
					if call, ok := as.Rhs[0].(*ast.CallExpr); ok {
						if sel, ok := call.Fun.(*ast.SelectorExpr); ok && strings.HasPrefix(sel.Sel.Name, "RegisterAgent") {
							if id, ok := as.Lhs[0].(*ast.Ident); ok {
								registered[id.Name] = true
							}
						}
					}
				}
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "AssignAgentGroup" || fn.Recv != nil && strings.Contains(types(fn), "v4") {
					return true
				}
				where := fset.Position(call.Pos()).String()
				arg, _ := call.Args[1].(*ast.SelectorExpr)
				base, _ := ast.Unparen(arg.X).(*ast.Ident)
				if fn.Name.Name != "registerFor" || arg == nil || base == nil || !registered[base.Name] || arg.Sel.Name != "ID" {
					t.Errorf("%s: %s puts an agent into a group other than the one it just registered", where, fn.Name.Name)
				}
				calls = append(calls, where)
				return true
			})
		}
	}
	if len(calls) != 1 {
		t.Errorf("AssignAgentGroup is called %d times, want once, in registerFor: %v", len(calls), calls)
	}
}

// types names a method's receiver type.
func types(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return ""
	}
	if star, ok := fn.Recv.List[0].Type.(*ast.StarExpr); ok {
		if id, ok := star.X.(*ast.Ident); ok {
			return id.Name
		}
	}
	return ""
}
