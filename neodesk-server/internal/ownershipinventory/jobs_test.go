package ownershipinventory

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestConsoleJobInventory(t *testing.T) {
	fset := token.NewFileSet()
	var names []string
	err := filepath.WalkDir(filepath.Join("..", "..", "console"), func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if entry.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(path) != ".go" || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			method, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || method.Sel.Name != "Add" && method.Sel.Name != "Every" {
				return true
			}
			registry, ok := method.X.(*ast.SelectorExpr)
			if !ok || !strings.EqualFold(registry.Sel.Name, "jobs") {
				return true
			}
			literal, ok := call.Args[0].(*ast.BasicLit)
			if !ok || literal.Kind != token.STRING {
				t.Errorf("register a literal job name or extend inventory discovery: %s", fset.Position(call.Pos()))
				return true
			}
			name, _ := strconv.Unquote(literal.Value)
			names = append(names, name)
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	Check(t, "job", names)
}
