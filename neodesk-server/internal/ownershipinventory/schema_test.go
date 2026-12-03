package ownershipinventory

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var createTable = regexp.MustCompile(`(?i)\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?"?([a-z_][a-z_0-9]*)"?\s*\(`)

func TestTableInventory(t *testing.T) {
	root := filepath.Join("..", "..")
	tables := make(map[string]bool)
	collect := func(text string) {
		for _, match := range createTable.FindAllStringSubmatch(text, -1) {
			tables[strings.ToLower(match[1])] = true
		}
	}
	fset := token.NewFileSet()
	options := []struct{ dir, extension string }{
		{root, ".go"},
		{filepath.Join(root, "console", "store", "schema"), ".sql"},
	}
	for _, option := range options {
		err := filepath.WalkDir(option.dir, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() {
				switch entry.Name() {
				case "testdata", "storetest":
					return filepath.SkipDir
				}
				return nil
			}
			if filepath.Ext(path) != option.extension || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if !createTable.Match(data) {
				return nil
			}
			if option.extension == ".sql" {
				collect(string(data))
				return nil
			}
			file, err := parser.ParseFile(fset, path, data, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			ast.Inspect(file, func(node ast.Node) bool {
				literal, ok := node.(*ast.BasicLit)
				if ok && literal.Kind == token.STRING {
					text, _ := strconv.Unquote(literal.Value)
					collect(text)
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	names := make([]string, 0, len(tables))
	for name := range tables {
		names = append(names, name)
	}
	Check(t, "table", names)
}
