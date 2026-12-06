// Command wazuh-compare holds the catalogue's ledger of rule ids and its
// field table to the ones on main: an offset may not move or vanish, a
// field may not change its type (catalogue.CompareLedgers and
// catalogue.CompareFields). contrib/wazuh/check.sh runs it with main's
// catalogue folder:
//
//	go run ./cmd/wazuh-compare -main /tmp/main/neodesk-server/console/wazuh/catalogue
//
// The field table is Go code, so main's is read by building main's
// catalogue sources in a scratch module (they import only the standard
// library) and printing its Fields as JSON. Exit status 0 when nothing
// breaks, 1 when something does, 2 when the comparison couldn't run.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/neodeskapp/neodesk/neodesk-server/console/wazuh/catalogue"
)

func main() {
	mainDir := flag.String("main", "", "main's console/wazuh/catalogue folder")
	ledger := flag.String("ledger", "console/wazuh/catalogue/testdata/rule-ids.tsv", "this change's ledger")
	flag.Parse()
	if *mainDir == "" || flag.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "usage: wazuh-compare -main DIR [-ledger FILE]")
		os.Exit(2)
	}
	problems, summary, err := compare(*mainDir, *ledger)
	if err != nil {
		fmt.Fprintln(os.Stderr, "wazuh-compare:", err)
		os.Exit(2)
	}
	for _, p := range problems {
		fmt.Println("FAIL", p)
	}
	fmt.Println(summary)
	if len(problems) > 0 {
		os.Exit(1)
	}
}

func compare(mainDir, ledgerPath string) ([]string, string, error) {
	older, err := readLedger(filepath.Join(mainDir, "testdata", "rule-ids.tsv"))
	if err != nil {
		return nil, "", fmt.Errorf("main's ledger: %w", err)
	}
	newer, err := readLedger(ledgerPath)
	if err != nil {
		return nil, "", fmt.Errorf("this change's ledger: %w", err)
	}
	oldFields, err := mainFields(mainDir)
	if err != nil {
		return nil, "", fmt.Errorf("main's field table: %w", err)
	}
	var problems []string
	for _, p := range catalogue.CompareLedgers(older, newer) {
		problems = append(problems, "ledger: "+p)
	}
	for _, p := range catalogue.CompareFields(oldFields, catalogue.Fields()) {
		problems = append(problems, "field table: "+p)
	}
	summary := fmt.Sprintf("compared with main: ledger %d lines on main, %d now; field table %d fields on main, %d now; %d problems",
		len(older), len(newer), len(oldFields), len(catalogue.Fields()), len(problems))
	return problems, summary, nil
}

func readLedger(path string) ([]catalogue.LedgerEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return catalogue.ParseLedger(f)
}

// mainFields builds main's catalogue in a scratch module and reads its
// field table.
func mainFields(dir string) ([]catalogue.Field, error) {
	work, err := os.MkdirTemp("", "wazuh-compare-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)
	pkg := filepath.Join(work, "catalogue")
	if err := os.MkdirAll(pkg, 0o755); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	copied := 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		if err := copyFile(filepath.Join(dir, name), filepath.Join(pkg, name)); err != nil {
			return nil, err
		}
		copied++
	}
	if copied == 0 {
		return nil, fmt.Errorf("no Go files in %s", dir)
	}
	files := map[string]string{
		"go.mod": "module maincatalogue\n\ngo 1.26.0\n",
		"dump/main.go": `package main

import (
	"encoding/json"
	"os"

	"maincatalogue/catalogue"
)

func main() {
	if err := json.NewEncoder(os.Stdout).Encode(catalogue.Fields()); err != nil {
		panic(err)
	}
}
`,
	}
	for name, body := range files {
		p := filepath.Join(work, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			return nil, err
		}
	}
	gobin := filepath.Join(runtime.GOROOT(), "bin", "go")
	if _, err := os.Stat(gobin); err != nil {
		gobin = "go"
	}
	cmd := exec.Command(gobin, "run", "./dump")
	cmd.Dir = work
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=mod", "GOTOOLCHAIN=local")
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("building main's catalogue: %v: %s", err, stderr.String())
	}
	var fields []catalogue.Field
	if err := json.Unmarshal(out.Bytes(), &fields); err != nil {
		return nil, err
	}
	if len(fields) == 0 {
		return nil, fmt.Errorf("main's catalogue has no fields")
	}
	return fields, nil
}

func copyFile(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(to)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
