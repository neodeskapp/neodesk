package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/neodeskapp/neodesk/neodesk-server/console/wazuh/pack"
)

const wazuhUsage = "wazuh pack export [--base N] [--out DIR]   write the rules and decoder for Wazuh 4.x to a folder"

// runWazuh is "wazuh pack export": the content pack for Wazuh 4.x from
// the catalogue built into this binary, the same files as
// contrib/wazuh/pack for the binary's version.
func runWazuh(args []string, _ io.Reader, stdout, stderr io.Writer) int {
	usage := func() int {
		fmt.Fprintln(stderr, "neodesk-server: usage: neodesk-server "+wazuhUsage)
		return 2
	}
	if len(args) < 2 || args[0] != "pack" || args[1] != "export" {
		return usage()
	}
	fs := flag.NewFlagSet("wazuh pack export", flag.ContinueOnError)
	fs.SetOutput(stderr)
	base := fs.Int("base", pack.DefaultBase, fmt.Sprintf("rule id of the root rule; the pack uses this id and the next 999 (%d to %d)",
		pack.CustomFirst, pack.CustomLast))
	out := fs.String("out", "neodesk-wazuh-pack", "folder to write the files to; made when missing")
	if err := fs.Parse(args[2:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		return usage()
	}
	if err := pack.CheckBase(*base); err != nil {
		fmt.Fprintf(stderr, "neodesk-server: %v\n", err)
		return 2
	}
	p, err := pack.Generate(pack.Options{Base: *base})
	if err != nil {
		fmt.Fprintf(stderr, "neodesk-server: %v\n", err)
		return 1
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		fmt.Fprintf(stderr, "neodesk-server: %v\n", err)
		return 1
	}
	for _, f := range p.Files {
		if err := writeFileAtomic(filepath.Join(*out, f.Name), f.Data); err != nil {
			fmt.Fprintf(stderr, "neodesk-server: %v\n", err)
			return 1
		}
	}
	fmt.Fprintf(stdout, "Wrote the NeoDesk content pack for Wazuh 4.x, version %d, rule ids %d to %d, to %s:\n",
		p.Version, p.Base, p.Base+999, *out)
	for _, f := range p.Files {
		where := "  (stays with the pack)"
		if f.Dir != "" {
			where = "  -> /var/ossec/" + f.Dir
		}
		fmt.Fprintf(stdout, "  %-24s%s\n", f.Name, where)
	}
	fmt.Fprintln(stdout, "contrib/wazuh/install.sh --pack "+*out+" installs it on a Wazuh manager.")
	return 0
}

// writeFileAtomic writes a file through a temporary file next to it, so
// an export that fails halfway leaves the old file.
func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
