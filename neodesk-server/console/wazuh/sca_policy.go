package wazuh

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// The configuration-check (SCA) policy for the NeoDesk client (plan part
// E; W83, W90; docs/wazuh-agent-job.md, "The policy file"). NeoDesk
// generates it from its own settings, written here from scratch, and the
// agent job places it next to the agent's ossec.conf, where Wazuh's agent
// runs it like any of its policies: its results show in the device's
// configuration checks and its score.
//
// One text per connection and device kind: the OS (Windows, Linux), the
// product (NeoDesk Desktop, the Companion, NeoDesk Headless) and the
// device's access policy (none, unattended access on, off). The file name
// carries a short hash of the text, so a changed policy is a changed
// name, which the device's report shows the rollout.
//
// What it checks, with where the client keeps each value (read in
// neodeskapp/neodesk-client and hbb_common on 2026-12-08):
//
//   - The ID server and the key are this installation's. NeoDesk Desktop
//     keeps them in its options file <app>2.toml ([options]
//     custom-rendezvous-server, key; hbb_common config.rs Config2 and the
//     option names in keys). The Companion and NeoDesk Headless take them
//     from their install-time file (server=, key=; onboard/companion.rs
//     apply_to, which makes them fixed options): Windows Headless
//     %ProgramData%\NeoDesk Headless\neodesk-install.txt
//     (headless/windows.rs), Linux Headless /etc/neodesk/neodesk-install.txt
//     (headless.rs INSTALL_FILE), the Companion neodesk-install.txt in its
//     program folder (platform/windows.rs companion_install_file_text).
//   - No relay of someone else's: the options file names no relay-server
//     but this installation's (an empty one means the ID server's host).
//   - Unattended access as the device's access policy says, for NeoDesk
//     Desktop only: with unattended access off, nobody gets in by the
//     permanent password without the person's Allow
//     (verification-method use-temporary-password, or approve-mode
//     click, or no permanent password in <app>.toml). With it on, or
//     without an access policy, there is no check. The Companion has no
//     password login (its unattended access is NeoDesk's own rule, held
//     in memory), and Headless has nobody to ask.
//   - The client's version is not below the connection's minimum, only
//     when one is set: on Windows the DisplayVersion of the uninstall
//     entry the installer writes (platform/windows.rs, key named after
//     the app; Headless installs without one, so it has no version
//     check), on Linux the package's version as the device's own package
//     manager prints it (dpkg-query or rpm, by the system's name; packages
//     neodesk and neodesk-headless): the only commands in the policy, with
//     no text of the device or the job in them. A Linux system whose name
//     doesn't say its package format gets no version check.
//
// The config folders: Windows services keep their config in
// %ProgramData%\<app name>\config (hbb_common config/service_dir.rs);
// Linux keeps the root service's in /root/.config/neodeskdesktop
// (res/DEBIAN/postrm lists the folders). macOS gets no policy until the
// job runs there (#885).
//
// Values from NeoDesk's settings are checked against a strict pattern
// before they go into the text: a host name or IPv4 address, a key of 32
// bytes in base64, a version X.Y.Z. A value that doesn't fit leaves its
// check out and is named in Warnings; nothing else of it reaches the text.

// SCA policy constants.
const (
	// SCAPolicyID is the policy's id in Wazuh.
	SCAPolicyID = "neodesk_client"
	// SCACheckFirst and SCACheckLast are the range of NeoDesk's own check
	// ids (Wazuh asks custom policies to stay above 100000).
	SCACheckFirst = 950000
	SCACheckLast  = 950099
	// MaxSCAPolicy is the largest text the client takes (256 KiB).
	MaxSCAPolicy = 256 << 10
)

// The checks' ids.
const (
	checkIDServer   = 950001
	checkRelay      = 950002
	checkKey        = 950003
	checkUnattended = 950004
	checkVersion    = 950005
)

// The products a policy is made for (the client's product SKU).
const (
	ProductDesktop   = "neodesk-desktop"
	ProductCompanion = "neodesk-companion"
	ProductHeadless  = "neodesk-headless"
)

// ClientServers are this installation's servers as clients are given
// them: the ID server's and the relay's host (a port is dropped) and the
// public key. Empty: not known.
type ClientServers struct {
	IDServer string
	Relay    string
	Key      string
}

// PolicyTarget is the kind of device a policy is for.
type PolicyTarget struct {
	// OS is "windows" or "linux"
	OS string
	// Product is ProductDesktop, ProductCompanion or ProductHeadless
	Product string
	// Unattended is the device's access policy: nil for none, else
	// whether it allows unattended access
	Unattended *bool
	// Format is a Linux device's package format, "deb" or "rpm" (from
	// its system's name, linuxFormat); "" leaves the version check out
	// there: a rule for the other package manager would read "not
	// applicable" and hide an old version
	Format string
}

// linuxFormat is the package format of a Linux system by its name, ""
// when the name doesn't say.
func linuxFormat(osText string) string {
	l := strings.ToLower(osText)
	for _, deb := range []string{"ubuntu", "debian", "mint", "raspbian", "pop!_os", "kali", "elementary", "zorin"} {
		if strings.Contains(l, deb) {
			return "deb"
		}
	}
	for _, rpm := range []string{"fedora", "centos", "red hat", "rhel", "rocky", "alma", "suse", "oracle linux", "amazon linux"} {
		if strings.Contains(l, rpm) {
			return "rpm"
		}
	}
	return ""
}

// ClientPolicy is a generated policy as the job carries it.
type ClientPolicy struct {
	Name    string `json:"name"`
	SHA256  string `json:"sha256"`
	Content string `json:"content"`
}

// Warnings of a policy's values: the check is left out.
const (
	WarnIDServerUnset   = "id_server_unset"
	WarnIDServerInvalid = "id_server_invalid"
	WarnRelayInvalid    = "relay_invalid"
	WarnKeyUnset        = "key_unset"
	WarnKeyInvalid      = "key_invalid"
	WarnVersionInvalid  = "min_version_invalid"
)

// ErrNoPolicyFor is a device kind NeoDesk makes no policy for.
var ErrNoPolicyFor = errors.New("wazuh: NeoDesk makes no configuration-check policy for this system or product")

// productFiles are where a product keeps what the policy checks.
type productFiles struct {
	// options is the options file (TOML, [options]); secrets the main
	// config file with the permanent password
	options, secrets string
	// install is the install-time file that fixes the ID server and the
	// key, "" when the options file holds them
	install string
	// uninstall is the uninstall entry's registry key (Windows), packages
	// the package names (Linux); neither: no version check
	uninstall string
	packages  []string
	// unattended: the password options decide unattended access
	unattended bool
	label      string
}

func filesFor(t PolicyTarget) (productFiles, error) {
	const uninstall = `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\`
	winConfig := func(app string) (string, string) {
		dir := `C:\ProgramData\` + app + `\config\`
		return dir + app + "2.toml", dir + app + ".toml"
	}
	const linuxDir = "/root/.config/neodeskdesktop/"
	switch t.OS + "/" + t.Product {
	case "windows/" + ProductDesktop:
		o, s := winConfig("NeoDesk Desktop")
		return productFiles{options: o, secrets: s, uninstall: uninstall + "NeoDesk Desktop", unattended: true, label: "NeoDesk Desktop"}, nil
	case "windows/" + ProductCompanion:
		o, s := winConfig("NeoDesk Companion")
		return productFiles{options: o, secrets: s, install: `C:\Program Files\NeoDesk Companion\neodesk-install.txt`,
			uninstall: uninstall + "NeoDesk Companion", label: "NeoDesk Companion"}, nil
	case "windows/" + ProductHeadless:
		o, s := winConfig("NeoDesk Headless")
		return productFiles{options: o, secrets: s, install: `C:\ProgramData\NeoDesk Headless\neodesk-install.txt`, label: "NeoDesk Headless"}, nil
	case "linux/" + ProductDesktop:
		return productFiles{options: linuxDir + "NeoDesk Desktop2.toml", secrets: linuxDir + "NeoDesk Desktop.toml",
			packages: []string{"neodesk"}, unattended: true, label: "NeoDesk Desktop"}, nil
	case "linux/" + ProductHeadless:
		return productFiles{options: linuxDir + "NeoDesk Desktop2.toml", secrets: linuxDir + "NeoDesk Desktop.toml",
			install: "/etc/neodesk/neodesk-install.txt", packages: []string{"neodesk-headless"}, label: "NeoDesk Headless"}, nil
	}
	return productFiles{}, ErrNoPolicyFor
}

// policyHost is a host name (letters, digits, hyphens, dots) or an IPv4
// address, at most 253 characters: what goes into the policy.
var policyHost = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)

// policyKey is a key of 32 bytes in base64, with or without its "=".
var policyKey = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=?$`)

// policyVersion is a minimum version.
var policyVersion = regexp.MustCompile(`^(\d{1,4})\.(\d{1,4})\.(\d{1,4})$`)

// ValidMinVersion reports whether v is a minimum version a connection
// may hold: empty, or X.Y.Z.
func ValidMinVersion(v string) bool { return v == "" || policyVersion.MatchString(v) }

// policyHostOf is a server's host without its port, "" when it is no host
// the policy takes.
func policyHostOf(server string) string {
	h := strings.TrimSpace(server)
	if i := strings.LastIndex(h, ":"); i > 0 && !strings.Contains(h[:i], ":") {
		if _, err := strconv.Atoi(h[i+1:]); err == nil {
			h = h[:i]
		}
	}
	h = strings.TrimSuffix(h, ".")
	if len(h) > 253 || !policyHost.MatchString(h) {
		return ""
	}
	if a, err := netip.ParseAddr(h); err == nil && !a.Is4() {
		return ""
	}
	return strings.ToLower(h)
}

// PolicyWarnings are the warnings of a connection's policy values.
func PolicyWarnings(servers ClientServers, minVersion string) []string {
	out := []string{}
	switch {
	case strings.TrimSpace(servers.IDServer) == "":
		out = append(out, WarnIDServerUnset)
	case policyHostOf(servers.IDServer) == "":
		out = append(out, WarnIDServerInvalid)
	}
	if strings.TrimSpace(servers.Relay) != "" && policyHostOf(servers.Relay) == "" {
		out = append(out, WarnRelayInvalid)
	}
	switch k := strings.TrimSpace(servers.Key); {
	case k == "":
		out = append(out, WarnKeyUnset)
	case !policyKey.MatchString(k):
		out = append(out, WarnKeyInvalid)
	}
	if !ValidMinVersion(strings.TrimSpace(minVersion)) {
		out = append(out, WarnVersionInvalid)
	}
	return out
}

// yamlQuote is a YAML single-quoted scalar: only ' needs doubling.
func yamlQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// q is a regular expression (PCRE2) matching s literally. The values
// that reach it passed the patterns above, so it only escapes . and +.
func q(s string) string { return regexp.QuoteMeta(s) }

// quoteChars are TOML's two string quotes, written as escapes so the rule
// holds no quote character.
const quoteChars = `[\x22\x27]`

type policyCheck struct {
	id                                         int
	title, description, rationale, remediation string
	condition                                  string
	rules                                      []string
}

// GeneratePolicy writes the policy for a device kind from this
// installation's servers and the connection's minimum version (""
// leaves the version check out). A value that fails its pattern leaves
// its check out.
func GeneratePolicy(servers ClientServers, minVersion string, t PolicyTarget) (*ClientPolicy, error) {
	f, err := filesFor(t)
	if err != nil {
		return nil, err
	}
	var checks []policyCheck
	opt := func(name, value string) string {
		return `r:^\s*` + q(name) + `\s*=\s*` + quoteChars + value + quoteChars + `\s*$`
	}
	install := func(name, value string) string { return `r:^\s*` + q(name) + `\s*=\s*` + value + `\s*$` }
	if host := policyHostOf(servers.IDServer); host != "" {
		value := q(host) + `(:\d{1,5})?`
		rule := "f:" + f.options + " -> " + opt("custom-rendezvous-server", value)
		where := "the options file " + f.options
		if f.install != "" {
			rule = "f:" + f.install + " -> " + install("server", value)
			where = "the install-time file " + f.install
		}
		checks = append(checks, policyCheck{id: checkIDServer, title: f.label + " uses this installation's ID server",
			description: "The ID server in " + where + " is " + host + ".",
			rationale:   "A client on another ID server takes sessions this installation doesn't see or control.",
			remediation: "Join the device to this installation again, or set its ID server to " + host + ".",
			condition:   "all", rules: []string{rule}})
	}
	if host := policyHostOf(servers.Relay); host != "" || strings.TrimSpace(servers.Relay) == "" {
		if host == "" {
			host = policyHostOf(servers.IDServer)
		}
		if host != "" {
			checks = append(checks, policyCheck{id: checkRelay, title: f.label + " uses no relay of someone else's",
				description: "The options file " + f.options + " names no relay server but " + host + " (none means the ID server's host).",
				rationale:   "A relay of someone else's carries the session's traffic.",
				remediation: "Clear the relay server in the client's network settings, or set it to " + host + ".",
				condition:   "none",
				rules: []string{"f:" + f.options + " -> " + `r:^\s*relay-server\s*=\s*` + quoteChars + `[^\x22\x27\s]` + " && " +
					`!r:^\s*relay-server\s*=\s*` + quoteChars + q(host) + `(:\d{1,5})?` + quoteChars + `\s*$`}})
		}
	}
	if k := strings.TrimSpace(servers.Key); policyKey.MatchString(k) {
		value := q(strings.TrimSuffix(k, "=")) + `=?`
		rule := "f:" + f.options + " -> " + opt("key", value)
		where := "the options file " + f.options
		if f.install != "" {
			rule = "f:" + f.install + " -> " + install("key", value)
			where = "the install-time file " + f.install
		}
		checks = append(checks, policyCheck{id: checkKey, title: f.label + " checks this installation's key",
			description: "The key in " + where + " is this installation's public key.",
			rationale:   "Without the server's key the client can't tell this installation's servers from someone else's.",
			remediation: "Join the device to this installation again.",
			condition:   "all", rules: []string{rule}})
	}
	if f.unattended && t.Unattended != nil && !*t.Unattended {
		checks = append(checks, policyCheck{id: checkUnattended, title: f.label + " lets nobody in by its permanent password",
			description: "The device's access policy in NeoDesk switches unattended access off: the client asks for the one-time password only, or lets sessions in by Allow only, or has no permanent password.",
			rationale:   "A permanent password lets a session in without anyone at the device.",
			remediation: "In the client's security settings, use the one-time password only, or remove the permanent password.",
			condition:   "any",
			rules: []string{"f:" + f.options + " -> " + opt("verification-method", "use-temporary-password"),
				"f:" + f.options + " -> " + opt("approve-mode", "click"),
				"not f:" + f.secrets + " -> " + `r:^\s*password\s*=\s*` + quoteChars + `[^\x22\x27]`}})
	}
	if t.OS == "linux" && t.Format != "deb" && t.Format != "rpm" {
		f.packages = nil
	}
	if m := policyVersion.FindStringSubmatch(strings.TrimSpace(minVersion)); m != nil && (f.uninstall != "" || len(f.packages) > 0) {
		major, minor, patch := trimZeros(m[1]), trimZeros(m[2]), trimZeros(m[3])
		var sources []string
		if f.uninstall != "" {
			sources = append(sources, "r:"+f.uninstall+" -> DisplayVersion -> ")
		}
		var rules []string
		for _, src := range sources {
			rules = append(rules, src+`n:^(\d+)\. compare > `+major, src+`n:^`+major+`\.(\d+)\. compare > `+minor,
				src+`n:^`+major+`\.`+minor+`\.(\d+) compare >= `+patch)
		}
		for _, p := range f.packages {
			// The package manager's own line: "<name>\t<version>" from
			// dpkg-query, "<name>-<version>-<release>.<arch>" from rpm
			cmd, sep := "c:dpkg-query -W "+p, `\s+`
			if t.Format == "rpm" {
				cmd, sep = "c:rpm -q "+p, `-`
			}
			rules = append(rules, cmd+` -> n:^`+q(p)+sep+`(\d+)\. compare > `+major,
				cmd+` -> n:^`+q(p)+sep+major+`\.(\d+)\. compare > `+minor,
				cmd+` -> n:^`+q(p)+sep+major+`\.`+minor+`\.(\d+) compare >= `+patch)
		}
		v := major + "." + minor + "." + patch
		checks = append(checks, policyCheck{id: checkVersion, title: f.label + " is version " + v + " or newer",
			description: "The installed client is not older than the minimum version set on the Wazuh connection in NeoDesk.",
			rationale:   "Older clients lack fixes the installation asks for.",
			remediation: "Update the client to version " + v + " or newer.",
			condition:   "any", rules: rules})
	}
	if len(checks) == 0 {
		return nil, ErrNoPolicyFor
	}
	requirements := []string{"f:" + f.options}
	if f.install != "" {
		requirements = append(requirements, "f:"+f.install)
	}
	body := policyText("", f.label, requirements, checks)
	sum := sha256.Sum256([]byte(body))
	name := "neodesk-client-" + hex.EncodeToString(sum[:4]) + ".yml"
	content := policyText(name, f.label, requirements, checks)
	full := sha256.Sum256([]byte(content))
	return &ClientPolicy{Name: name, SHA256: hex.EncodeToString(full[:]), Content: content}, nil
}

func trimZeros(n string) string {
	v, _ := strconv.Atoi(n)
	return strconv.Itoa(v)
}

// policyText is the policy's YAML. name "" leaves the file line out: the
// text the name's hash is taken of.
func policyText(name, label string, requirements []string, checks []policyCheck) string {
	var b strings.Builder
	line := func(indent int, key, value string) {
		fmt.Fprintf(&b, "%s%s: %s\n", strings.Repeat(" ", indent), key, value)
	}
	b.WriteString("# Generated by NeoDesk for this installation. Changes are replaced.\n")
	b.WriteString("policy:\n")
	line(2, "id", yamlQuote(SCAPolicyID))
	if name != "" {
		line(2, "file", yamlQuote(name))
	}
	line(2, "name", yamlQuote("NeoDesk client settings ("+label+")"))
	line(2, "description", yamlQuote("Checks that "+label+" on this device uses this installation's servers and follows its settings."))
	line(2, "regex_type", yamlQuote("pcre2"))
	b.WriteString("requirements:\n")
	line(2, "title", yamlQuote(label+" is installed"))
	line(2, "description", yamlQuote("The policy runs where the client's files are."))
	line(2, "condition", "any")
	b.WriteString("  rules:\n")
	for _, r := range requirements {
		b.WriteString("    - " + yamlQuote(r) + "\n")
	}
	b.WriteString("checks:\n")
	for _, c := range checks {
		fmt.Fprintf(&b, "  - id: %d\n", c.id)
		line(4, "title", yamlQuote(c.title))
		line(4, "description", yamlQuote(c.description))
		line(4, "rationale", yamlQuote(c.rationale))
		line(4, "remediation", yamlQuote(c.remediation))
		line(4, "condition", c.condition)
		b.WriteString("    rules:\n")
		for _, r := range c.rules {
			b.WriteString("      - " + yamlQuote(r) + "\n")
		}
	}
	return b.String()
}

// clientServers are this installation's servers, empty when not known.
func (s *Service) clientServers(ctx context.Context) ClientServers {
	if s.o.ClientServers == nil {
		return ClientServers{}
	}
	return s.o.ClientServers(ctx)
}

// productOf is the policy's product for a client's product SKU, "" for
// one it has none for. The Companion's earlier SKU was neodesk-support
// (api/fleet_targets.go isCompanionSKU).
func productOf(sku string) string {
	switch sku {
	case ProductDesktop, ProductHeadless:
		return sku
	case ProductCompanion, "neodesk-support":
		return ProductCompanion
	}
	return ""
}

// accessPolicyOf is the device's access policy as the policy reads it:
// nil without one (or without the table), else whether it allows
// unattended access.
func (s *Service) accessPolicyOf(ctx context.Context, deviceID string) *bool {
	var on bool
	if err := s.o.DB.QueryRow(ctx, `SELECT unattended_enabled FROM access_policies WHERE peer_id = ?`, deviceID).Scan(&on); err != nil {
		return nil
	}
	return &on
}

// devicePolicy is the policy the connection's jobs carry for a device:
// nil when the connection's switch is off, the device's system or
// product has none, or nothing of this installation fits a check.
func (s *Service) devicePolicy(ctx context.Context, c *Connection, deviceID, osText string) *ClientPolicy {
	if !c.SCAPolicy {
		return nil
	}
	t := PolicyTarget{OS: osFamily(osText), Product: productOf(s.deviceProduct(deviceID)), Unattended: s.accessPolicyOf(ctx, deviceID),
		Format: linuxFormat(osText)}
	p, err := GeneratePolicy(s.clientServers(ctx), c.ClientMinVersion, t)
	if err != nil {
		return nil
	}
	return p
}

// deviceProduct is the product SKU of the device's verified identity, ""
// when it can't be read.
func (s *Service) deviceProduct(deviceID string) string {
	if s.fleet == nil {
		return ""
	}
	facts, err := s.fleet.Facts([]string{deviceID})
	if err != nil {
		return ""
	}
	return facts[deviceID].Product
}

// policyWarnings are the connection's policy warnings while its switch is
// on; none while it is off.
func (s *Service) policyWarnings(ctx context.Context, c *Connection) []string {
	if !c.SCAPolicy {
		return []string{}
	}
	return PolicyWarnings(s.clientServers(ctx), c.ClientMinVersion)
}

// HandPolicy is the policy for an agent NeoDesk doesn't manage, for the
// system os and the product: without an access policy, so without the
// unattended-access check. ErrNoPolicyFor for a kind NeoDesk makes none
// for, or when nothing of this installation fits a check.
func (s *Service) HandPolicy(ctx context.Context, c *Connection, os, product, format string) (*ClientPolicy, error) {
	if os != "windows" && os != "linux" {
		return nil, ErrNoPolicyFor
	}
	return GeneratePolicy(s.clientServers(ctx), c.ClientMinVersion, PolicyTarget{OS: os, Product: product, Format: format})
}

// ReasonPolicy is why a device gets a job while its agent is fine: the
// policy file it reports is not the one it should have.
const ReasonPolicy = "policy"

// policyDiffers reports whether the device's report names another policy
// than it should have. The report must say (a client that doesn't name
// its policy is never judged by it), come from an agent NeoDesk manages,
// and be newer than the device's last job, which may have placed the
// right one already.
func policyDiffers(f rolloutFacts) bool {
	r := f.Report
	if r == nil || r.Policy == nil || !r.Managed || *r.Policy == f.WantPolicy {
		return false
	}
	return f.Job == nil || f.ReportMS > f.Job.UpdatedMS
}

// policyNames are the names of the policies the devices should have,
// by device: none while the connection's switch is off. One policy is
// generated per kind of device.
func (s *Service) policyNames(ctx context.Context, c *Connection, ids, osTexts []string, fleet map[string]FleetFacts) map[string]string {
	out := map[string]string{}
	if !c.SCAPolicy || len(ids) == 0 {
		return out
	}
	access := map[string]bool{}
	_ = inSets(ids, func(marks string, args []any) error {
		rows, err := s.o.DB.Query(ctx, `SELECT peer_id, unattended_enabled FROM access_policies WHERE peer_id IN (`+marks+`)`, args...)
		if err != nil {
			// A server without the table has no access policies
			return nil
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var on bool
			if rows.Scan(&id, &on) == nil {
				access[id] = on
			}
		}
		return nil
	})
	servers := s.clientServers(ctx)
	names := map[string]string{}
	for i, id := range ids {
		t := PolicyTarget{OS: osFamily(osTexts[i]), Product: productOf(fleet[id].Product), Format: linuxFormat(osTexts[i])}
		if on, ok := access[id]; ok {
			t.Unattended = &on
		}
		key := fmt.Sprintf("%s|%s|%s|%v", t.OS, t.Product, t.Format, t.Unattended != nil)
		if t.Unattended != nil {
			key += fmt.Sprint(*t.Unattended)
		}
		name, ok := names[key]
		if !ok {
			if p, err := GeneratePolicy(servers, c.ClientMinVersion, t); err == nil {
				name = p.Name
			}
			names[key] = name
		}
		out[id] = name
	}
	return out
}
