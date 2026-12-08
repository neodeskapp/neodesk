package wazuh

import (
	"context"
	"net"
	"net/url"
	"regexp"
	"slices"
	"time"
)

// Wazuh's active response from NeoDesk (PLAN D3): for a device's linked
// agent, the stock commands its manager offers, each with the alert field
// it reads, run through the connection's API user. Commands a site added
// are not offered: NeoDesk can't know what they read or do.

// ARField is an alert field a command reads: kind address (srcip) or
// user (dstuser).
type ARField struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

// stockARCommands are Wazuh 4.x's stock commands NeoDesk offers, with the
// field each reads.
var stockARCommands = map[string][]ARField{
	"firewall-drop":   {{Name: "srcip", Kind: "address"}},
	"host-deny":       {{Name: "srcip", Kind: "address"}},
	"route-null":      {{Name: "srcip", Kind: "address"}},
	"win_route-null":  {{Name: "srcip", Kind: "address"}},
	"netsh":           {{Name: "srcip", Kind: "address"}},
	"disable-account": {{Name: "dstuser", Kind: "user"}},
	"restart-wazuh":   {},
}

// ARCommand is a command offered for a device.
type ARCommand struct {
	Name   string    `json:"name"`
	Fields []ARField `json:"fields"`
	// executable is what the manager runs for it
	executable string
}

// ActiveResponse is what a device's linked agent offers. State is
// available, or why not: not_linked, connection_required,
// manager_agent, awaiting_sync, unavailable (the manager's version; the
// reason says why), no_commands.
type ActiveResponse struct {
	State        string      `json:"state"`
	Reason       string      `json:"reason,omitempty"`
	ConnectionID string      `json:"connection_id,omitempty"`
	AgentID      string      `json:"agent_id,omitempty"`
	AgentName    string      `json:"agent_name,omitempty"`
	OrgID        string      `json:"-"`
	Commands     []ARCommand `json:"commands"`
}

// ARRun is a run of a command NeoDesk sent.
type ARRun struct {
	ConnectionID string `json:"connection_id"`
	ConnName     string `json:"-"`
	AgentID      string `json:"agent_id"`
	Command      string `json:"command"`
	OrgID        string `json:"-"`
}

var arUser = regexp.MustCompile(`^[A-Za-z0-9._][A-Za-z0-9._ -]{0,63}$`)

// DeviceActiveResponse reads what the device's linked agent offers, after
// the caller authorized the device.
func (s *Service) DeviceActiveResponse(ctx context.Context, deviceID, connID string) (ActiveResponse, error) {
	out := ActiveResponse{Commands: []ARCommand{}}
	c, a, _, reason, err := s.stateListLink(ctx, deviceID, connID)
	if err != nil || reason != "" {
		out.State = reason
		return out, err
	}
	out.ConnectionID, out.AgentID, out.AgentName, out.OrgID = c.ID, a.AgentID, a.Name, c.OrgID
	cl := newestClient()
	v := s.stateVersion(ctx, c, cl)
	switch {
	case a.AgentID == cl.ManagerAgent():
		out.State = "manager_agent"
		return out, nil
	case a.RegisteredMS <= 0:
		out.State = "awaiting_sync"
		return out, nil
	}
	for _, cp := range cl.Capabilities(v) {
		if cp.ID == "active_response" && !cp.Available {
			out.State, out.Reason = "unavailable", cp.Reason
			return out, nil
		}
	}
	client, err := s.clientFor(c)
	if err != nil {
		return out, err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	names, err := client.ActiveResponseCommands(ctx)
	if err != nil {
		return out, err
	}
	for _, cmd := range names {
		if fields, ok := stockARCommands[cmd.Name]; ok {
			out.Commands = append(out.Commands, ARCommand{Name: cmd.Name, Fields: append([]ARField{}, fields...), executable: cmd.Executable})
		}
	}
	out.State = "available"
	if len(out.Commands) == 0 {
		out.State = "no_commands"
	}
	return out, nil
}

// RunDeviceActiveResponse runs a stock command the device's agent offers,
// with its field checked: an address must be one a firewall rule may
// name (not loopback, unspecified or multicast, and not the Wazuh
// manager's own, which would cut the agent off its manager), a user a
// plain account name other than root.
func (s *Service) RunDeviceActiveResponse(ctx context.Context, deviceID, connID, command string, fields map[string]string) (ARRun, error) {
	offer, err := s.DeviceActiveResponse(ctx, deviceID, connID)
	if err != nil {
		return ARRun{}, err
	}
	if offer.State != "available" {
		return ARRun{}, &ARRefusal{State: offer.State, Reason: offer.Reason}
	}
	i := slices.IndexFunc(offer.Commands, func(c ARCommand) bool { return c.Name == command })
	if i < 0 {
		return ARRun{}, invalid("command", "The manager offers no such stock command.")
	}
	data := map[string]string{}
	c, err := loadConnection(ctx, s.o.DB, offer.ConnectionID)
	if err != nil {
		return ARRun{}, err
	}
	for _, f := range offer.Commands[i].Fields {
		value, err := checkARField(ctx, c, f, fields[f.Name])
		if err != nil {
			return ARRun{}, err
		}
		data[f.Name] = value
	}
	for name := range fields {
		if !slices.ContainsFunc(offer.Commands[i].Fields, func(f ARField) bool { return f.Name == name }) {
			return ARRun{}, invalid(name, "The command reads no such field.")
		}
	}
	client, err := s.clientFor(c)
	if err != nil {
		return ARRun{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := client.RunActiveResponse(ctx, offer.AgentID, offer.Commands[i].executable, data); err != nil {
		return ARRun{}, err
	}
	return ARRun{ConnectionID: c.ID, ConnName: Label(c), AgentID: offer.AgentID, Command: command, OrgID: c.OrgID}, nil
}

// ARRefusal is a device whose agent can't run a command now.
type ARRefusal struct {
	State  string
	Reason string
}

func (e *ARRefusal) Error() string {
	if e.Reason != "" {
		return e.Reason
	}
	return "Wazuh's active response is not available for this device: " + e.State
}

// managerAddress reports whether ip is an address of the connection's API
// host.
func managerAddress(ctx context.Context, c *Connection, ip net.IP) bool {
	u, err := url.Parse(c.APIURL)
	if err != nil || u.Hostname() == "" {
		return false
	}
	host := u.Hostname()
	if h := net.ParseIP(host); h != nil {
		return h.Equal(ip)
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if a.IP.Equal(ip) {
			return true
		}
	}
	return false
}

// checkARField checks a field's value for a command: an address a
// firewall rule may name (not loopback, unspecified, multicast or
// link-local, and not the Wazuh manager's own, which would cut the agent
// off its manager), or a plain account name other than root.
func checkARField(ctx context.Context, c *Connection, f ARField, value string) (string, error) {
	switch f.Kind {
	case "address":
		ip := net.ParseIP(value)
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
			return "", invalid(f.Name, "Enter an address a firewall rule may name.")
		}
		if managerAddress(ctx, c, ip) {
			return "", invalid(f.Name, "That is the Wazuh manager's address: the agent would lose its manager.")
		}
		return ip.String(), nil
	case "user":
		if !arUser.MatchString(value) || value == "root" {
			return "", invalid(f.Name, "Enter the name of an account other than root.")
		}
		return value, nil
	}
	return "", invalid(f.Name, "The command reads no such field.")
}
