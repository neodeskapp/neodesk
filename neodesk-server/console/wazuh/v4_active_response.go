package wazuh

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"sort"
)

// Wazuh 4.x's active response through its API: the manager's commands
// are the <command> blocks of its configuration (GET
// /manager/configuration?section=command), and PUT /active-response runs
// one on an agent. A command is sent as "!<executable>": by its name
// Wazuh runs only commands an <active-response> block of the manager
// enables (error 1652 otherwise), which the stock configuration has none
// of. Wazuh 5 removed that API: the capability active_response ends
// before 5.0.

// ARManagerCommand is a <command> of the manager: its name and the
// executable it runs on the agent.
type ARManagerCommand struct {
	Name       string
	Executable string
}

// arCommandName is a command name NeoDesk takes from the manager: text
// from Wazuh is data, and a name of any other form is left out.
var arCommandName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

func (c *v4) ActiveResponseCommands(ctx context.Context) ([]ARManagerCommand, error) {
	q := url.Values{}
	q.Set("section", "command")
	env, err := c.call(ctx, http.MethodGet, "/manager/configuration", q, nil, false)
	if err != nil {
		return nil, err
	}
	var d struct {
		Items []struct {
			Command []struct {
				Name       string `json:"name"`
				Executable string `json:"executable"`
			} `json:"command"`
		} `json:"affected_items"`
	}
	if err := json.Unmarshal(env.Data, &d); err != nil {
		return nil, &RequestError{Target: TargetAPI, Kind: KindInvalid, Status: http.StatusOK, Message: "the manager's commands can't be read"}
	}
	seen := map[string]bool{}
	var out []ARManagerCommand
	for _, item := range d.Items {
		for _, cmd := range item.Command {
			if arCommandName.MatchString(cmd.Name) && arCommandName.MatchString(cmd.Executable) && !seen[cmd.Name] {
				seen[cmd.Name] = true
				out = append(out, ARManagerCommand{Name: cmd.Name, Executable: cmd.Executable})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (c *v4) RunActiveResponse(ctx context.Context, agentID, executable string, data map[string]string) error {
	if !agentIDPattern.MatchString(agentID) || agentID == v4ManagerAgent || !arCommandName.MatchString(executable) {
		return &RequestError{Target: TargetAPI, Kind: KindInvalid, Message: "the agent or command is not one NeoDesk sends"}
	}
	q := url.Values{}
	q.Set("agents_list", agentID)
	body := map[string]any{"command": "!" + executable, "arguments": []string{}}
	if len(data) > 0 {
		body["alert"] = map[string]any{"data": data}
	}
	env, err := c.call(ctx, http.MethodPut, "/active-response", q, body, false)
	if err != nil {
		return err
	}
	var d itemsData
	if json.Unmarshal(env.Data, &d) != nil {
		return &RequestError{Target: TargetAPI, Kind: KindInvalid, Status: http.StatusOK, Message: "Wazuh's answer can't be read"}
	}
	if len(d.Failed) > 0 || d.Total < 1 {
		code := 0
		if len(d.Failed) > 0 {
			code = d.Failed[0].Error.Code
		}
		msg := v4Codes[code]
		if msg == "" {
			msg = "Wazuh did not send the command to the agent."
		}
		return &RequestError{Target: TargetAPI, Kind: KindFailed, Status: http.StatusOK, Code: code, Message: msg}
	}
	return nil
}
