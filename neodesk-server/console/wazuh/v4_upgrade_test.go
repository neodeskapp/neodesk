package wazuh

import (
	"net/http"
	"strings"
	"testing"
)

// The groups and the upgrade module as Wazuh 4.14.11 answered them
// (measured 2026-12-08 with a 4.14.10 agent upgraded to 4.14.11): a group
// Wazuh doesn't have is error 1710, one made twice 1711; an upgrade task
// per agent, an agent that is current refused with 1822 and a version
// above the manager's with 1823 for the whole request; the task's status
// Updating, Updated or Error; the result of an agent that restarts with
// its new version answers 1707 and one without a task 1813.
func TestV4GroupsAndUpgradesAsRecorded(t *testing.T) {
	f := newFake(t)
	s := testService(t, nil)
	c := clientOf(t, s, connect(t, s, f))
	ctx := t.Context()

	f.routes["GET /groups"] = "group_missing"
	if ok, err := c.AgentGroupExists(ctx, "nope"); ok || err != nil {
		t.Errorf("missing group: %v %v", ok, err)
	}
	f.routes["GET /groups"] = "group_exists"
	if ok, err := c.AgentGroupExists(ctx, "default"); !ok || err != nil {
		t.Errorf("group: %v %v", ok, err)
	}
	f.routes["POST /groups"] = "group_created"
	if err := c.CreateAgentGroup(ctx, "neodesk-acme"); err != nil {
		t.Errorf("made: %v", err)
	}
	f.routes["POST /groups"] = "group_create_taken"
	if err := c.CreateAgentGroup(ctx, "neodesk-acme"); err != nil {
		t.Errorf("made twice: %v", err)
	}
	if err := c.CreateAgentGroup(ctx, "../etc"); err == nil {
		t.Error("a name Wazuh doesn't take went out")
	}

	var query string
	f.handle = func(w http.ResponseWriter, r *http.Request, body []byte) bool {
		if r.URL.Path == "/agents/upgrade" {
			query = r.URL.RawQuery
		}
		return false
	}
	f.routes["PUT /agents/upgrade"] = "upgrade_created"
	tasks, err := c.UpgradeAgents(ctx, []string{"002"}, V(4, 14, 11))
	if err != nil || len(tasks) != 1 || tasks[0] != (UpgradeTask{AgentID: "002", TaskID: 1}) {
		t.Fatalf("created: %+v %v", tasks, err)
	}
	if got := query; !strings.Contains(got, "agents_list=002") || !strings.Contains(got, "upgrade_version=4.14.11") ||
		strings.Contains(got, "force") {
		t.Errorf("query %q", got)
	}
	f.routes["PUT /agents/upgrade"] = "upgrade_refused_current"
	tasks, err = c.UpgradeAgents(ctx, []string{"002"}, V(4, 14, 11))
	if err != nil || len(tasks) != 1 || tasks[0].Refused != 1822 || tasks[0].TaskID != 0 {
		t.Errorf("refused: %+v %v", tasks, err)
	}
	f.routes["PUT /agents/upgrade"] = "upgrade_refused_above"
	if _, err := c.UpgradeAgents(ctx, []string{"002"}, V(4, 14, 12)); err == nil {
		t.Error("a version above the manager's was taken")
	}
	if _, err := c.UpgradeAgents(ctx, []string{"000"}, V(4, 14, 11)); err == nil {
		t.Error("the manager's own agent went out")
	}

	for name, want := range map[string]UpgradeResult{
		"upgrade_result_updating": {AgentID: "002", TaskID: 3, State: UpgradeRunning},
		"upgrade_result_updated":  {AgentID: "002", TaskID: 3, State: UpgradeUpdated},
		"upgrade_result_error":    {AgentID: "002", TaskID: 3, State: UpgradeFailed},
		"upgrade_result_inactive": {AgentID: "002", State: UpgradeFailed, Missing: 1707},
		"upgrade_result_none":     {AgentID: "001", State: UpgradeFailed, Missing: 1813},
	} {
		f.routes["GET /agents/upgrade_result"] = name
		got, err := c.UpgradeResults(ctx, []string{want.AgentID})
		if err != nil || len(got) != 1 || got[0] != want {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
}

