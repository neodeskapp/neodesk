package chat

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/goapi"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
)

// slowInsertAPI stores a message as the API server does, tells the event
// bus at once and answers the relay only after delay, as a busy server
// does (the API server publishes the event before it answers).
type slowInsertAPI struct {
	db     *store.DB
	events chan *goapi.Object
	delay  time.Duration
}

func (a *slowInsertAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/chat/messages") {
		w.WriteHeader(500)
		return
	}
	var m map[string]string
	body, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(body, &m)
	id, err := a.db.Insert(r.Context(), `INSERT INTO chat_messages (conversation_id, from_id, from_name, to_id, text) VALUES (?, ?, ?, ?, ?)`,
		m["conversation_id"], m["from_id"], m["from_name"], m["to_id"], m["text"])
	if err != nil {
		w.WriteHeader(500)
		return
	}
	a.events <- goapi.NewObject("type", "chat_message", "data", goapi.NewObject("id", fmt.Sprint(id)))
	time.Sleep(a.delay)
	_, _ = fmt.Fprintf(w, `{"id":%d}`, id)
}

// TestAnAgentDoesNotGetItsOwnMessageBack: the event of the agent's own
// message, which the API server stores, is skipped also when the API
// server answers the relay later than the event comes (the contract case
// ws-chat/agent-message once got the agent's message back on a busy CI
// runner).
func TestAnAgentDoesNotGetItsOwnMessageBack(t *testing.T) {
	storetest.EachMigrated(t, func(t *testing.T, db *store.DB) {
		relay, _ := hubRelay(t, db)
		api := &slowInsertAPI{db: db, events: make(chan *goapi.Object, 4), delay: 1200 * time.Millisecond}
		relay.relay.opts.API = goapi.New(api, goapi.WithTimeout(5*time.Second))
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			relay.relay.opts.Hub.WatchEvents(ctx, func(context.Context, string) (<-chan *goapi.Object, error) { return api.events, nil })
		}()
		defer func() { cancel(); close(api.events); <-done }()

		agent := relay.agent(t, "dev1")
		agent.takeAtLeast(1)
		agent.send(t, `{"type":"message","text":"from the agent","conversation_id":"dev1"}`)
		time.Sleep(2500 * time.Millisecond)
		for _, f := range agent.take() {
			if strings.Contains(f, `"type":"message"`) {
				t.Errorf("the agent got its own message back: %s", f)
			}
		}
		var stored int
		if err := db.QueryRow(context.Background(), `SELECT COUNT(*) FROM chat_messages WHERE text = 'from the agent'`).Scan(&stored); err != nil || stored != 1 {
			t.Errorf("stored %d, %v", stored, err)
		}
	})
}

// TestADeviceDoesNotGetItsOwnMessageBack: a message the device stored
// through the API server itself (POST /api/nd/chat/send, CDAP) reaches the
// operators of version 1 in its room when its event comes, and not the
// device's own socket of version 1, also when that socket opened before
// the event was handed on (the contract case ws-chat/agent-message as
// signed-out got the device API's message, #579).
func TestADeviceDoesNotGetItsOwnMessageBack(t *testing.T) {
	storetest.EachMigrated(t, func(t *testing.T, db *store.DB) {
		relay, _ := hubRelay(t, db)
		events := make(chan *goapi.Object, 4)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			relay.relay.opts.Hub.WatchEvents(ctx, func(context.Context, string) (<-chan *goapi.Object, error) { return events, nil })
		}()
		defer func() { cancel(); close(events); <-done }()

		agent := relay.agent(t, "dev1")
		anna := relay.open(t, "anna", "dev1")
		anna.takeType("history")
		agent.sync(t)
		agent.take()

		// The API server stores the device's message and tells the bus
		id, err := db.Insert(ctx, `INSERT INTO chat_messages (conversation_id, from_id, from_name, to_id, text) VALUES (?, ?, ?, ?, ?)`,
			"dev1", "dev1", "Front desk", "", "from the device api")
		if err != nil {
			t.Fatal(err)
		}
		events <- goapi.NewObject("type", "chat_message", "data", goapi.NewObject("id", fmt.Sprint(id)))

		got := anna.takeType("message")
		if len(got) != 1 || !strings.Contains(got[0], `"from":"dev1","from_name":"Front desk"`) || !strings.Contains(got[0], `"text":"from the device api"`) {
			t.Fatalf("the operator in the room got %q", got)
		}
		// The room's sockets get the message in one go, the agent first:
		// whatever it got comes before the answer to its hello
		agent.sync(t)
		for _, f := range agent.take() {
			if strings.Contains(f, "from the device api") {
				t.Errorf("the device got its own message back: %s", f)
			}
		}
	})
}
