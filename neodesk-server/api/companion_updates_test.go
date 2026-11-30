package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// An installed Companion learns of its update only in the sealed answer
// to its verified heartbeat, with what it said about itself handed to the
// console; a plain heartbeat that names a kind gets nothing.
func TestCompanionUpdateOnlyInTheSealedHeartbeat(t *testing.T) {
	srv, deviceID, deviceUUID, priv, responsePub, responsePriv := newConnectionModeFixture(t)
	var asked []CompanionUpdateQuery
	srv.SetCompanionUpdates(func(_ context.Context, q CompanionUpdateQuery) *CompanionUpdate {
		asked = append(asked, q)
		if q.Version == "0.0.15" {
			return nil
		}
		return &CompanionUpdate{Kind: q.Kind, Version: "0.0.15", Base: "/api/companion-update/embedded/" + q.Bundle + "/"}
	})
	identity := func(version string) map[string]any {
		body := desktopIdentity(deviceID, deviceUUID, "normal")
		body["product_sku"] = "neodesk-companion"
		body["companion_kind"] = "embedded"
		body["companion_version"] = version
		body["companion_bundle"] = " prof1 "
		return body
	}

	raw, _ := json.Marshal(identity("0.0.14"))
	req := httptest.NewRequest(http.MethodPost, "/api/heartbeat", bytes.NewReader(raw))
	req.RemoteAddr = "198.51.100.10:1234"
	rec := httptest.NewRecorder()
	srv.handleClientHeartbeat(rec, req)
	if bytes.Contains(rec.Body.Bytes(), []byte("companion_update")) || len(asked) != 0 {
		t.Fatalf("the plain answer carries an update (%d asks): %s", len(asked), rec.Body.String())
	}

	sealed := openSealedHeartbeat(t, srv, postHeartbeat(t, srv, deviceID, deviceUUID,
		sealClientHeartbeat(t, srv, deviceID, priv, 1, identity("0.0.14"), responsePub)), responsePriv)
	got, _ := json.Marshal(sealed["companion_update"])
	if string(got) != `{"base":"/api/companion-update/embedded/prof1/","kind":"embedded","version":"0.0.15"}` {
		t.Fatalf("sealed companion_update: %s", got)
	}
	if len(asked) != 1 || asked[0] != (CompanionUpdateQuery{DeviceID: deviceID, Kind: "embedded", Version: "0.0.14", Bundle: "prof1"}) {
		t.Fatalf("asked %+v", asked)
	}

	// Up to date: no update in the answer
	sealed = openSealedHeartbeat(t, srv, postHeartbeat(t, srv, deviceID, deviceUUID,
		sealClientHeartbeat(t, srv, deviceID, priv, 2, identity("0.0.15"), responsePub)), responsePriv)
	if _, has := sealed["companion_update"]; has {
		t.Errorf("an up-to-date Companion is offered %v", sealed["companion_update"])
	}

	// Desktop names no kind and is never asked about
	before := len(asked)
	sealed = openSealedHeartbeat(t, srv, postHeartbeat(t, srv, deviceID, deviceUUID,
		sealClientHeartbeat(t, srv, deviceID, priv, 3, desktopIdentity(deviceID, deviceUUID, "normal"), responsePub)), responsePriv)
	if _, has := sealed["companion_update"]; has || len(asked) != before {
		t.Errorf("a heartbeat without a kind: %v, %d asks", sealed["companion_update"], len(asked)-before)
	}

	// Without the console nobody answers
	srv.SetCompanionUpdates(nil)
	sealed = openSealedHeartbeat(t, srv, postHeartbeat(t, srv, deviceID, deviceUUID,
		sealClientHeartbeat(t, srv, deviceID, priv, 4, identity("0.0.14"), responsePub)), responsePriv)
	if _, has := sealed["companion_update"]; has {
		t.Errorf("an update without the console: %v", sealed["companion_update"])
	}
}
