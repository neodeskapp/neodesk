package api

import (
	"strings"
	"testing"
)

// The console deleted the computer: the next sealed heartbeat of the app
// under that ID says the server has no device for it, so the app asks its
// registration's status at once. A known device's answer doesn't say so,
// nor does a plain heartbeat of a stock client.
func TestAHeartbeatOfADeletedDeviceSaysTheServerDoesNotKnowIt(t *testing.T) {
	srv, deviceID, deviceUUID, priv, responsePub, _ := newConnectionModeFixture(t)
	beat := func(seq uint64) map[string]any {
		return postHeartbeat(t, srv, deviceID, deviceUUID,
			sealClientHeartbeat(t, srv, deviceID, priv, seq,
				desktopIdentity(deviceID, deviceUUID, "incoming-only"), responsePub))
	}

	if answer := beat(1); answer["enrollment"] != nil {
		t.Fatalf("a known device's answer says enrollment=%v", answer["enrollment"])
	}

	if err := srv.db.HardDeletePeer(deviceID); err != nil {
		t.Fatalf("HardDeletePeer: %v", err)
	}
	if answer := beat(2); answer["enrollment"] != "unknown" {
		t.Fatalf("answer to a deleted device's heartbeat = %v, want enrollment unknown", answer)
	}

	plain := postPlainHeartbeat(t, srv, `{"id":"`+deviceID+`","uuid":"`+deviceUUID+`"}`)
	if strings.Contains(plain, "enrollment") {
		t.Fatalf("a plain heartbeat's answer says enrollment: %s", plain)
	}
}

// Soft-deleted in the console: the same answer.
func TestAHeartbeatOfARemovedDeviceSaysTheServerDoesNotKnowIt(t *testing.T) {
	srv, deviceID, deviceUUID, priv, responsePub, _ := newConnectionModeFixture(t)
	if err := srv.db.DeletePeer(deviceID); err != nil {
		t.Fatalf("DeletePeer: %v", err)
	}
	answer := postHeartbeat(t, srv, deviceID, deviceUUID,
		sealClientHeartbeat(t, srv, deviceID, priv, 1,
			desktopIdentity(deviceID, deviceUUID, "incoming-only"), responsePub))
	if answer["enrollment"] != "unknown" {
		t.Fatalf("answer to a removed device's heartbeat = %v, want enrollment unknown", answer)
	}
}
