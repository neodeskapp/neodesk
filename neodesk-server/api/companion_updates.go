package api

import (
	"context"
	"net/http"
	"strings"
)

// CompanionUpdateQuery is what an installed Companion's verified heartbeat
// says about it: its id, its kind (generic or embedded), the Companion
// version it runs and, embedded, its profile.
type CompanionUpdateQuery struct {
	DeviceID string
	Kind     string
	Version  string
	Bundle   string
}

// CompanionUpdate is the update a Companion can take: the kind, the
// version, and the path below the client API where its manifest.json,
// manifest.sig and packages are. The Companion checks all of them against
// a key compiled into it and takes only a higher version, so the answer
// only tells it where to look.
type CompanionUpdate struct {
	Kind    string `json:"kind"`
	Version string `json:"version"`
	Base    string `json:"base"`
}

// SetCompanionUpdates names who answers a Companion's heartbeat with its
// update (the console, which imports the releases and builds the
// embedded profiles); nil for nobody.
func (s *Server) SetCompanionUpdates(fn func(context.Context, CompanionUpdateQuery) *CompanionUpdate) {
	if fn == nil {
		s.companionUpdates.Store(nil)
		return
	}
	s.companionUpdates.Store(&fn)
}

// companionUpdate is the update for the heartbeat body, nil when the
// device names no kind or nobody answers.
func (s *Server) companionUpdate(ctx context.Context, deviceID string, body clientHeartbeatRequest) *CompanionUpdate {
	kind := strings.TrimSpace(body.CompanionKind)
	if kind == "" {
		return nil
	}
	fn := s.companionUpdates.Load()
	if fn == nil {
		return nil
	}
	return (*fn)(ctx, CompanionUpdateQuery{
		DeviceID: deviceID,
		Kind:     kind,
		Version:  strings.TrimSpace(body.CompanionVersion),
		Bundle:   strings.TrimSpace(body.CompanionBundle),
	})
}

// The options a NeoDesk app takes from the server for its updates (the
// client's SERVER_MANAGED_OPTIONS): whether it installs updates by itself
// (Y or N) and its update channel (stable or beta).
const (
	optionAllowAutoUpdate = "allow-auto-update"
	optionUpdateChannel   = "update-channel"
)

// updatePolicyOptions turns the update policy of the device's organization
// into those options: Install updates automatically into
// allow-auto-update, Update channel Stable or Beta into update-channel.
// The channel Development builds has no counterpart in the apps and is left
// out, as is a setting the policy doesn't set; the app keeps its own value
// then.
func (s *Server) updatePolicyOptions(deviceID string) map[string]string {
	out := map[string]string{}
	if s == nil || s.db == nil {
		return out
	}
	orgID, err := s.db.GetDeviceOrgID(deviceID)
	if err != nil || orgID == "" {
		return out
	}
	policies, _ := s.orgPoliciesOf(orgID)
	update, _ := policies["update"].(map[string]interface{})
	if auto, ok := update["auto_update"].(bool); ok {
		if auto {
			out[optionAllowAutoUpdate] = "Y"
		} else {
			out[optionAllowAutoUpdate] = "N"
		}
	}
	if channel, ok := update["channel"].(string); ok && (channel == "stable" || channel == "beta") {
		out[optionUpdateChannel] = channel
	}
	return out
}

// companionUpdatePrefix is where the update files are, below the API.
const companionUpdatePrefix = "/api/companion-update/"

// SetCompanionUpdateFiles names the handler of the update files (the
// console's), which the API port serves to every caller: a Companion
// whose API address is this port takes its update from here. nil serves
// none.
func (s *Server) SetCompanionUpdateFiles(h http.Handler) {
	if h == nil {
		s.companionFiles.Store(nil)
		return
	}
	s.companionFiles.Store(&h)
}
