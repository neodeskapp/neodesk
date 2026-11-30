package api

import (
	"context"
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
