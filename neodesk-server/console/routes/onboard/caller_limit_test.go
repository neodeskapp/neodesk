package onboard

import "testing"

// TestTheHelperPictureLimitIsTheApps: the apps take a helper picture of at
// most 48,000 bytes (AVATAR_MAX_BYTES in neodesk-client's
// src/onboard/caller.rs, pinned there by a test of the same figure). A
// larger limit here sends pictures the apps drop; change both sides
// together.
func TestTheHelperPictureLimitIsTheApps(t *testing.T) {
	if helperAvatarMaxLen != 48_000 {
		t.Fatalf("helper picture limit = %d bytes, the apps take 48,000", helperAvatarMaxLen)
	}
}
