package ndcli

import (
	"bytes"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// In the NeoDesk image, a sign-in saved where no volume keeps it is lost
// at the next update (#604). login still saves it, and says why it won't
// last and what to do: sign in as root, whose folder the compose file
// mounts as the volume neodesk-cli, or get that compose file. On the
// volume, or outside the image, it says nothing.
func TestLoginInTheContainerSaysWhenTheSignInIsLost(t *testing.T) {
	f := newFake(t)
	f.answer = func(*http.Request) (int, string) {
		return 200, `{"success":true,"data":{"api_token":{"id":"abcdefghijkm","name":"ci","hint":"ndt_abcdefghijkm_…"},"account":{"username":"ann","role":"admin"},"permissions":[],"full":true}}`
	}
	root := t.TempDir()
	rootConfig := filepath.Join(root, "root", ".config")            // root's config folder
	userConfig := filepath.Join(root, "home", "neodesk", ".config") // the neodesk user's
	volume := filepath.Join(rootConfig, "neodesk")
	kernel := []string{"/", "/proc", "/sys", "/dev", "/dev/shm", "/sys/fs/cgroup"}
	data := filepath.Join(root, "opt", "neodesk", "data")

	cases := []struct {
		name       string
		image      bool
		configDir  string
		mounts     []string
		wantAdvice string // "" for no note
	}{
		{"root with the volume", true, rootConfig, append([]string{volume, data}, kernel...), ""},
		{"root without the volume", true, rootConfig, append([]string{data}, kernel...), "add that volume to your compose file"},
		{"another user", true, userConfig, append([]string{volume, data}, kernel...), "Sign in as root instead"},
		{"another user with a volume of its own", true, userConfig, append([]string{volume, filepath.Join(userConfig, "neodesk")}, kernel...), ""},
		{"outside the image", false, userConfig, kernel, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env := map[string]string{}
			if c.image {
				env[containerVolumeEnv] = volume
			}
			var out, errOut bytes.Buffer
			e := &Env{
				Stdin: strings.NewReader(testToken + "\n"), Stdout: &out, Stderr: &errOut,
				Getenv:        func(k string) string { return env[k] },
				UserConfigDir: func() (string, error) { return c.configDir, nil },
				Terminal:      func(any) bool { return false },
				Version:       "test",
				MountPoints:   func() ([]string, error) { return c.mounts, nil },
			}
			if code := Main([]string{"login", "--url", f.srv.URL}, e); code != ExitOK {
				t.Fatalf("login: exit %d: %s", code, errOut.String())
			}
			saved, err := loadConfig(filepath.Join(c.configDir, "neodesk", "config.json"))
			if err != nil || saved.Token != testToken {
				t.Fatalf("the sign-in was not saved: %+v, %v", saved, err)
			}
			note := errOut.String()
			if c.wantAdvice == "" {
				if note != "" {
					t.Errorf("a note where the sign-in lasts: %s", note)
				}
				return
			}
			if !strings.Contains(note, "lost when the container is made new") || !strings.Contains(note, c.wantAdvice) {
				t.Errorf("the note does not say it is lost and %q: %s", c.wantAdvice, note)
			}
		})
	}
}

func TestMountPointsAreUnescaped(t *testing.T) {
	if got := unescapeMount(`/mnt/my\040share\134x`); got != `/mnt/my share\x` {
		t.Errorf("unescapeMount: %q", got)
	}
	if got := unescapeMount(`/a\04`); got != `/a\04` {
		t.Errorf("a short escape: %q", got)
	}
	if _, err := os.Stat("/proc/self/mountinfo"); err == nil {
		mounts, err := mountPoints()
		if err != nil || len(mounts) == 0 || mounts[0] == "" {
			t.Errorf("mountPoints: %v, %v", mounts, err)
		}
	}
}
