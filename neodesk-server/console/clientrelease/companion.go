package clientrelease

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/neodeskapp/neodesk/neodesk-server/console/companionreleases"
)

// Quick support hands out NeoDesk Companion: started without being
// installed it runs the quick support session, and the person can keep it
// installed afterwards. Its packages come from the Companion's releases
// of the client fork (tag companion-v<version>, support-v<version> before
// the rename), whose manifest.json lists every file with its SHA-256 and
// is signed with the key the console's Companion release import checks
// (manifest.sig; NEODESK_COMPANION_RELEASE_PUBLIC_KEY, else the built-in
// one). A system the Companion's release has no package for gets the
// package of NeoDesk Desktop's release, as before, and so does every
// system while no Companion release can be used. Invites (join codes)
// hand out Desktop.

// track is one line of releases the cache follows: Desktop's, checked
// with SHA256SUMS and its signature, or the Companion's, checked with its
// signed manifest.
type track struct {
	name string
	// dir is the cache's folder below the data folder.
	dir string
	// meta and sig are the release's files that list the checksums and
	// sign them.
	meta, sig string
}

var (
	desktopTrack   = &track{name: "client", dir: "client-releases", meta: SumsFile, sig: SignatureFile}
	companionTrack = &track{name: "Companion", dir: "companion-releases", meta: "manifest.json", sig: "manifest.sig"}
)

// companionAsset matches the generic Companion's file of a system in a
// release, under the name since the rename and the one before:
// neodesk-companion-generic-<platform>.<ext>, neodesk-support-generic-...
func companionAsset(platform, ext string) *regexp.Regexp {
	return regexp.MustCompile(`^neodesk-(?:companion|support)-generic-` + regexp.QuoteMeta(platform) + `\.` + regexp.QuoteMeta(ext) + `$`)
}

// matchCompanionAsset returns the quick support package a file of a
// Companion release is; its version is the release tag's.
func matchCompanionAsset(name, tag string) (Package, string, bool) {
	for _, p := range Packages {
		if p.companion != nil && p.companion.MatchString(name) {
			return p, companionVersion(tag), true
		}
	}
	return Package{}, "", false
}

// companionVersion is the version a Companion release's tag names.
func companionVersion(tag string) string {
	for _, prefix := range []string{"companion-v", "support-v"} {
		if v, ok := strings.CutPrefix(tag, prefix); ok {
			return v
		}
	}
	return tag
}

// isCompanionRelease reports whether a tag names a Companion release.
func isCompanionRelease(tag string) bool { return companionTag(tag) && companionVersion(tag) != "" }

// matchAsset returns the package a file of the track's release is and its
// version.
func (s *Service) matchAsset(name, tag string) (Package, string, bool) {
	if s.track == companionTrack {
		return matchCompanionAsset(name, tag)
	}
	return matchAsset(name)
}

// companionSettings are the repository and the key the Companion's
// releases come with, the settings the console's release import reads.
func (s *Service) companionSettings() companionreleases.Options {
	return companionreleases.OptionsFrom("", s.opts.Getenv)
}

// EnvCompanionTag picks the Companion release quick support hands out.
const EnvCompanionTag = "NEODESK_COMPANION_RELEASE_TAG"

// readCompanionRelease reads the JSON of the Companion release to use: the
// tag EnvCompanionTag names, else the first of the repository's last 30
// releases that is no draft and no pre-release and whose tag names a
// Companion release. A server whose Desktop release is pinned
// (NEODESK_CLIENT_RELEASE_TAG) and whose Companion release is not hands
// out the pinned Desktop packages for quick support too, and asks GitHub
// for no Companion release.
func (s *Service) readCompanionRelease(ctx context.Context, repo string) ([]byte, error) {
	if tag := strings.TrimSpace(s.opts.Getenv(EnvCompanionTag)); tag != "" {
		return s.get(ctx, s.opts.APIBase+"/repos/"+repo+"/releases/tags/"+url.PathEscape(tag), maxMetadata, true)
	}
	if strings.TrimSpace(s.opts.Getenv(EnvTag)) != "" {
		return nil, fmt.Errorf("%s is pinned and %s is not set", EnvTag, EnvCompanionTag)
	}
	list, err := s.get(ctx, s.opts.APIBase+"/repos/"+repo+"/releases?per_page=30", maxReleaseList, true)
	if err != nil {
		return nil, err
	}
	var releases []json.RawMessage
	if err := json.Unmarshal(list, &releases); err != nil {
		return nil, fmt.Errorf("the release list: %w", err)
	}
	for _, r := range releases {
		var head struct {
			TagName    string `json:"tag_name"`
			Draft      bool   `json:"draft"`
			Prerelease bool   `json:"prerelease"`
		}
		if json.Unmarshal(r, &head) == nil && !head.Draft && !head.Prerelease && isCompanionRelease(head.TagName) && tagPattern.MatchString(head.TagName) {
			return r, nil
		}
	}
	return nil, fmt.Errorf("%s has no published NeoDesk Companion release", repo)
}

// checkedCompanionRelease reads the manifest of a Companion release after
// its signature verified with the Companion's key: schema 1, the
// Companion's sku under either name, and a SHA-256 for each file.
func (s *Service) checkedCompanionRelease(tag string, manifest, sig []byte) (*release, error) {
	rel := &release{tag: tag, assets: map[string]asset{}, source: "github"}
	settings := s.companionSettings()
	keyText := strings.TrimSpace(settings.PublicKey)
	if keyText == "" {
		keyText = companionreleases.DefaultPublicKey
	}
	key, err := base64.StdEncoding.DecodeString(keyText)
	signature, sigErr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil || sigErr != nil || len(key) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize ||
		!ed25519.Verify(ed25519.PublicKey(key), manifest, signature) {
		return nil, fmt.Errorf("the signature of the manifest of release %s does not verify", tag)
	}
	rel.verified = true
	var m struct {
		SchemaVersion int    `json:"schema_version"`
		SKU           string `json:"sku"`
		Assets        []struct {
			Name   string `json:"name"`
			SHA256 string `json:"sha256"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(manifest, &m); err != nil {
		return nil, fmt.Errorf("the manifest of release %s: %w", tag, err)
	}
	if m.SchemaVersion != 1 || !companionreleases.IsSKU(m.SKU) {
		return nil, fmt.Errorf("the manifest of release %s is no NeoDesk Companion manifest", tag)
	}
	rel.sums = map[string]string{}
	for _, a := range m.Assets {
		sum := strings.ToLower(a.SHA256)
		if _, err := hex.DecodeString(sum); err != nil || len(sum) != 64 || a.Name == "" || strings.ContainsAny(a.Name, `/\`) {
			continue
		}
		rel.sums[a.Name] = sum
	}
	return rel, nil
}

// checkedTrackRelease checks a release's checksum file against its
// signature the way its track does.
func (s *Service) checkedTrackRelease(tag string, meta, sig []byte) (*release, error) {
	if s.track == companionTrack {
		return s.checkedCompanionRelease(tag, meta, sig)
	}
	return s.checkedRelease(tag, meta, sig, true)
}

// supportOffers are the quick support packages: the Companion's where its
// release has one, Desktop's for the other systems.
func (s *Service) supportOffers(ctx context.Context) ([]Offer, error) {
	companion, cErr := s.companion.release(ctx)
	desktop, dErr := s.release(ctx)
	if cErr != nil && dErr != nil {
		return nil, dErr
	}
	var out []Offer
	for _, p := range Packages {
		if !p.For(KindSupport) {
			continue
		}
		if companion != nil {
			if a, ok := companion.assets[p.key()]; ok {
				out = append(out, Offer{Package: p, Version: a.version, Size: a.size})
				continue
			}
		}
		if desktop != nil {
			if a, ok := desktop.assets[p.key()]; ok {
				out = append(out, Offer{Package: p, Version: a.version, Size: a.size})
			}
		}
	}
	return out, nil
}

// companionPackage is the Companion's copy of a quick support package,
// "" when its release has none for that system or can't be used.
func (s *Service) companionPackage(ctx context.Context, pkg Package) (string, Offer, bool) {
	rel, err := s.companion.release(ctx)
	if err != nil {
		return "", Offer{}, false
	}
	a, ok := rel.assets[pkg.key()]
	if !ok {
		return "", Offer{}, false
	}
	path, err := s.companion.ensureFile(ctx, rel, a)
	if err != nil {
		return "", Offer{}, false
	}
	return path, Offer{Package: pkg, Version: a.version, Size: a.size}, true
}
