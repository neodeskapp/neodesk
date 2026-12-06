package auth

import (
	"bytes"
	"encoding/base64"
	"image"
	"image/png"
	"strings"
	"testing"
)

func dataURL(mime string, raw []byte) string {
	return "data:" + mime + ";base64," + base64.StdEncoding.EncodeToString(raw)
}

func testPNG(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := png.Encode(&buf, image.NewRGBA(image.Rect(0, 0, 4, 4))); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// The smallest lossless WebP: a 1x1 picture.
var testWebP = []byte("RIFF\x1a\x00\x00\x00WEBPVP8L\x0d\x00\x00\x00\x2f\x00\x00\x00\x10\x07\x10\x11\x11\x88\x88\xfe\x07\x00")

const testSVG = `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><rect width="16" height="16" rx="3" fill="#0b1f33"/></svg>`

// The type comes from the bytes, whatever the data URL declares, and the
// stored value is a data URL of that type.
func TestButtonIconTypeFromContent(t *testing.T) {
	pngBytes := testPNG(t)
	for _, c := range []struct {
		name, value, want string
	}{
		{"png", dataURL("image/png", pngBytes), dataURL("image/png", pngBytes)},
		{"png declared as svg", dataURL("image/svg+xml", pngBytes), dataURL("image/png", pngBytes)},
		{"webp", dataURL("image/webp", testWebP), dataURL("image/webp", testWebP)},
		{"webp declared as text", dataURL("text/plain", testWebP), dataURL("image/webp", testWebP)},
		{"svg", dataURL("image/svg+xml", []byte(testSVG)), dataURL("image/svg+xml", []byte(testSVG))},
		{"svg declared as png", dataURL("image/png", []byte(testSVG)), dataURL("image/svg+xml", []byte(testSVG))},
		{"svg with a byte order mark", dataURL("image/svg+xml", []byte("\xef\xbb\xbf"+testSVG)), dataURL("image/svg+xml", []byte("\xef\xbb\xbf"+testSVG))},
		{"base64 without padding", "data:image/png;base64," + base64.RawStdEncoding.EncodeToString(pngBytes), dataURL("image/png", pngBytes)},
		{"empty removes", "", ""},
		{"spaces remove", "  ", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := NormalizeButtonIcon(c.value)
			if err != nil {
				t.Fatalf("refused: %v (%s)", err, err.Code)
			}
			if got != c.want {
				t.Errorf("got %.80q, want %.80q", got, c.want)
			}
		})
	}
}

// What is no SVG, PNG or WebP image is refused, also under an image type.
func TestButtonIconRefusesOtherContent(t *testing.T) {
	gif := []byte("GIF89a\x01\x00\x01\x00\x00\x00\x00;")
	jpeg := []byte("\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01")
	for _, c := range []struct {
		name, value, code string
	}{
		{"html named svg", dataURL("image/svg+xml", []byte(`<html><body><script>alert(1)</script></body></html>`)), "icon_type"},
		{"xhtml with svg inside", dataURL("image/svg+xml", []byte(`<html xmlns="http://www.w3.org/1999/xhtml"><svg xmlns="http://www.w3.org/2000/svg"/></html>`)), "icon_type"},
		{"svg without its namespace", dataURL("image/svg+xml", []byte(`<svg viewBox="0 0 1 1"/>`)), "icon_type"},
		{"svg with a doctype", dataURL("image/svg+xml", []byte(`<!DOCTYPE svg [<!ENTITY x "y">]><svg xmlns="http://www.w3.org/2000/svg"/>`)), "icon_type"},
		{"svg with a stylesheet instruction", dataURL("image/svg+xml", []byte(`<?xml-stylesheet href="https://evil.example/x.css"?><svg xmlns="http://www.w3.org/2000/svg"/>`)), "icon_type"},
		{"broken xml", dataURL("image/svg+xml", []byte(`<svg xmlns="http://www.w3.org/2000/svg"><g></svg>`)), "icon_type"},
		{"two roots", dataURL("image/svg+xml", []byte(`<svg xmlns="http://www.w3.org/2000/svg"/><svg xmlns="http://www.w3.org/2000/svg"/>`)), "icon_type"},
		{"latin-1 svg", dataURL("image/svg+xml", []byte(`<?xml version="1.0" encoding="ISO-8859-1"?><svg xmlns="http://www.w3.org/2000/svg"/>`)), "icon_type"},
		{"svg with a script", dataURL("image/svg+xml", []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`)), "icon_script"},
		{"svg with a namespaced script", dataURL("image/svg+xml", []byte(`<svg xmlns="http://www.w3.org/2000/svg" xmlns:h="http://www.w3.org/1999/xhtml"><h:SCRIPT>alert(1)</h:SCRIPT></svg>`)), "icon_script"},
		{"svg with an event handler", dataURL("image/svg+xml", []byte(`<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>`)), "icon_script"},
		{"svg with foreignObject", dataURL("image/svg+xml", []byte(`<svg xmlns="http://www.w3.org/2000/svg"><foreignObject><p>x</p></foreignObject></svg>`)), "icon_script"},
		{"svg with a javascript link", dataURL("image/svg+xml", []byte(`<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><a xlink:href=" JavaScript:alert(1)"><rect/></a></svg>`)), "icon_script"},
		{"gif", dataURL("image/png", gif), "icon_type"},
		{"jpeg", dataURL("image/png", jpeg), "icon_type"},
		{"png signature only", dataURL("image/png", []byte("\x89PNG\r\n\x1a\n")), "icon_type"},
		{"riff that is no webp", dataURL("image/webp", []byte("RIFF\x04\x00\x00\x00WAVEfmt ")), "icon_type"},
		{"plain text", dataURL("image/svg+xml", []byte("hello")), "icon_type"},
		{"no data url", "https://id.example.org/icon.svg", "icon_type"},
		{"data url without base64", "data:image/svg+xml," + testSVG, "icon_type"},
		{"broken base64", "data:image/png;base64,***", "icon_type"},
		{"empty data", "data:image/png;base64,", "icon_type"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := NormalizeButtonIcon(c.value)
			if err == nil {
				t.Fatalf("taken as %.60q", got)
			}
			if err.Code != c.code || err.Field != "button_icon" {
				t.Errorf("refused as %s/%s, want button_icon/%s", err.Field, err.Code, c.code)
			}
		})
	}
}

// An icon of up to MaxButtonIconBytes is taken; one byte more is refused
// with the limit in the text.
func TestButtonIconSizeCap(t *testing.T) {
	head := `<svg xmlns="http://www.w3.org/2000/svg">`
	tail := `</svg>`
	fill := func(n int) []byte {
		return []byte(head + "<!--" + strings.Repeat("x", n-len(head)-len(tail)-7) + "-->" + tail)
	}
	if got := len(fill(MaxButtonIconBytes)); got != MaxButtonIconBytes {
		t.Fatalf("test file is %d bytes", got)
	}
	if _, err := NormalizeButtonIcon(dataURL("image/svg+xml", fill(MaxButtonIconBytes))); err != nil {
		t.Errorf("an icon at the limit is refused: %v", err)
	}
	_, err := NormalizeButtonIcon(dataURL("image/svg+xml", fill(MaxButtonIconBytes+1)))
	if err == nil || err.Code != "icon_size" {
		t.Fatalf("an icon over the limit: %v", err)
	}
	if err.Text != "64 kB" || err.Error() != "Pick an image of at most 64 kB." {
		t.Errorf("text %q, error %q", err.Text, err.Error())
	}
	huge := "data:image/png;base64," + strings.Repeat("A", 4*MaxButtonIconBytes)
	if _, err := NormalizeButtonIcon(huge); err == nil || err.Code != "icon_size" {
		t.Errorf("a huge value: %v", err)
	}
}

// The OIDC check takes the icon in the shape it is stored in, also while
// single sign-on is off.
func TestCheckOIDCConfigNormalizesTheIcon(t *testing.T) {
	cfg := &OIDCConfig{ButtonIcon: dataURL("image/svg+xml", testPNG(t))}
	if err := CheckOIDCConfig(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(cfg.ButtonIcon, "data:image/png;base64,") {
		t.Errorf("icon kept as %.40q", cfg.ButtonIcon)
	}
	cfg = &OIDCConfig{ButtonIcon: dataURL("image/svg+xml", []byte("<html/>"))}
	if err := CheckOIDCConfig(t.Context(), cfg); err == nil || err.Field != "button_icon" {
		t.Errorf("an HTML icon passes the check: %v", err)
	}
}
