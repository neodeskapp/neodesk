package httpx

import (
	"strings"
	"testing"
)

// The page of a folder's redirect ends with the "Powered by NeoDesk" line
// when the server's pages carry the badge, and is the page it always was
// otherwise.
func TestHTMLDocumentPoweredBy(t *testing.T) {
	const plain = "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Redirecting</title>\n</head>\n<body>\n<pre>Redirecting to /docs/</pre>\n</body>\n</html>\n"
	if got := htmlDocument("Redirecting", "Redirecting to /docs/", false); got != plain {
		t.Errorf("without the badge the page changed:\n%q", got)
	}
	got := htmlDocument("Redirecting", "Redirecting to /docs/", true)
	const line = `<p class="nd-powered-by"><a href="https://neode.sk" rel="noopener noreferrer">Powered by NeoDesk</a>, https://neode.sk</p>`
	if want := strings.Replace(plain, "</pre>\n", "</pre>\n"+line+"\n", 1); got != want {
		t.Errorf("with the badge:\n%q\nwant\n%q", got, want)
	}
}
