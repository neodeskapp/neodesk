package wazuh

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/integrations"
)

// Targets of a connection: Wazuh's API and its indexer.
const (
	TargetAPI     = "api"
	TargetIndexer = "indexer"
)

// maxAnswer is the most of an answer that is read.
const maxAnswer = 16 << 20

// requestTimeout is how long one request may take.
const requestTimeout = 30 * time.Second

// RequestError is a request Wazuh answered with an error, or did not
// answer. Its message names what Wazuh said, never an address with its
// query or a credential.
type RequestError struct {
	Target string
	// Status is the HTTP status, 0 when there was no answer.
	Status int
	// Code is Wazuh's error number, 0 when there is none.
	Code    int
	Message string
}

func (e *RequestError) Error() string {
	where := "Wazuh's API"
	if e.Target == TargetIndexer {
		where = "Wazuh's indexer"
	}
	if e.Status == 0 {
		return where + ": " + e.Message
	}
	return fmt.Sprintf("%s answered %d: %s", where, e.Status, e.Message)
}

// Denied reports whether err is a 401 or 403 of Wazuh.
func Denied(err error) bool {
	var re *RequestError
	return errors.As(err, &re) && (re.Status == http.StatusUnauthorized || re.Status == http.StatusForbidden)
}

// CertPool reads PEM CA certificates; nil for none, which means the
// system's.
func CertPool(caPEM string) (*x509.CertPool, error) {
	if strings.TrimSpace(caPEM) == "" {
		return nil, nil
	}
	pool := x509.NewCertPool()
	rest := []byte(caPEM)
	n := 0
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, errors.New("the CA certificates hold something other than certificates")
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("a CA certificate can't be read: %v", err)
		}
		pool.AddCert(c)
		n++
	}
	if n == 0 || strings.TrimSpace(string(rest)) != "" {
		return nil, errors.New("the CA certificates are not PEM certificates")
	}
	return pool, nil
}

// endpoint is one target of a connection: its address, its HTTP client
// through the guard with the connection's CA certificates, and the
// connection's bucket and metrics.
type endpoint struct {
	target     string
	connection string
	base       *url.URL
	http       *http.Client
	bucket     *bucket
	metrics    *metrics
}

func newEndpoint(target, connection, rawURL string, guard *integrations.Guard, roots *x509.CertPool, b *bucket, m *metrics) (*endpoint, error) {
	u, err := guard.CheckURL(rawURL)
	if err != nil {
		return nil, err
	}
	c := guard.HTTPClient(requestTimeout)
	if tr, ok := c.Transport.(*http.Transport); ok {
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	}
	return &endpoint{target: target, connection: connection, base: u, http: c, bucket: b, metrics: m}, nil
}

// answer is what a target answered.
type answer struct {
	Status int
	Body   []byte
}

// send makes one request: it waits for the budget, sends, and reads the
// answer. An error is returned only when there was no answer; the caller
// reads the status and counts the result.
func (e *endpoint) send(ctx context.Context, method, path string, query url.Values, body any, auth func(*http.Request)) (*answer, error) {
	waited, err := e.bucket.Wait(ctx)
	e.metrics.wait(e.connection, waited)
	if err != nil {
		return nil, &RequestError{Target: e.target, Message: "gave up waiting for the connection's request budget"}
	}
	u := *e.base
	u.Path = strings.TrimSuffix(u.Path, "/") + path
	u.RawQuery = query.Encode()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if auth != nil {
		auth(req)
	}
	res, err := e.http.Do(req)
	if err != nil {
		e.metrics.request(e.connection, e.target, ResultError)
		return nil, &RequestError{Target: e.target, Message: plainNetError(err)}
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer))
	if err != nil {
		e.metrics.request(e.connection, e.target, ResultError)
		return nil, &RequestError{Target: e.target, Message: "the answer broke off: " + plainNetError(err)}
	}
	return &answer{Status: res.StatusCode, Body: data}, nil
}

func (e *endpoint) count(result string) { e.metrics.request(e.connection, e.target, result) }

// plainNetError is a request's error without the address, which can hold
// a query.
func plainNetError(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	if integrations.IsBlocked(err) {
		return err.Error()
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "no answer in time"
	}
	return err.Error()
}
