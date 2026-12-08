package wazuh

import "context"

// The client of a Wazuh server is chosen here, and only here, by the
// manager's major version: a v4 for Wazuh 4.x and for a server whose
// version is not known yet, a v5 for Wazuh 5.x. No file but v4.go and
// this one makes a v4 (TestOnlyTheChooserMakesV4), so no caller can walk
// around the choice.

// chooseClient is the client for a manager of version v, on base's
// addresses and users.
func chooseClient(v Version, base *v4) Client {
	if v.Major == wazuh5 {
		return &v5{base: base}
	}
	return base
}

// clientByAnswer reads the manager's version and answers the client for
// it: cl itself when it is no client of this package, or while the
// version can't be read (its next call then says why). The connection
// test asks for it before it trusts what the last test stored.
func clientByAnswer(ctx context.Context, cl Client) Client {
	base, ok := cl.(*v4)
	if !ok {
		return cl
	}
	v, _, err := base.apiVersion(ctx)
	if err != nil {
		return cl
	}
	return chooseClient(v, base)
}

// storedVersion is the version the connection's last test found; zero
// when none did.
func storedVersion(c *Connection) Version {
	v, _ := ParseVersion(c.Version)
	return v
}

// newV4 makes the 4.x client on a connection's addresses and users. It is
// the transport of every client: chooseClient decides whether it is also
// the connection's client.
func newV4(api *endpoint, tokens *tokenCache, creds credentials) *v4 {
	return &v4{api: api, tokens: tokens, creds: creds}
}

// newestClient is a client of no connection, for what doesn't depend on
// one: the newest version NeoDesk supports.
func newestClient() Client { return &v4{} }
