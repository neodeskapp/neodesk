// Package integrations is the event core of NeoDesk's outgoing
// integrations: webhooks here, and the notification channels, ticket
// sync and inventory sync built on top of it.
//
// # Events and the queue
//
// Something that happened is an Event (events.go lists the types). The
// console's own code calls Service.Emit (alerts, tickets, chat, quick
// support feedback); Service.Bridge takes what the signal and API
// servers publish on the in-process events.Bus (devices online and
// offline, join requests, help requests). Emit writes the event into
// integration_events, so a restart loses nothing that was emitted. It
// works the same on SQLite and PostgreSQL.
//
// Remote sessions come from the signal server's table
// (peer_connection_sessions) through the session feed (sessions.go): one
// session per connection (the device names the session signal handed it
// in its report), one session.started once it settled, 10 s after the
// attempt at the latest, and one session.ended however it ended (relay
// closed, the device's close report, the device offline, replaced by the
// next attempt), with the operator's address, the kind, the relay, how the
// session was let in, the recording, how long it ran and why it ended.
// The end's transport and relay are the final ones. Each event is queued
// in one transaction with its row's change, so none goes out twice.
// One instance hands them out (the session-events lease).
//
// Service.Run (on every instance of a cluster) hands each new event to
// every Sink once: a sink names the targets that want it and the service
// writes one row per target into integration_deliveries. Rows are
// claimed in the database (state and claimed_ms for events, locked_until_ms
// and locked_by for deliveries), and a unique index on sink, target and
// event keeps an event from reaching a target twice.
//
// # Deliveries
//
// A delivery is attempted until it succeeds, up to MaxAttempts times, with
// Backoff between attempts (30 s doubling to 6 h, 20 % jitter; a
// Retry-After answer can ask for longer). Each attempt records the HTTP
// status, the start of the answer (ExcerptBytes) and the error; the rows
// are the delivery log the console shows, kept for 30 days. Redeliver
// queues one again. A target that fails DisableAfterFailures times in a
// row over at least DisableAfterTime, or answers 410 Gone, is switched off
// with an audit entry and a notice in the console.
//
// The sink of the targets table ("endpoints") delivers webhooks and the
// notification channels. A webhook gets the JSON Payload (version,
// delivery id, event, server) as a POST with the headers X-NeoDesk-Event,
// X-NeoDesk-Delivery, X-NeoDesk-Timestamp and X-NeoDesk-Signature: Sign,
// an HMAC-SHA256 keyed with the webhook's secret over the timestamp, a dot
// and the body. Notification channels are Presets that turn the payload
// into a chat message (RegisterPreset); other connectors register a Sink.
//
// The event of a device carries the device's field values (package
// devicefields) under device.fields, by key, in a webhook's payload and
// in a syslog target's JSON. They are read as each delivery goes out
// (fields.go), not kept in the queue: never a restricted field, a field of
// an organization only on that organization's devices, and for a target
// scoped to an organization only the fields of the server and of that
// organization. Chat messages and CEF lines leave them out.
//
// A target gets the events it subscribes to, within its scope. A Router
// (AddRouter) names targets that get one event besides: the channels of
// the alert rule that raised an alert, the channels a workflow step
// picked. A channel can subscribe to nothing and only be named.
//
// # Syslog targets and the audit log
//
// A syslog target (syslog.go) sends events to a SIEM over TLS, TCP or UDP
// as JSON or CEF. It defaults to an RFC 5424 header and octet counting on
// TLS and TCP. Choose newline framing for receivers that read a message
// per line, such as a Wazuh 4.x manager. Choose an RFC 3164 header for
// receivers that expect a BSD syslog header with the program tag neodesk
// and a timestamp in UTC. RFC 3164 carries no time zone. Configure the
// receiver to read it as UTC if it normally assumes local time.
// UDP sends one message per datagram and stores no framing setting.
// A newline-framed message may carry at most 65000 bytes including its
// header and excluding the final LF. A bigger message fails permanently
// in the delivery log and the target can continue with the next message.
//
// An event with an explicit severity sets its syslog and CEF severity.
// An alert summary uses the highest severity among its alerts. An
// acknowledgement is informational and carries the original severity
// in event.data.severity (JSON) or cs6 (alertSeverity in CEF). CEF limits
// the escaped msg value to 1023 bytes and each of cs1 through cs6 to 4000
// bytes. Values cut at these limits end with an ellipsis.
//
// Its sink is an OrderedSink (ordered.go): each target gets its events
// in the order they were emitted, only the oldest waiting one is
// tried, and what a target that was down missed goes out once it is back.
// Event and delivery ids are time-ordered UUIDs, which gives that order.
//
// The audit feed (audit.go) turns every sealed audit entry into an event,
// in the order of the audit log's hash chain: sign-in steps as signin.*,
// the rest as audit.entry, masked as the table holds them and with their
// chain number and hashes, and with the device and organization the entry
// is about (auditlog.Refs, kept beside the chain) as the event's device
// and organization. They still go only to targets without a scope. One instance hands them out (the audit-forward
// lease), from a cursor in integration_cursors.
//
// # Secrets
//
// Signing secrets, custom headers and a preset's tokens are sealed with
// the Box (AES-256-GCM, a key file of its own next to the server's keys,
// bound to the target and field) and answered masked (Mask). A mask sent
// back keeps the stored value. The backup holds the sealed values without
// the key file. Nothing here logs a secret; errors of requests leave the
// address out, because a query can hold a token.
//
// # Outgoing addresses
//
// Every connection goes through the Guard: loopback, link-local,
// multicast, unspecified and the cloud metadata addresses are refused,
// checked on the address the dialer connects to, so redirects and names
// that resolve elsewhere are covered. Private ranges are allowed.
// Connectors that speak something other than HTTP use Guard.DialContext.
package integrations
