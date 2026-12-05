package catalogue

// row is a row as the tables write it: offset, key, category, level,
// compliance tags, description and, only for something suspicious, MITRE
// ATT&CK technique ids.
func row(offset int, key string, c Category, level int, tags Compliance, desc string, mitre ...string) def {
	return def{offset: offset, key: key, category: c, level: level, tags: tags, desc: desc, mitre: mitre}
}

// eventRows has a row per event type of integrations: every one in
// integrations.Types, and webhook.test, which the test button sends to
// the integration it tests. Offsets come from EventBlock (50 to 199).
var eventRows = []def{
	row(50, "alert.raised", Alert, 5, tNone, "Alert raised"),
	row(51, "alert.acknowledged", Alert, 3, tNone, "Alert acknowledged"),
	row(52, "device.online", Device, 3, tNone, "Device came online"),
	row(53, "device.offline", Device, 3, tNone, "Device went offline"),
	row(54, "device.deleted", Device, 5, tDevice, "Device deleted"),
	row(55, "device.id_changed", Device, 5, tDevice, "Device ID changed"),
	row(56, "device.join_requested", Device, 5, tDevice, "Device asked to join"),
	row(57, "help_request.opened", Support, 3, tNone, "Help request opened"),
	row(58, "help_request.closed", Support, 3, tNone, "Help request closed"),
	row(59, "ticket.created", Support, 3, tNone, "Ticket created"),
	row(60, "ticket.changed", Support, 3, tNone, "Ticket changed"),
	row(61, "ticket.commented", Support, 3, tNone, "Ticket commented"),
	row(62, "ticket.closed", Support, 3, tNone, "Ticket closed"),
	row(63, "session.started", Session, 3, tSession, "Remote session started"),
	row(64, "session.ended", Session, 3, tSession, "Remote session ended"),
	row(65, "quick_support.feedback", Support, 3, tNone, "Quick support feedback given"),
	row(66, "chat.waiting", Support, 3, tNone, "Chat waiting for an answer"),
	row(67, "workflow.alert", Fleet, 5, tNone, "Workflow raised an alert"),
	row(68, "workflow.message", Fleet, 3, tNone, "Workflow sent a message"),
	row(69, "audit.entry", Admin, 3, tNone, "Audit log entry"),
	row(70, "signin.succeeded", SignIn, 3, tAuthOK, "Signed in"),
	row(71, "signin.failed", SignIn, 5, tAuthFail, "Sign-in failed"),
	row(72, "signin.blocked", SignIn, 10, tAuthFail, "Sign-in blocked: account or address locked", "T1110"),
	row(73, "signin.locked_out", SignIn, 10, tAuthFail, "Locked out after failed sign-ins", "T1110"),
	row(74, "signin.second_factor_required", SignIn, 3, tAuthOK, "Sign-in waiting for the second factor"),
	row(75, "signin.second_factor_failed", SignIn, 5, tAuthFail, "Second factor of a sign-in wrong"),
	row(76, "alert.summary", Alert, 3, tNone, "Alerts recorded in quiet hours"),
	row(77, "maintenance.started", Alert, 3, tNone, "Maintenance window started"),
	row(78, "maintenance.ended", Alert, 3, tNone, "Maintenance window ended"),
	row(79, "webhook.test", Integration, 3, tNone, "Test delivery of an integration"),
}
