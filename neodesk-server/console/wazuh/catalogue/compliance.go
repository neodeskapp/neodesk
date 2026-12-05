package catalogue

// The sets of compliance tags rows take, one per kind of thing a row
// records. A row names one set; a new set is added here when no set
// fits, and its tags must be in the vocabulary TestComplianceTagsAreKnown
// lists. Each set says why each control fits. A control goes only where
// the event shows what the control is about: PCI DSS 10.2.1 needs access
// to cardholder data, which no NeoDesk event establishes, so no row has
// it; 10.2.6 only marks the start and stop of an audit log itself.
var (
	// Routine work no requirement asks to log: appearance, tickets,
	// chat, alert rules, reports, answers of devices.
	tNone = Compliance{}

	// An event an organisation logs for which no more specific control
	// fits: a request made while viewing as another account, a restart,
	// a recording that could not start.
	//   HIPAA 164.312(b): audit controls.
	//   NIST AU-2: among the events logged.
	tLogged = Compliance{
		HIPAA:     []string{"164.312.b"},
		NIST80053: []string{"AU.2"},
	}

	// An account authenticated: a sign-in, a test sign-in, an approved
	// sign-in of NeoDesk Desktop.
	//   PCI 10.2.5: use of identification and authentication mechanisms.
	//   GDPR IV 32.2: logging access is part of the security of processing.
	//   HIPAA 164.312(b): audit controls; 164.312(d): person authentication.
	//   NIST AU-2: sign-ins are among the events an organisation logs.
	//   TSC CC6.1: logical access controls.
	tAuthOK = Compliance{
		PCIDSS:    []string{"10.2.5"},
		GDPR:      []string{"IV_32.2"},
		HIPAA:     []string{"164.312.b", "164.312.d"},
		NIST80053: []string{"AU.2"},
		TSC:       []string{"CC6.1"},
	}

	// A sign-in that is not finished: it waits for the second factor.
	//   PCI 10.2.5, HIPAA 164.312(d), NIST AU-2, TSC CC6.1 as for a
	//   sign-in; nothing was accessed yet, so no GDPR tag.
	tAuthStep = Compliance{
		PCIDSS:    []string{"10.2.5"},
		HIPAA:     []string{"164.312.d"},
		NIST80053: []string{"AU.2"},
		TSC:       []string{"CC6.1"},
	}

	// A console session that ended: signed out, expired, replaced, cut
	// by the session limit or a network rule, ended by an admin.
	//   HIPAA 164.312(b): audit controls.
	//   NIST AC-12: session termination.
	//   TSC CC6.1: logical access controls.
	tSessionEnd = Compliance{
		HIPAA:     []string{"164.312.b"},
		NIST80053: []string{"AC.12"},
		TSC:       []string{"CC6.1"},
	}

	// A sign-in that failed, was refused or was denied.
	//   PCI 10.2.4: invalid logical access attempts.
	//   HIPAA 164.308(a)(5)(ii)(C): log-in monitoring.
	//   NIST AC-7: unsuccessful logon attempts.
	//   TSC CC6.1: logical access; CC7.2: monitoring for anomalies.
	tAuthFail = Compliance{
		PCIDSS:    []string{"10.2.4"},
		HIPAA:     []string{"164.308.a.5.ii.C", "164.312.b"},
		NIST80053: []string{"AC.7"},
		TSC:       []string{"CC6.1", "CC7.2"},
	}

	// A change to how an account signs in: password, two factor,
	// passkeys, recovery codes, API tokens, email address, sign-in
	// requirements.
	//   PCI 10.2.5: changes to identification and authentication mechanisms.
	//   HIPAA 164.312(d): person authentication.
	//   NIST IA-5: authenticator management.
	//   TSC CC6.1: logical access controls.
	tAuthChange = Compliance{
		PCIDSS:    []string{"10.2.5"},
		HIPAA:     []string{"164.312.d"},
		NIST80053: []string{"IA.5"},
		TSC:       []string{"CC6.1"},
	}

	// Accounts and groups made, renamed, disabled, unlocked or deleted,
	// and accounts joining or leaving an organization.
	//   PCI 10.2.5: creation, deletion and changes of accounts.
	//   HIPAA 164.312(a)(1): access control.
	//   NIST AC-2: account management.
	//   TSC CC6.2: registration and authorization of users.
	tAccount = Compliance{
		PCIDSS:    []string{"10.2.5"},
		HIPAA:     []string{"164.312.a.1"},
		NIST80053: []string{"AC.2"},
		TSC:       []string{"CC6.2"},
	}

	// What an account may do changed: roles, permissions, console
	// access, membership of a tenant.
	//   PCI 10.2.5: elevation of privileges and changes to accounts with
	//   administrative privileges.
	//   HIPAA 164.312(a)(1): access control.
	//   NIST AC-2: account management; AC-6: least privilege.
	//   TSC CC6.3: role-based access.
	tPrivilege = Compliance{
		PCIDSS:    []string{"10.2.5"},
		HIPAA:     []string{"164.312.a.1"},
		NIST80053: []string{"AC.2", "AC.6"},
		TSC:       []string{"CC6.3"},
	}

	// An admin viewing the console as another account: started,
	// extended, ended.
	//   PCI 10.2.2: actions taken with administrative privileges.
	//   HIPAA 164.312(b): audit controls.
	//   NIST AC-6: least privilege, which asks that the use of privileged
	//   functions is logged.
	//   TSC CC6.3: role-based access.
	tImpersonation = Compliance{
		PCIDSS:    []string{"10.2.2"},
		HIPAA:     []string{"164.312.b"},
		NIST80053: []string{"AC.6"},
		TSC:       []string{"CC6.3"},
	}

	// The audit log exported.
	//   PCI 10.2.3: access to all audit trails.
	//   HIPAA 164.312(b): audit controls.
	//   NIST AU-9: protection of audit information.
	tAuditExport = Compliance{
		PCIDSS:    []string{"10.2.3"},
		HIPAA:     []string{"164.312.b"},
		NIST80053: []string{"AU.9"},
	}

	// The audit log's hash chain checked.
	//   PCI 10.2.3: access to all audit trails.
	//   HIPAA 164.312(b): audit controls.
	//   NIST AU-9: protection of audit information.
	//   TSC CC7.2: the check monitors the trail's integrity.
	tAuditCheck = Compliance{
		PCIDSS:    []string{"10.2.3"},
		HIPAA:     []string{"164.312.b"},
		NIST80053: []string{"AU.9"},
		TSC:       []string{"CC7.2"},
	}

	// How long the audit log keeps its entries.
	//   PCI 10.7: retention of audit trail history.
	//   HIPAA 164.312(b): audit controls.
	//   NIST AU-11: audit record retention.
	tAuditRetention = Compliance{
		PCIDSS:    []string{"10.7"},
		HIPAA:     []string{"164.312.b"},
		NIST80053: []string{"AU.11"},
	}

	// The server started or stopped. The server events log starts and
	// stops with it; these are its first and last entries.
	//   PCI 10.2.6: initialization and stopping of the audit logs.
	//   HIPAA 164.312(b): audit controls.
	//   TSC CC7.2: monitoring.
	tServer = Compliance{
		PCIDSS: []string{"10.2.6"},
		HIPAA:  []string{"164.312.b"},
		TSC:    []string{"CC7.2"},
	}

	// The server changed: updated, restored, a service controlled, its
	// session secret replaced.
	//   PCI 10.2.2: actions taken with administrative privileges.
	//   NIST CM-3: configuration change control.
	//   TSC CC8.1: change management.
	tChange = Compliance{
		PCIDSS:    []string{"10.2.2"},
		NIST80053: []string{"CM.3"},
		TSC:       []string{"CC8.1"},
	}

	// Backups deleted, pruned or restored by an admin, or their
	// retention changed.
	//   PCI 10.2.2: actions taken with administrative privileges.
	//   NIST CP-9: system backup.
	//   TSC A1.2: backup and recovery for availability.
	tBackup = Compliance{
		PCIDSS:    []string{"10.2.2"},
		NIST80053: []string{"CP.9"},
		TSC:       []string{"A1.2"},
	}

	// A backup made, by an admin's download or by the schedule: one
	// action for both until #876 splits them, so no admin-action tag.
	//   NIST CP-9: system backup.
	//   TSC A1.2: backup and recovery for availability.
	tBackupMade = Compliance{
		NIST80053: []string{"CP.9"},
		TSC:       []string{"A1.2"},
	}

	// A security setting of the server, changed by an administrator.
	//   PCI 10.2.2: actions taken with administrative privileges.
	//   GDPR IV 32.2: the measures that secure processing.
	//   NIST CM-3: configuration change control.
	//   TSC CC8.1: change management.
	tConfig = Compliance{
		PCIDSS:    []string{"10.2.2"},
		GDPR:      []string{"IV_32.2"},
		NIST80053: []string{"CM.3"},
		TSC:       []string{"CC8.1"},
	}

	// A remote session that gives someone interactive access to a device
	// or to the server.
	//   GDPR IV 32.2: logging access to systems that process personal data.
	//   HIPAA 164.312(b): audit controls.
	//   NIST AC-17: remote access.
	//   TSC CC6.1: logical access controls.
	tSession = Compliance{
		GDPR:      []string{"IV_32.2"},
		HIPAA:     []string{"164.312.b"},
		NIST80053: []string{"AC.17"},
		TSC:       []string{"CC6.1"},
	}

	// Recorded or personal data read or handed out: a recording watched
	// or downloaded, files and the clipboard of a device, an export of
	// personal data.
	//   GDPR IV 32.2: logging access to personal data.
	//   HIPAA 164.312(b): audit controls.
	//   TSC CC6.1: logical access controls.
	tData = Compliance{
		GDPR:  []string{"IV_32.2"},
		HIPAA: []string{"164.312.b"},
		TSC:   []string{"CC6.1"},
	}

	// How long personal data is kept: recordings deleted, expired or put
	// on hold, an account erased.
	//   GDPR II 5.1.e: storage limitation.
	//   HIPAA 164.312(b): audit controls.
	tRetention = Compliance{
		GDPR:  []string{"II_5.1.e"},
		HIPAA: []string{"164.312.b"},
	}

	// Removable media used on a device: a USB drive plugged in, a disc
	// put in.
	//   HIPAA 164.310(d)(1): device and media controls.
	//   NIST MP-7: media use.
	//   TSC CC6.7: restricts moving information to removable media.
	tMedia = Compliance{
		HIPAA:     []string{"164.310.d.1"},
		NIST80053: []string{"MP.7"},
		TSC:       []string{"CC6.7"},
	}

	// A device joined or was removed: an object of the system created or
	// deleted.
	//   PCI 10.2.7: creation and deletion of system-level objects.
	//   NIST CM-8: system component inventory.
	//   TSC CC6.1: logical access controls.
	tDevice = Compliance{
		PCIDSS:    []string{"10.2.7"},
		NIST80053: []string{"CM.8"},
		TSC:       []string{"CC6.1"},
	}

	// A device's identity or inventory entry changed, or it asked to
	// join: id, name, a pending or refused join, an onboarding code.
	//   NIST CM-8: system component inventory.
	//   TSC CC6.1: logical access controls.
	tDeviceChange = Compliance{
		NIST80053: []string{"CM.8"},
		TSC:       []string{"CC6.1"},
	}

	// Who may reach a device: bans, access policies, device groups,
	// remote targets, delegations, organizations.
	//   HIPAA 164.312(a)(1): access control.
	//   NIST AC-3: access enforcement.
	//   TSC CC6.1: logical access controls.
	tDeviceAccess = Compliance{
		HIPAA:     []string{"164.312.a.1"},
		NIST80053: []string{"AC.3"},
		TSC:       []string{"CC6.1"},
	}

	// The secrets that open a device, changed, shown or used: device
	// passwords, saved sign-ins, device tokens, credentials of remote
	// targets.
	//   PCI 10.2.5: use of and changes to authentication mechanisms.
	//   HIPAA 164.312(d): person or entity authentication.
	//   NIST IA-5: authenticator management.
	//   TSC CC6.1: logical access controls.
	tDeviceCredential = Compliance{
		PCIDSS:    []string{"10.2.5"},
		HIPAA:     []string{"164.312.d"},
		NIST80053: []string{"IA.5"},
		TSC:       []string{"CC6.1"},
	}

	// Work sent to devices: fleet tasks, commands, settings rolled out.
	//   PCI 10.2.2: actions taken with administrative privileges.
	//   NIST CM-3: configuration change control.
	//   TSC CC8.1: change management.
	tFleet = Compliance{
		PCIDSS:    []string{"10.2.2"},
		NIST80053: []string{"CM.3"},
		TSC:       []string{"CC8.1"},
	}

	// An invalid attempt to get access that the server refused: a
	// refused token, registration, connection or file.
	//   PCI 10.2.4: invalid logical access attempts.
	//   HIPAA 164.312(b): audit controls.
	//   NIST SI-4: system monitoring.
	//   TSC CC7.2: monitoring for anomalies.
	tDetect = Compliance{
		PCIDSS:    []string{"10.2.4"},
		HIPAA:     []string{"164.312.b"},
		NIST80053: []string{"SI.4"},
		TSC:       []string{"CC7.2"},
	}

	// Something the server noticed that is no access attempt: a session
	// seen from a new address, a stale relay report, a rate limit before
	// any credential was checked.
	//   HIPAA 164.312(b): audit controls.
	//   NIST SI-4: system monitoring.
	//   TSC CC7.2: monitoring for anomalies.
	tMonitor = Compliance{
		HIPAA:     []string{"164.312.b"},
		NIST80053: []string{"SI.4"},
		TSC:       []string{"CC7.2"},
	}
)
