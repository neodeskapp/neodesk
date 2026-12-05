package catalogue

// The sets of compliance tags rows take, one per kind of thing a row
// records. A row names one set; a new set is added here when no set
// fits, and its tags must be in the vocabulary TestComplianceTagsAreKnown
// lists. Each set says why each control fits.
var (
	// Routine work no requirement asks to log: appearance, tickets,
	// chat, alert rules, reports.
	tNone = Compliance{}

	// A sign-in or sign-out that went through, or a console session
	// that ended.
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
	// passkeys, recovery codes, email address, sign-in requirements.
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

	// Accounts and groups made, changed, disabled or deleted, and
	// accounts joining or leaving an organization.
	//   PCI 10.2.5: creation and deletion of accounts.
	//   HIPAA 164.312(a)(1): access control.
	//   NIST AC-2: account management.
	//   TSC CC6.2: registration and authorization of users.
	tAccount = Compliance{
		PCIDSS:    []string{"10.2.5"},
		HIPAA:     []string{"164.312.a.1"},
		NIST80053: []string{"AC.2"},
		TSC:       []string{"CC6.2"},
	}

	// What an account may do: roles, permissions, console access,
	// acting as another account.
	//   PCI 10.2.2: actions taken with administrative privileges; 10.2.5:
	//   elevation of privileges.
	//   HIPAA 164.312(a)(1): access control.
	//   NIST AC-2: account management; AC-6: least privilege.
	//   TSC CC6.3: role-based access.
	tPrivilege = Compliance{
		PCIDSS:    []string{"10.2.2", "10.2.5"},
		HIPAA:     []string{"164.312.a.1"},
		NIST80053: []string{"AC.2", "AC.6"},
		TSC:       []string{"CC6.3"},
	}

	// The audit log read: exported or its chain checked.
	//   PCI 10.2.3: access to all audit trails.
	//   HIPAA 164.312(b): audit controls.
	//   NIST AU-9: protection of audit information.
	//   TSC CC7.2: monitoring.
	tAuditRead = Compliance{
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

	// Delivery of events to another system stopped.
	//   PCI 10.2.6: stopping or pausing of audit logs.
	//   NIST AU-6: audit record review, which the receiving system does.
	//   TSC CC7.2: monitoring.
	tForwarding = Compliance{
		PCIDSS:    []string{"10.2.6"},
		NIST80053: []string{"AU.6"},
		TSC:       []string{"CC7.2"},
	}

	// The server started or stopped, and its audit logging with it.
	//   PCI 10.2.6: initialization and stopping of the audit logs.
	//   HIPAA 164.312(b): audit controls.
	//   TSC CC7.2: monitoring.
	tServer = Compliance{
		PCIDSS: []string{"10.2.6"},
		HIPAA:  []string{"164.312.b"},
		TSC:    []string{"CC7.2"},
	}

	// The server changed: updated, restored, restarted, a service
	// controlled.
	//   PCI 10.2.2: actions taken with administrative privileges.
	//   NIST CM-3: configuration change control.
	//   TSC CC8.1: change management.
	tChange = Compliance{
		PCIDSS:    []string{"10.2.2"},
		NIST80053: []string{"CM.3"},
		TSC:       []string{"CC8.1"},
	}

	// Backups made, downloaded, deleted or restored.
	//   PCI 10.2.2: actions taken with administrative privileges.
	//   NIST CP-9: system backup.
	//   TSC A1.2: backup and recovery for availability.
	tBackup = Compliance{
		PCIDSS:    []string{"10.2.2"},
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
	// or to the server, which may hold the data the requirements protect.
	//   PCI 10.2.1: individual access to cardholder data.
	//   GDPR IV 32.2: logging access to systems that process personal data.
	//   HIPAA 164.312(b): audit controls.
	//   NIST AC-17: remote access.
	//   TSC CC6.1: logical access controls.
	tSession = Compliance{
		PCIDSS:    []string{"10.2.1"},
		GDPR:      []string{"IV_32.2"},
		HIPAA:     []string{"164.312.b"},
		NIST80053: []string{"AC.17"},
		TSC:       []string{"CC6.1"},
	}

	// Access to recorded or personal data: recordings, files on devices,
	// exports and erasure of personal data.
	//   PCI 10.2.1: individual access to cardholder data.
	//   GDPR IV 32.2: logging access to personal data.
	//   HIPAA 164.312(b): audit controls.
	//   TSC CC6.1: logical access controls.
	tData = Compliance{
		PCIDSS: []string{"10.2.1"},
		GDPR:   []string{"IV_32.2"},
		HIPAA:  []string{"164.312.b"},
		TSC:    []string{"CC6.1"},
	}

	// A device joined, left, was banned or changed its identity.
	//   PCI 10.2.7: creation and deletion of system-level objects.
	//   HIPAA 164.310(d)(1): device and media controls.
	//   NIST CM-8: system component inventory.
	//   TSC CC6.1: logical access controls.
	tDevice = Compliance{
		PCIDSS:    []string{"10.2.7"},
		HIPAA:     []string{"164.310.d.1"},
		NIST80053: []string{"CM.8"},
		TSC:       []string{"CC6.1"},
	}

	// Who may reach a device and with what: device passwords, saved
	// sign-ins, tokens, access policies, device groups.
	//   PCI 10.2.5: changes to authentication mechanisms.
	//   HIPAA 164.312(a)(1): access control.
	//   NIST AC-3: access enforcement.
	//   TSC CC6.1: logical access controls.
	tDeviceAccess = Compliance{
		PCIDSS:    []string{"10.2.5"},
		HIPAA:     []string{"164.312.a.1"},
		NIST80053: []string{"AC.3"},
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

	// Something the server refused or detected that may be an attack.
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
)
