package catalogue

// The sets of compliance tags rows take, one per kind of thing a row
// records. A row names one set; a new set is added here when no set
// fits, and its tags must be in the vocabulary TestComplianceTagsAreKnown
// lists.
var (
	// Routine work no requirement asks to log: appearance, tickets,
	// chat, alert rules, reports.
	tNone = Compliance{}

	// A sign-in, sign-out or session of the console that went through.
	tAuthOK = Compliance{
		PCIDSS:    []string{"10.2.5"},
		GDPR:      []string{"IV_32.2"},
		HIPAA:     []string{"164.312.b", "164.312.d"},
		NIST80053: []string{"AU.14"},
		TSC:       []string{"CC6.8", "CC7.2"},
	}

	// A sign-in that failed or was refused.
	tAuthFail = Compliance{
		PCIDSS:    []string{"10.2.4", "10.2.5"},
		GDPR:      []string{"IV_35.7.d", "IV_32.2"},
		HIPAA:     []string{"164.312.b"},
		NIST80053: []string{"AU.14", "AC.7"},
		TSC:       []string{"CC6.1", "CC6.8", "CC7.2", "CC7.3"},
	}

	// A change to how an account signs in: password, two factor,
	// passkeys, email address.
	tAuthChange = Compliance{
		PCIDSS:    []string{"10.2.5"},
		GDPR:      []string{"IV_32.2"},
		HIPAA:     []string{"164.312.b", "164.312.d"},
		NIST80053: []string{"AC.2"},
		TSC:       []string{"CC6.1"},
	}

	// Accounts, roles, groups and what they may do.
	tAccount = Compliance{
		PCIDSS:    []string{"10.2.5"},
		GDPR:      []string{"IV_32.2"},
		HIPAA:     []string{"164.312.a.1", "164.312.b"},
		NIST80053: []string{"AC.2", "AC.6"},
		TSC:       []string{"CC6.2", "CC6.3"},
	}

	// The audit log itself: read, exported, its retention.
	tAudit = Compliance{
		PCIDSS:    []string{"10.2.3", "10.2.6"},
		HIPAA:     []string{"164.312.b"},
		NIST80053: []string{"AU.9"},
		TSC:       []string{"CC7.2"},
	}

	// A security setting of the server, done by an administrator.
	tConfig = Compliance{
		PCIDSS:    []string{"10.2.2"},
		GDPR:      []string{"IV_32.2"},
		HIPAA:     []string{"164.312.b"},
		NIST80053: []string{"CM.3"},
		TSC:       []string{"CC8.1"},
	}

	// The server started, stopped, restarted, updated or restored.
	tServer = Compliance{
		PCIDSS: []string{"10.2.6"},
		HIPAA:  []string{"164.312.b"},
		TSC:    []string{"CC7.2", "CC8.1"},
	}

	// A remote session that gives someone interactive access to a
	// device, which may hold the data the requirements protect.
	tSession = Compliance{
		PCIDSS:    []string{"10.2.1"},
		GDPR:      []string{"IV_32.2"},
		HIPAA:     []string{"164.312.b"},
		NIST80053: []string{"AC.17", "AU.14"},
		TSC:       []string{"CC6.1", "CC7.2"},
	}

	// Access to recorded or personal data: recordings, files on devices,
	// exports of personal data.
	tData = Compliance{
		PCIDSS: []string{"10.2.1"},
		GDPR:   []string{"IV_32.2"},
		HIPAA:  []string{"164.312.b"},
		TSC:    []string{"CC6.1"},
	}

	// A device joined, left, was banned or changed its identity.
	tDevice = Compliance{
		PCIDSS:    []string{"10.2.7"},
		HIPAA:     []string{"164.312.b"},
		NIST80053: []string{"CM.8"},
		TSC:       []string{"CC6.1"},
	}

	// Who may reach a device and with what: device passwords, saved
	// sign-ins, tokens, access policies.
	tDeviceAccess = Compliance{
		PCIDSS:    []string{"10.2.5"},
		HIPAA:     []string{"164.312.a.1", "164.312.b"},
		NIST80053: []string{"AC.3"},
		TSC:       []string{"CC6.1"},
	}

	// Work sent to devices: fleet tasks, commands, settings rolled out.
	tFleet = Compliance{
		PCIDSS:    []string{"10.2.2"},
		HIPAA:     []string{"164.312.b"},
		NIST80053: []string{"CM.3"},
		TSC:       []string{"CC8.1"},
	}

	// Something the server refused or detected that may be an attack.
	tDetect = Compliance{
		PCIDSS:    []string{"10.2.4"},
		GDPR:      []string{"IV_35.7.d"},
		HIPAA:     []string{"164.312.b"},
		NIST80053: []string{"SI.4"},
		TSC:       []string{"CC7.2", "CC7.3"},
	}
)
