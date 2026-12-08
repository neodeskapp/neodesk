package main

type correlationNote struct{ catches, misses wording }

var correlationNotes = map[string]correlationNote{
	"signin.failures_from_one_address": {
		wording{"Failed passwords, sign-ins blocked by a lock and wrong second factors from one address. Different accounts at that address count together.",
			"Falsche Passwörter, durch eine Sperre blockierte Anmeldungen und falsche zweite Faktoren von einer Adresse. Verschiedene Konten an derselben Adresse zählen zusammen."},
		wording{"Failures without an address, spread across addresses or below the threshold in the window. Each IPv6 address counts on its own. Counting starts again after an alert.",
			"Fehlversuche ohne Adresse, von unterschiedlichen Adressen oder unter der Schwelle im Zeitfenster. Jede IPv6-Adresse zählt einzeln. Nach einem Alert beginnt die Zählung neu."},
	},
	"signin.success_after_failures": {
		wording{"The first successful sign-in after the required failures from the same address. The success counts toward the frequency and uses up those failures.",
			"Die erste erfolgreiche Anmeldung nach der nötigen Zahl von Fehlversuchen von derselben Adresse. Der Erfolg zählt zur Schwelle und verbraucht die gezählten Fehlversuche."},
		wording{"Successes with too few recent failures, successes from a different address and later sign-ins that would reuse the same failures.",
			"Erfolge mit zu wenigen Fehlversuchen im Zeitfenster, Erfolge von anderen Adressen und spätere Anmeldungen mit denselben Fehlversuchen."},
	},
	"device.mass_removal": {
		wording{"Repeated device deletions or bans by the same account or API token.",
			"Wiederholtes Löschen oder Sperren von Geräten durch dasselbe Konto oder API-Token."},
		wording{"Removals distributed across accounts below the threshold. A bulk deletion counts as one audit entry regardless of the number of devices.",
			"Auf mehrere Konten verteilte Aktionen unter der Schwelle. Eine Sammellöschung zählt als ein Audit-Eintrag, unabhängig von der Anzahl der Geräte."},
	},
	"session.outside_work_hours": {
		wording{"A session start on a device in `neodesk-work-hours` outside the listed hours, including weekend nights.",
			"Eine beginnende Sitzung auf einem Gerät in `neodesk-work-hours` außerhalb der angegebenen Zeiten, auch nachts am Wochenende."},
		wording{"Unlisted devices. The manager uses its local processing time and includes both boundary minutes in working hours. The critical-device rule takes priority.",
			"Geräte außerhalb der Liste. Die lokale Verarbeitungszeit des Managers gilt, einschließlich beider Grenzminuten als Arbeitszeit. Die Regel für kritische Geräte hat Vorrang."},
	},
	"session.on_weekend": {
		wording{"A session start on a device in `neodesk-work-hours` during the day on Saturday or Sunday in the manager's time zone.",
			"Eine beginnende Sitzung auf einem Gerät in `neodesk-work-hours` tagsüber am Samstag oder Sonntag in der Zeitzone des Managers."},
		wording{"Unlisted devices and public holidays on weekdays. The outside-hours rule takes weekend nights. The critical-device rule takes priority.",
			"Geräte außerhalb der Liste und Feiertage an Werktagen. Für Wochenendnächte greift die Regel für Sitzungen außerhalb der Arbeitszeit. Die Regel für kritische Geräte hat Vorrang."},
	},
	"session.critical_device": {
		wording{"Every session start on a device in `neodesk-critical-devices`, including devices also in the work-hours list.",
			"Jede beginnende Sitzung auf einem Gerät in `neodesk-critical-devices`, auch wenn das Gerät zugleich in der Arbeitszeitliste steht."},
		wording{"Devices outside the list. An empty list produces no alerts for this rule.",
			"Geräte außerhalb der Liste. Bei einer leeren Liste löst diese Regel keine Alerts aus."},
	},
	"audit.sequence_reused": {
		wording{"Two audit entries with the same sequence number and public console URL but different hashes. A restore followed by new entries can trigger this rule.",
			"Zwei Audit-Einträge mit derselben Sequenznummer und öffentlichen Konsolenadresse, aber verschiedenen Hashes. Auch eine Wiederherstellung mit anschließenden neuen Einträgen kann die Regel auslösen."},
		wording{"Identical retries, entries without a public URL, entries lost from the end of the chain without a reused number, and matches outside the time window. Counting rules at the same or a higher level can consume entries before this rule can compare them.",
			"Identische Wiederholungen, Einträge ohne öffentliche Adresse, verlorene Einträge am Ende der Kette ohne wiederverwendete Nummer und Treffer außerhalb des Zeitfensters. Zählregeln mit gleicher oder höherer Stufe können Einträge verbrauchen, bevor diese Regel sie vergleicht."},
	},
	"session.unknown_id_server": {
		wording{"A session the device let in that came through an ID server whose host is not in `neodesk-servers`. The host comes from the device audit file, without its port.",
			"Eine Sitzung, die das Gerät zugelassen hat und die über einen ID-Server kam, dessen Host nicht in `neodesk-servers` steht. Der Host stammt aus der Audit-Datei des Geräts, ohne Port."},
		wording{"Nothing until the list holds the line `neodesk:maintained`. Direct sessions to the device's own port and lines that arrive in a syslog frame.",
			"Nichts, solange die Liste die Zeile `neodesk:maintained` nicht enthält. Direkte Sitzungen an den Port des Geräts und Zeilen, die in einem Syslog-Rahmen ankommen."},
	},
	"session.unknown_relay": {
		wording{"A relayed session the device let in whose relay is not in `neodesk-servers`, also when the ID server is listed.",
			"Eine Sitzung über ein Relay, die das Gerät zugelassen hat und deren Relay nicht in `neodesk-servers` steht, auch wenn der ID-Server gelistet ist."},
		wording{"Nothing until the list holds the line `neodesk:maintained`. Peer-to-peer and direct sessions use no relay.",
			"Nichts, solange die Liste die Zeile `neodesk:maintained` nicht enthält. Peer-to-Peer- und direkte Sitzungen nutzen kein Relay."},
	},
	"device.admin_after_session": {
		wording{"Wazuh's rule 60154, a member added to the local Administrators group, on the agent of a Windows device that let in a session within the time frame before.",
			"Wazuhs Regel 60154, ein Mitglied in der lokalen Gruppe Administratoren, auf dem Agenten eines Windows-Geräts, das im Zeitfenster davor eine Sitzung zugelassen hat."},
		wording{"Changes after the time frame, on another agent, or on a manager whose ruleset leaves out rule 60154.",
			"Änderungen nach dem Zeitfenster, auf einem anderen Agenten oder auf einem Manager, dessen Regelsatz Regel 60154 weglässt."},
	},
	"device.sudo_after_session": {
		wording{"Wazuh's rule 2946, a user added to sudo, wheel or admin with usermod, on the agent of a Linux device that let in a session within the time frame before.",
			"Wazuhs Regel 2946, ein Benutzer mit usermod in sudo, wheel oder admin aufgenommen, auf dem Agenten eines Linux-Geräts, das im Zeitfenster davor eine Sitzung zugelassen hat."},
		wording{"Wazuh 4.10, which has no rule 2946. Root rights given another way, changes after the time frame or on another agent, and macOS.",
			"Wazuh 4.10, das keine Regel 2946 hat. Root-Rechte auf anderem Weg, Änderungen nach dem Zeitfenster oder auf einem anderen Agenten, und macOS."},
	},
	"device.gpasswd_after_session": {
		wording{"Wazuh's rule 2960, a user added to sudo, wheel or admin with gpasswd, on the agent of a Linux device that let in a session within the time frame before.",
			"Wazuhs Regel 2960, ein Benutzer mit gpasswd in sudo, wheel oder admin aufgenommen, auf dem Agenten eines Linux-Geräts, das im Zeitfenster davor eine Sitzung zugelassen hat."},
		wording{"Root rights given another way, changes after the time frame or on another agent, and macOS.",
			"Root-Rechte auf anderem Weg, Änderungen nach dem Zeitfenster oder auf einem anderen Agenten, und macOS."},
	},
	"device.log_cleared_after_session": {
		wording{"Wazuh's rules 63103 and 63104, a Windows event log cleared, on the agent of a device that let in a session within the time frame before.",
			"Wazuhs Regeln 63103 und 63104, ein gelöschtes Windows-Ereignisprotokoll, auf dem Agenten eines Geräts, das im Zeitfenster davor eine Sitzung zugelassen hat."},
		wording{"Linux and macOS, which have no stock rule for it, and logs cleared after the time frame.",
			"Linux und macOS, für die es keine Standardregel gibt, und Protokolle, die nach dem Zeitfenster gelöscht werden."},
	},
	"device.protection_off_after_session": {
		wording{"Wazuh's rules 62152, 62157 and 62159, Defender switched off, on the agent of a Windows device that let in a session within the time frame before.",
			"Wazuhs Regeln 62152, 62157 und 62159, Defender abgeschaltet, auf dem Agenten eines Windows-Geräts, das im Zeitfenster davor eine Sitzung zugelassen hat."},
		wording{"Other antivirus products, Linux and macOS, and protection switched off after the time frame.",
			"Andere Virenschutzprodukte, Linux und macOS, und Schutz, der nach dem Zeitfenster abgeschaltet wird."},
	},
	"device.firewall_off_after_session": {
		wording{"Wazuh's rule 67005, the Windows firewall switched off, on the agent of a device that let in a session within the time frame before.",
			"Wazuhs Regel 67005, die Windows-Firewall abgeschaltet, auf dem Agenten eines Geräts, das im Zeitfenster davor eine Sitzung zugelassen hat."},
		wording{"Other firewalls, Linux and macOS, and a firewall switched off after the time frame.",
			"Andere Firewalls, Linux und macOS, und eine Firewall, die nach dem Zeitfenster abgeschaltet wird."},
	},
	"session.direct": {
		wording{"A session that reached the device's own port without an ID server or relay, which only the device's audit file tells of.",
			"Eine Sitzung, die den Port des Geräts ohne ID-Server oder Relay erreicht hat und von der nur die Audit-Datei des Geräts erzählt."},
		wording{"Nothing on its own; the next rule answers instead once `neodesk-servers` is kept.",
			"Nichts für sich; sobald `neodesk-servers` gepflegt ist, antwortet die nächste Regel."},
	},
	"session.direct_past_the_servers": {
		wording{"A direct session on a device while `neodesk-servers` holds the line `neodesk:maintained`: the session came past every server the list names.",
			"Eine direkte Sitzung auf einem Gerät, während `neodesk-servers` die Zeile `neodesk:maintained` enthält: Die Sitzung kam an allen Servern der Liste vorbei."},
		wording{"Nothing while the list is not kept; the previous rule answers at level 5 then.",
			"Nichts, solange die Liste nicht gepflegt ist; dann antwortet die vorige Regel mit Stufe 5."},
	},
}
