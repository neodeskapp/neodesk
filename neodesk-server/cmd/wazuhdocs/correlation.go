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
}
