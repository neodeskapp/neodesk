package onboard

import "testing"

// The quick support mail and the invite's lines are in the reader's
// language: no line of it is the English text in another language.
func TestTheMailIsTranslated(t *testing.T) {
	en := inLanguage(t, "en")
	for _, lang := range []string{"ar", "cs", "da", "de", "es", "fi", "fr", "hi", "hu", "id", "it", "ja", "ko", "nb", "nl", "pl", "pt", "ro", "sv", "th", "tr", "uk", "vi", "zh", "zh-TW"} {
		tr := inLanguage(t, lang)
		for _, key := range []string{"support.subject", "support.preheader", "support.heading", "support.lead", "support.button",
			"support.expires", "support.why", "invite.subject", "invite.preheader", "invite.heading", "invite.lead",
			"invite.button", "invite.step_1", "invite.step_2", "invite.step_3", "invite.code_lead", "invite.expires", "invite.why"} {
			if got := tr("mail."+key, nil); got == en("mail."+key, nil) {
				t.Errorf("%s: mail.%s is the English text %q", lang, key, got)
			}
		}
	}
}
