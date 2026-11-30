package branding

import "strconv"

// What the sign-in page and the console's bootstrap send of the branding.
// Both read the cache only.

// orEmpty is the value of a setting, and "" when it is empty or missing.
func orEmpty(b *Object, key string) any {
	return or(property(b, key), "")
}

// showPoweredBy reports whether the settings in effect show the line
// "Powered by NeoDesk" in the console and on the sign-in page (see
// inEffect).
func showPoweredBy(b *Object) bool {
	return b.Text("showPoweredBy") != "false"
}

// AppName returns the name of the console: the appName setting, and
// fallback when that is empty.
func (s *Service) AppName(fallback string) string {
	if name := s.GetBranding().Text("appName"); name != "" {
		return name
	}
	return fallback
}

// SignInBranding returns the "branding" object of GET
// /api/auth/login-page: the logo and the logo for dark backgrounds, the
// sign-in texts, the layout (loginPromoMode: classic, single or slides),
// the slides when the layout is slides (an empty list otherwise, each
// slide with its overlay as a number), the footer text and showPoweredBy
// as a boolean.
func (s *Service) SignInBranding() *Object {
	b := s.GetBranding()
	// the cache holds one of classic, single and slides
	mode := b.Text("loginPromoMode")
	slides := []any{}
	if list, ok := property(b, "loginSlides").([]any); ok && mode == "slides" {
		for _, slide := range list {
			text := func(key string) string {
				value, _ := Field(slide, key).(string)
				return value
			}
			// the overlay is stored as the text of a number, or "null"
			overlay, err := strconv.ParseFloat(text("overlay"), 64)
			if err != nil {
				overlay = 0
			}
			slides = append(slides, object(
				"id", text("id"),
				"slideKey", text("slideKey"),
				"imageUrl", text("imageUrl"),
				"title", text("title"),
				"body", text("body"),
				"overlay", overlay,
			))
		}
	}
	return object(
		"logoType", or(property(b, "logoType"), "default"),
		// the icon of the icon logo, which the sign-in page draws too (BUGS L370)
		"logoIcon", orEmpty(b, "logoIcon"),
		"logoSvg", orEmpty(b, "logoSvg"),
		"logoUrl", orEmpty(b, "logoUrl"),
		// the logo for dark backgrounds, shown instead while the page is dark
		"logoDarkUrl", orEmpty(b, "logoDarkUrl"),
		"logoText", orEmpty(b, "logoText"),
		"logoTextAccent", orEmpty(b, "logoTextAccent"),
		"loginTitle", orEmpty(b, "loginTitle"),
		"loginSubtitle", orEmpty(b, "loginSubtitle"),
		"loginPromoMode", mode,
		"loginSlides", slides,
		"footerText", orEmpty(b, "footerText"),
		"showPoweredBy", showPoweredBy(b),
	)
}

// ThemeMode returns the themeMode setting, and "system" when it is empty:
// what /console-boot.js and the bootstrap send as themeMode.
func (s *Service) ThemeMode() string {
	if mode := s.GetBranding().Text("themeMode"); mode != "" {
		return mode
	}
	return "system"
}

// BootPalettes returns the built-in palettes as /console-boot.js sends
// them: {light, dark}. The browser sets one of them on the page when
// someone picks light or dark for themselves, so the accent colour of the
// branding in effect is laid over both, each in the shade that reads on
// that theme (brandAccentCSS).
func (s *Service) BootPalettes() *Object {
	light, dark := s.palette("light"), s.palette("dark")
	if accent := brandAccent(property(s.GetBranding(), "colors")); accent != "" {
		surfaces := s.accentSurfaces()
		for _, shade := range accentShades(accent, false, surfaces.light) {
			light.Set(shade[0], shade[1])
		}
		for _, shade := range accentShades(accent, true, surfaces.dark) {
			dark.Set(shade[0], shade[1])
		}
	}
	return object("light", light, "dark", dark)
}

// BootstrapBranding returns the "branding" object of GET
// /api/console/bootstrap. fallbackAppName is the configured name of the
// console, used when the appName setting is empty. mode is the branding
// mode and canHidePoweredBy the gate's answer, for the settings page: the
// two switches that hide the badge are shown only on a server that may
// hide it.
func (s *Service) BootstrapBranding(fallbackAppName string) *Object {
	b := s.GetBranding()
	return object(
		"appName", s.AppName(fallbackAppName),
		"appDescription", orEmpty(b, "appDescription"),
		"themeMode", s.ThemeMode(),
		"logoType", or(property(b, "logoType"), nil),
		"logoIcon", orEmpty(b, "logoIcon"),
		"logoSvg", orEmpty(b, "logoSvg"),
		"logoUrl", orEmpty(b, "logoUrl"),
		"logoDarkUrl", orEmpty(b, "logoDarkUrl"),
		"logoText", orEmpty(b, "logoText"),
		"logoTextAccent", orEmpty(b, "logoTextAccent"),
		"footerText", orEmpty(b, "footerText"),
		"showPoweredBy", showPoweredBy(b),
		"mode", s.Mode(),
		"canHidePoweredBy", hidePoweredBy(),
		"revision", s.Revision(),
	)
}
