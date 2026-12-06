/**
 * SAML 2.0 single sign-on (console/saml, routes/auth/saml.go,
 * routes/settings/saml.go) and the switch that turns password sign-in
 * off once single sign-on works (A286).
 */

import * as v from 'valibot';
import { api, Ok, wrapped } from './client';

/** GET /api/auth/saml/status: what the sign-in page offers */
export const SamlStatus = v.looseObject({
	enabled: v.optional(v.boolean(), false),
	display_name: v.optional(v.string(), ''),
	/** The button's icon, a data URL (#lib/util/button-icon.ts); missing without one */
	button_icon: v.optional(v.string()),
	/** Password sign-in works (servers before the switch say nothing: it does) */
	password_signin: v.optional(v.boolean(), true)
});
export type SamlStatus = v.InferOutput<typeof SamlStatus>;

export function getSamlStatus(signal?: AbortSignal): Promise<SamlStatus> {
	return api(SamlStatus, '/api/auth/saml/status', { signal, allowAnonymous: true });
}

/** The browser goes here to sign in with SAML (a page, not a fetch) */
export function samlStartUrl(returnPath: string | null): string {
	return '/api/auth/saml/login' + (returnPath ? '?return=' + encodeURIComponent(returnPath) : '');
}

/** The administrator's test sign-in (a page, not a fetch) */
export const SAML_TEST_URL = '/api/auth/saml/test';

const Certificate = v.looseObject({ subject: v.string(), not_after: v.string() });

export const SamlSettings = v.looseObject({
	enabled: v.boolean(),
	display_name: v.string(),
	button_icon: v.optional(v.string(), ''),
	metadata_url: v.string(),
	attr_username: v.string(),
	attr_email: v.string(),
	attr_name: v.string(),
	attr_groups: v.string(),
	default_role: v.string(),
	group_role_map: v.string(),
	allow_signup: v.boolean(),
	idp: v.nullable(
		v.looseObject({
			entity_id: v.string(),
			sso_url: v.string(),
			certificates: v.nullable(v.array(Certificate))
		})
	),
	console: v.looseObject({ entity_id: v.string(), acs_url: v.string(), metadata_url: v.string() }),
	https: v.boolean(),
	/** The console's address the addresses are made of, and where it comes from: oidc_panel_url (the Console address of OpenID Connect), PANEL_PUBLIC_URL, PUBLIC_URL, PANEL_PUBLIC_HOST or request */
	console_url: v.optional(v.string(), ''),
	console_from: v.optional(v.string(), ''),
	/** The console's address in the server's configuration and its variable, '' when none is set */
	public_url: v.optional(v.string(), ''),
	public_from: v.optional(v.string(), '')
});
export type SamlSettings = v.InferOutput<typeof SamlSettings>;

export function getSamlSettings(signal?: AbortSignal): Promise<SamlSettings> {
	return api(wrapped(SamlSettings), '/api/settings/saml', { signal });
}

export type SamlSave = Partial<{
	enabled: boolean;
	display_name: string;
	/** A data URL, '' removes the icon */
	button_icon: string;
	metadata_url: string;
	metadata_xml: string;
	attr_username: string;
	attr_email: string;
	attr_name: string;
	attr_groups: string;
	default_role: string;
	group_role_map: string;
	allow_signup: boolean;
}>;

export function saveSamlSettings(body: SamlSave) {
	return api(Ok, '/api/settings/saml', { method: 'PUT', body });
}

export const SamlTest = v.nullable(
	v.looseObject({
		ok: v.boolean(),
		error: v.optional(v.string(), ''),
		at: v.nullable(v.string()),
		identity: v.optional(
			v.nullable(
				v.looseObject({
					name_id: v.string(),
					username: v.string(),
					email: v.string(),
					display_name: v.string(),
					groups: v.nullable(v.array(v.string())),
					role: v.string(),
					role_from_map: v.boolean(),
					attributes: v.record(v.string(), v.array(v.string())),
					issuer: v.string()
				})
			)
		)
	})
);
export type SamlTest = v.InferOutput<typeof SamlTest>;

/** GET /api/settings/saml/test: the caller's last test sign-in, null for none */
export function getSamlTest(signal?: AbortSignal): Promise<SamlTest> {
	return api(wrapped(SamlTest), '/api/settings/saml/test', { signal });
}

export const PasswordSignIn = v.looseObject({
	off: v.boolean(),
	may_turn_off: v.boolean(),
	/** Why the caller may not turn it off: role, no_sso, no_test */
	why: v.optional(v.string(), '')
});
export type PasswordSignIn = v.InferOutput<typeof PasswordSignIn>;

export function getPasswordSignIn(signal?: AbortSignal): Promise<PasswordSignIn> {
	return api(wrapped(PasswordSignIn), '/api/settings/password-signin', { signal });
}

export function setPasswordSignIn(off: boolean) {
	return api(Ok, '/api/settings/password-signin', { method: 'PUT', body: { off } });
}
