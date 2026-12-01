/**
 * The sign-in page's server calls (routes/auth.routes.js). Nobody is signed
 * in yet, so a 401 here is a wrong password, not a reason to leave the page
 * (allowAnonymous).
 */

import * as v from 'valibot';
import { api } from './client';
import { Language } from './console';

const Slide = v.object({
	id: v.string(),
	slideKey: v.string(),
	imageUrl: v.string(),
	title: v.string(),
	body: v.string(),
	overlay: v.number()
});
export type Slide = v.InferOutput<typeof Slide>;

/** GET /api/auth/login-page: what the page shows before sign-in (no user data) */
export const LoginPage = v.object({
	success: v.literal(true),
	csrfToken: v.string(),
	appName: v.string(),
	appVersion: v.string(),
	desktopMode: v.boolean(),
	/** This browser has a console session (absent on servers before it was added) */
	signedIn: v.optional(v.boolean(), false),
	branding: v.object({
		logoType: v.string(),
		logoSvg: v.string(),
		logoUrl: v.string(),
		logoDarkUrl: v.optional(v.string()),
		logoText: v.string(),
		logoTextAccent: v.string(),
		logoIcon: v.optional(v.string(), ''),
		loginTitle: v.string(),
		loginSubtitle: v.string(),
		loginPromoMode: v.picklist(['classic', 'single', 'slides']),
		loginSlides: v.array(Slide),
		footerText: v.string(),
		showPoweredBy: v.boolean()
	}),
	languages: v.array(Language),
	attestation: v.nullable(
		v.object({ tier: v.string(), brand: v.string(), badgeTitle: v.string(), tierLabel: v.string() })
	)
});
export type LoginPage = v.InferOutput<typeof LoginPage>;
export type LoginBranding = LoginPage['branding'];
export type Attestation = NonNullable<LoginPage['attestation']>;

export function getLoginPage(signal?: AbortSignal): Promise<LoginPage> {
	return api(LoginPage, '/api/auth/login-page', { signal, allowAnonymous: true });
}

/** POST /api/auth/login and /api/auth/totp/verify */
export const SignInResult = v.looseObject({
	success: v.literal(true),
	totpRequired: v.optional(v.boolean(), false),
	/** Two-factor sign-in is mandatory and the account has none: set it up first */
	totpSetupRequired: v.optional(v.boolean(), false),
	/** An admin requires a new password: choose it before the sign-in ends */
	passwordChangeRequired: v.optional(v.boolean(), false),
	/** The account's role must sign in with a passkey and it has none: add one first */
	passkeySetupRequired: v.optional(v.boolean(), false),
	/**
	 * With totpRequired: how the account can give its second factor
	 * ("passkey", "totp", "recovery"). Servers before passkeys send none:
	 * the app's code and a recovery code then.
	 */
	methods: v.optional(v.array(v.string())),
	redirect: v.optional(v.string()),
	/** GET /api/auth/pending: the single sign-on the step follows ("oidc", "saml") */
	singleSignOn: v.optional(v.string())
});
export type SignInResult = v.InferOutput<typeof SignInResult>;

export interface PasswordSignIn {
	username: string;
	password: string;
	remember?: boolean;
	clientFingerprint: string;
	return?: string;
}

export function signIn(body: PasswordSignIn): Promise<SignInResult> {
	return api(SignInResult, '/api/auth/login', { method: 'POST', body, allowAnonymous: true });
}

/**
 * GET /api/auth/pending: the step the session's sign-in waits for, as the
 * password step would have answered it. A single sign-on whose account
 * must still give a second factor of NeoDesk (or set one up) goes on here
 * (?continue=1). Nothing pending answers 400 with the sentence to show.
 */
export function getPendingSignIn(signal?: AbortSignal): Promise<SignInResult> {
	return api(SignInResult, '/api/auth/pending', { signal, allowAnonymous: true });
}

export type TotpSignIn = ({ code: string } | { recoveryCode: string }) & {
	clientFingerprint: string;
	return?: string;
};

export function verifyTotp(body: TotpSignIn): Promise<SignInResult> {
	return api(SignInResult, '/api/auth/totp/verify', { method: 'POST', body, allowAnonymous: true });
}

/**
 * The new password an admin asked for, after the password step (and the
 * code, with a second factor). The answer finishes the sign-in, or asks for
 * the set-up of a mandatory second factor (totpSetupRequired).
 */
export function changeRequiredPassword(body: {
	newPassword: string;
	confirmPassword: string;
	return?: string;
}): Promise<SignInResult> {
	return api(SignInResult, '/api/auth/password/required', { method: 'POST', body, allowAnonymous: true });
}

/** The secret and QR code of the two-factor set-up a mandatory second factor asks for after the password */
export const RequiredTotpSetup = v.looseObject({
	qrCode: v.optional(v.string(), ''),
	secret: v.optional(v.string(), '')
});
export type RequiredTotpSetup = v.InferOutput<typeof RequiredTotpSetup>;

export function setupRequiredTotp(): Promise<RequiredTotpSetup> {
	return api(RequiredTotpSetup, '/api/auth/totp/required/setup', { method: 'POST', allowAnonymous: true });
}

/** The first code turns two-factor sign-in on and finishes the sign-in; the recovery codes are shown once */
export const RequiredTotpResult = v.looseObject({
	success: v.literal(true),
	redirect: v.optional(v.string()),
	recoveryCodes: v.optional(v.array(v.string()), [])
});
export type RequiredTotpResult = v.InferOutput<typeof RequiredTotpResult>;

export function enableRequiredTotp(body: { code: string; return?: string }): Promise<RequiredTotpResult> {
	return api(RequiredTotpResult, '/api/auth/totp/required/enable', {
		method: 'POST',
		body,
		allowAnonymous: true
	});
}

/** GET /api/auth/oidc/status: whether single sign-on is on, and whether to start it right away */
export const OidcStatus = v.looseObject({
	enabled: v.optional(v.boolean(), false),
	display_name: v.optional(v.nullable(v.string())),
	prefer_sso: v.optional(v.boolean(), false),
	local_bypass: v.optional(v.boolean(), false)
});
export type OidcStatus = v.InferOutput<typeof OidcStatus>;

export function getOidcStatus(signal?: AbortSignal): Promise<OidcStatus> {
	return api(OidcStatus, '/api/auth/oidc/status', { signal, allowAnonymous: true });
}

/** The browser goes here to sign in with the identity provider (a page, not a fetch) */
export function oidcStartUrl(returnPath: string | null): string {
	return '/api/auth/oidc/authorize' + (returnPath ? '?return_url=' + encodeURIComponent(returnPath) : '');
}
