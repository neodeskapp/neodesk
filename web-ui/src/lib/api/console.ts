/** /api/console/*: what the console needs before it can render (routes/console.routes.js) */

import * as v from 'valibot';
import { api, request, TimeMsOr0 } from './client';

export const NavTab = v.object({
	page: v.string(),
	href: v.string(),
	text: v.string(),
	keywords: v.string(),
	external: v.boolean(),
	count_id: v.nullable(v.string())
});
export type NavTab = v.InferOutput<typeof NavTab>;

export const NavEntry = v.object({
	id: v.string(),
	text: v.string(),
	href: v.string(),
	count_id: v.nullable(v.string()),
	tabs: v.array(NavTab)
});
export type NavEntry = v.InferOutput<typeof NavEntry>;

export const NavArea = v.object({
	id: v.string(),
	icon: v.string(),
	text: v.string(),
	entries: v.array(NavEntry)
});
export type NavArea = v.InferOutput<typeof NavArea>;

export const Language = v.object({
	code: v.string(),
	name: v.string(),
	native: v.string(),
	flag: v.string(),
	rtl: v.boolean()
});

const Palette = v.nullable(v.record(v.string(), v.string()));

/**
 * The person's panel access policy (web-nodejs routes/console.routes.js
 * accessFor): each section's level, which page belongs to which section (the
 * server guard's rules, path exact or prefix with its sub-pages), and the
 * read and write permission each section stands for.
 */
export const PanelAccess = v.object({
	sections: v.record(v.string(), v.picklist(['none', 'read', 'write'])),
	pages: v.array(
		v.object({ path: v.optional(v.string()), prefix: v.optional(v.string()), section: v.string() })
	),
	catalog: v.array(v.object({ key: v.string(), read: v.nullable(v.string()), write: v.nullable(v.string()) }))
});
export type PanelAccess = v.InferOutput<typeof PanelAccess>;

export const Bootstrap = v.object({
	success: v.literal(true),
	user: v.object({
		id: v.union([v.number(), v.string()]),
		username: v.string(),
		role: v.string(),
		preferred_language: v.nullable(v.string()),
		avatar_version: v.nullable(v.union([v.string(), v.number()])),
		/* The account's accessibility settings, null when it never saved any (older servers send none) */
		accessibility: v.optional(v.nullable(v.looseObject({}))),
		/** First and last name, else the username (older servers send none) */
		display_name: v.optional(v.string()),
		/** A custom role's name in the console (older servers and built-in roles send none) */
		role_label: v.optional(v.string()),
		/** How the person reads dates and numbers: IANA zone ('' for the browser's), Formats, Clock */
		time_zone: v.optional(v.string()),
		formats: v.optional(v.string()),
		clock: v.optional(v.string())
	}),
	permissions: v.array(v.string()),
	/* Older servers send none */
	access: v.optional(v.nullable(PanelAccess), null),
	is_super_admin: v.boolean(),
	emergency_mode: v.boolean(),
	nav: v.array(NavArea),
	lang: v.object({
		code: v.string(),
		dir: v.picklist(['ltr', 'rtl']),
		strings_url: v.string(),
		available: v.array(Language)
	}),
	branding: v.object({
		app_name: v.string(),
		app_description: v.string(),
		theme_mode: v.string(),
		logo_type: v.nullable(v.string()),
		/* The logo and footer from Settings › Appearance */
		logo_icon: v.optional(v.string(), ''),
		logo_svg: v.optional(v.string(), ''),
		logo_url: v.optional(v.string(), ''),
		/* The logo for dark backgrounds, shown instead while the console is dark */
		logo_dark_url: v.optional(v.string()),
		logo_text: v.optional(v.string(), ''),
		logo_text_accent: v.optional(v.string(), ''),
		footer_text: v.optional(v.string(), ''),
		show_powered_by: v.optional(v.boolean(), true),
		/* The branding mode, and whether this server may hide the "Powered by NeoDesk" badge */
		mode: v.optional(v.picklist(['neodesk', 'custom'])),
		can_hide_powered_by: v.optional(v.boolean()),
		revision: v.union([v.string(), v.number()])
	}),
	palettes: v.object({ light: Palette, dark: Palette }),
	session_policy: v.nullable(v.looseObject({})),
	csrf_token: v.string(),
	app_version: v.string(),
	/** The server's time zone (SERVER_TIMEZONE): schedules, backups and reports count their days in it */
	server_time_zone: v.string(),
	/** The Formats locales Your account › Preferences offers (humanize/locales.json) */
	formats_locales: v.optional(v.array(v.string())),
	/* Only while an admin views the console as this account (Sign in as) */
	impersonation: v.optional(
		v.nullable(
			v.object({
				admin_username: v.string(),
				reason: v.string(),
				started_at: TimeMsOr0,
				expires_at: TimeMsOr0,
				can_extend: v.boolean(),
				server_now: TimeMsOr0,
				/** The admin's first and last name, else the username (older servers send none) */
				admin_display_name: v.optional(v.string())
			})
		),
		null
	)
});
export type Bootstrap = v.InferOutput<typeof Bootstrap>;

export function getBootstrap(): Promise<Bootstrap> {
	return api(Bootstrap, '/api/console/bootstrap');
}

export function saveLanguage(code: string): Promise<unknown> {
	return request(`/api/i18n/set/${encodeURIComponent(code)}`, { method: 'POST' });
}
