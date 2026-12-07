/**
 * The logic of the NeoPBX sheet: what is wrong before a save, and what a
 * save sends. The token is write-only: an empty field keeps the stored
 * one, unless the address moves to another host, which needs it again.
 */
import type { NeoPBXLink, NeoPBXLinkInput } from '#lib/api/neopbx.ts';

export interface LinkValues {
	url: string;
	token: string;
	enabled: boolean;
	matchEmail: boolean;
}

/** The host of an address with its port, in lower case; '' when it does not read. */
export function hostOf(url: string): string {
	try {
		return new URL(url.trim()).host.toLowerCase();
	} catch {
		return '';
	}
}

/** What is wrong, by field: address or token. */
export function linkProblems(v: LinkValues, before: NeoPBXLink): Partial<Record<keyof LinkValues, string>> {
	const out: Partial<Record<keyof LinkValues, string>> = {};
	const url = v.url.trim();
	if (url && !/^https?:\/\/[^\s/?#]+[^\s?#]*$/i.test(url)) out.url = 'address';
	if (v.enabled && !url) out.url = 'address';
	const keeps = before.token_set && hostOf(url) === hostOf(before.url);
	if (v.enabled && !v.token.trim() && !keeps) out.token = 'token';
	return out;
}

/** The body of a save: the token only when one was typed. */
export function linkBody(v: LinkValues): NeoPBXLinkInput {
	const body: NeoPBXLinkInput = { url: v.url.trim(), enabled: v.enabled, match_email: v.matchEmail };
	if (v.token.trim()) body.token = v.token.trim();
	return body;
}
