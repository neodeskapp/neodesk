/**
 * Telling the person who restarts a device from the viewer when it is back
 * online. tellWhenBack() asks the server to watch the device (the account
 * then has an entry in the console's bell when it is back, and a mail when
 * it asked for one) and waits for that entry to show a toast here: the
 * viewer's own page has no bell. The entry carries the time the watch
 * began (restarted_at), which is how this page knows its own.
 *
 * The wait asks the bell's list every 15 s for ten minutes, then once a
 * minute, at most a day (the server waits no longer), and only while the
 * tab is visible; a tab that comes back into view asks at once.
 *
 * The mail box of the restart dialog remembers its last answer in this
 * browser (localStorage "neodesk_restart_mail").
 */

import { api } from '#lib/api/client.ts';
import { askRestartNotice } from '#lib/api/restartNotice.ts';
import { t } from '#lib/i18n/i18n.svelte.ts';
import { NotificationList } from '#lib/shell/api.ts';
import { toast } from '#lib/ui/toasts.svelte.ts';

const MAIL_KEY = 'neodesk_restart_mail';

export const FAST_MS = 15_000;
export const FAST_FOR_MS = 10 * 60_000;
export const SLOW_MS = 60_000;
export const GIVE_UP_MS = 24 * 60 * 60_000 + 30 * 60_000;

/** Whether the mail box was ticked the last time */
export function mailChoice(): boolean {
	try {
		return localStorage.getItem(MAIL_KEY) === '1';
	} catch {
		return false;
	}
}

export function rememberMailChoice(mail: boolean): void {
	try {
		if (mail) localStorage.setItem(MAIL_KEY, '1');
		else localStorage.removeItem(MAIL_KEY);
	} catch {
		// A browser without storage asks again next time
	}
}

interface Waiting {
	name: string;
	/** The watch's time as the server gave it */
	at: string;
	since: number;
}

// Bookkeeping, not something markup reads
// eslint-disable-next-line svelte/prefer-svelte-reactivity
const waiting = new Map<string, Waiting>();
let timer: ReturnType<typeof setTimeout> | null = null;
let checking = false;
let listening = false;

function onVisible() {
	if (document.visibilityState !== 'hidden' && waiting.size) void check();
}

function schedule() {
	if (timer) clearTimeout(timer);
	timer = null;
	if (!waiting.size) return;
	if (!listening) {
		document.addEventListener('visibilitychange', onVisible);
		listening = true;
	}
	const newest = Math.max(...[...waiting.values()].map((w) => w.since));
	timer = setTimeout(() => void check(), Date.now() - newest < FAST_FOR_MS ? FAST_MS : SLOW_MS);
}

async function check(): Promise<void> {
	if (checking) return;
	checking = true;
	try {
		const now = Date.now();
		for (const [id, w] of waiting) if (now - w.since >= GIVE_UP_MS) waiting.delete(id);
		if (!waiting.size || document.visibilityState === 'hidden') return;
		// allowAnonymous: a console session that ended must not take the viewer to the sign-in page
		const list = await api(NotificationList, '/api/nd/notifications', {
			query: { limit: 50 },
			allowAnonymous: true
		});
		for (const item of list.items) {
			if (item.kind !== 'restart_back') continue;
			const w = waiting.get(item.device_id);
			if (!w || item.restarted_at !== w.at) continue;
			waiting.delete(item.device_id);
			toast.success(t('remote.restart_back', { device: w.name }));
		}
	} catch (err) {
		// Signed out: nobody to ask for. Anything else: the next round asks again
		if (err instanceof Error && 'status' in err && err.status === 401) waiting.clear();
	} finally {
		checking = false;
		schedule();
	}
}

/**
 * Ask the server to tell this account when the device is back, with a
 * mail when `mail` is set, and show a toast here when it is. Says so when
 * the mail can't come or the server refused; never throws.
 */
export async function tellWhenBack(deviceId: string, name: string, mail: boolean): Promise<void> {
	let answer;
	try {
		answer = await askRestartNotice(deviceId, mail);
	} catch {
		toast.warning(t('remote.restart_notice_failed'));
		return;
	}
	if (mail && !answer.mail) {
		toast.warning(
			answer.reason === 'no_address' ? t('remote.restart_mail_no_address') : t('remote.restart_mail_off')
		);
	}
	if (!answer.at) return;
	waiting.set(deviceId, { name: name || deviceId, at: answer.at, since: Date.now() });
	schedule();
}

/** Forget every wait (tests, sign-out) */
export function forgetRestarts(): void {
	waiting.clear();
	schedule();
	if (listening) document.removeEventListener('visibilitychange', onVisible);
	listening = false;
}
