/**
 * Asking to be told when a device restarted from a remote session is back
 * online: POST /api/devices/:id/restart-notice { mail }. The account gets
 * an entry in the console's bell when the device registers again after it
 * went offline, and a mail when `mail` is set and one can be sent.
 */

import * as v from 'valibot';
import { api, BoolLike, Text } from '#lib/api/client.ts';

export interface RestartNotice {
	/** A mail will come */
	mail: boolean;
	/** Why none will come although one was asked for: 'no_address', 'mail_off', else '' */
	reason: string;
	/** When the watch began, as the bell's entry repeats it (restarted_at) */
	at: string;
}

const Answer = v.pipe(
	v.looseObject({ mail: BoolLike, reason: Text, at: Text }),
	v.transform((a): RestartNotice => ({ mail: a.mail ?? false, reason: a.reason ?? '', at: a.at ?? '' }))
);

export function askRestartNotice(deviceId: string, mail: boolean): Promise<RestartNotice> {
	return api(Answer, `/api/devices/${encodeURIComponent(deviceId)}/restart-notice`, {
		method: 'POST',
		body: { mail }
	});
}
