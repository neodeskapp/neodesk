/**
 * An erased account in the records that stay (tickets, chat): the server
 * puts ERASED_ACCOUNT where the name was (users/personalerase.go), and the
 * console shows it in the viewer's language.
 */

import { t } from '#lib/i18n/i18n.svelte.ts';

/** The name the server keeps for an erased account; no account can have it */
export const ERASED_ACCOUNT = 'Erased account';

/** The name to show: an erased account's in the viewer's language, any other as it is */
export function shownName(name: string): string {
	return name === ERASED_ACCOUNT ? t('users.erased_account') : name;
}
