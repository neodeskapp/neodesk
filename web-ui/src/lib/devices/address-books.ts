/**
 * The Address books page's logic: the label of a member's rule, the rule
 * choices and the order of the members.
 */

import type { BookMember } from '#lib/api/address-books.ts';

type Translate = (key: string) => string;

/** The language key of a rule; 0 is an account that manages every book without a rule of its own */
export function ruleKey(rule: number): string {
	switch (rule) {
		case 1:
			return 'address_books.rule_read';
		case 2:
			return 'address_books.rule_read_write';
		case 3:
			return 'address_books.rule_full_control';
		default:
			return 'address_books.rule_manages_all';
	}
}

/** The rules a member may be given, as select options */
export function ruleOptions(t: Translate): { value: string; label: string }[] {
	return [1, 2, 3].map((r) => ({ value: String(r), label: t(ruleKey(r)) }));
}

/** Members by name, ignoring case */
export function sortMembers(members: readonly BookMember[]): BookMember[] {
	return [...members].sort((a, b) =>
		a.username.localeCompare(b.username, undefined, { sensitivity: 'base' })
	);
}
