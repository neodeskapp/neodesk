/**
 * Tags name:value as device fields, without a DOM: the rows of the preview
 * (one per tag name, ticked unless a device has two values), the checks of
 * the keys and names the admin changed, and the body that converts the
 * ticked rows. The server checks all of it again.
 */

import { chars, type DraftProblem, type Limits } from './model.ts';

/** What conversionRows needs of a group of the preview */
export interface TagGroupLike {
	name: string;
	key: string;
	label: string;
	conflicts: readonly unknown[];
	too_long: readonly unknown[];
}

export interface TagRow {
	name: string;
	key: string;
	label: string;
	/** Ticked: becomes a field */
	on: boolean;
	/** A device has two values or one too long: can't be ticked */
	blocked: boolean;
}

/** The rows of the preview: every group that can be converted is ticked */
export function conversionRows(groups: readonly TagGroupLike[]): TagRow[] {
	return groups.map((g) => {
		const blocked = g.conflicts.length > 0 || g.too_long.length > 0;
		return { name: g.name, key: g.key, label: g.label, on: !blocked, blocked };
	});
}

export interface ConversionProblems {
	/** By tag name */
	keys: Record<string, DraftProblem>;
	labels: Record<string, DraftProblem>;
	/** The ticked rows don't fit in the server's fields */
	full: boolean;
	/** Nothing is ticked */
	none: boolean;
}

const KEY = /^[a-z][a-z0-9_]*$/;

/**
 * What keeps the ticked rows from being converted: a key that isn't one,
 * that a field has (taken) or that two ticked rows share, an empty or too
 * long name, more fields than the server may have.
 */
export function conversionProblems(
	rows: readonly TagRow[],
	taken: ReadonlySet<string>,
	limits: Pick<Limits, 'key' | 'label' | 'fields'>,
	fieldCount: number
): ConversionProblems {
	const out: ConversionProblems = { keys: {}, labels: {}, full: false, none: false };
	const ticked = rows.filter((r) => r.on && !r.blocked);
	const count = new Map<string, number>();
	for (const r of ticked) count.set(r.key.trim(), (count.get(r.key.trim()) ?? 0) + 1);
	for (const r of ticked) {
		const key = r.key.trim();
		if (!key) out.keys[r.name] = 'key_required';
		else if (key.length > limits.key) out.keys[r.name] = 'key_too_long';
		else if (!KEY.test(key)) out.keys[r.name] = 'key_invalid';
		else if (taken.has(key) || (count.get(key) ?? 0) > 1) out.keys[r.name] = 'key_taken';
		const label = r.label.trim();
		if (!label) out.labels[r.name] = 'label_required';
		else if (chars(label) > limits.label) out.labels[r.name] = 'label_too_long';
	}
	out.none = ticked.length === 0;
	out.full = fieldCount + ticked.length > limits.fields;
	return out;
}

export function hasProblems(p: ConversionProblems): boolean {
	return p.none || p.full || Object.keys(p.keys).length > 0 || Object.keys(p.labels).length > 0;
}

/** The body of POST /api/device-fields/tag-conversion: the ticked rows */
export function conversionBody(rows: readonly TagRow[]): { name: string; key: string; label: string }[] {
	return rows
		.filter((r) => r.on && !r.blocked)
		.map((r) => ({ name: r.name, key: r.key.trim(), label: r.label.trim() }));
}
