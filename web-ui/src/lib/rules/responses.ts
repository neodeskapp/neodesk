/**
 * The automatic responses tab (routes/automation/response.go): the fence's
 * bounds as the server applies them, and the words and tones of the log's
 * outcomes.
 */

export const FENCE_LIMITS = {
	/** The installation's cap an hour when none was set */
	perHour: 10,
	/** One rule's or workflow's cap an hour when none was set */
	perSource: 5,
	/** The other automatic actions' caps when none were set */
	actionsPerHour: 60,
	actionsPerSource: 20,
	/** The highest cap */
	max: 1000,
	/** The longest ban, in minutes */
	banMax: 7 * 24 * 60
} as const;

/** The outcomes of the log: what the server writes */
export const OUTCOMES = ['issued', 'dry_run', 'refused', 'skipped', 'capped', 'lifted', 'proposed'] as const;

/** An outcome in the console's language; an outcome the console doesn't know shows as it is */
export function outcomeLabel(t: (key: string) => string, outcome: string): string {
	const key = `auto_response.outcome_${outcome}`;
	const word = t(key);
	return word === key ? outcome : word;
}

/** A status tone: refusals and caps are what a person has to look at */
export function outcomeTone(outcome: string): string {
	switch (outcome) {
		case 'issued':
			return 'good';
		case 'refused':
		case 'capped':
			return 'danger';
		case 'proposed':
			return 'warning';
	}
	return 'neutral';
}
