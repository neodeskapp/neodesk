/**
 * The words of device fields: type names, the editor's problems, the yes
 * and no of a yes/no field, in the console language (strings under
 * customfields.).
 */

import { i18n, t, tf } from '#lib/i18n/i18n.svelte.ts';
import type { DraftProblem, FieldType, Limits, ValueWords } from './model.ts';

export function typeName(type: FieldType): string {
	switch (type) {
		case 'text':
			return tf('customfields.type_text', 'Text');
		case 'longtext':
			return tf('customfields.type_longtext', 'Long text');
		case 'number':
			return tf('customfields.type_number', 'Number');
		case 'date':
			return tf('customfields.type_date', 'Date');
		case 'yesno':
			return tf('customfields.type_yesno', 'Yes/no');
		case 'link':
			return tf('customfields.type_link', 'Link');
		case 'choice':
			return tf('customfields.type_choice', 'Choice');
	}
}

export function typeHint(type: FieldType, limits: Pick<Limits, 'text' | 'value'>): string {
	switch (type) {
		case 'text':
			return tf('customfields.type_text_hint', 'One line, at most {max} characters.', { max: limits.text });
		case 'longtext':
			return tf('customfields.type_longtext_hint', 'Several lines, at most {max} characters.', {
				max: limits.value
			});
		case 'number':
			return tf('customfields.type_number_hint', 'A number, such as 42 or 3.5.');
		case 'date':
			return tf('customfields.type_date_hint', 'A day, picked from a calendar.');
		case 'yesno':
			return tf('customfields.type_yesno_hint', 'Yes or no.');
		case 'link':
			return tf('customfields.type_link_hint', 'An address that starts with http:// or https://.');
		case 'choice':
			return tf('customfields.type_choice_hint', 'One value from a list you set up, or several.');
	}
}

export function yesNoWords(): ValueWords {
	return {
		yes: t('common.yes'),
		no: t('common.no'),
		locale: i18n.locale ?? 'en'
	};
}

export function problemText(p: DraftProblem | undefined, limits: Limits): string {
	switch (p) {
		case undefined:
		case '':
			return '';
		case 'key_required':
			return tf('customfields.p_key_required', 'Enter a key.');
		case 'key_invalid':
			return tf(
				'customfields.p_key_invalid',
				'Start with a lowercase letter, then use lowercase letters, digits and underscores.'
			);
		case 'key_too_long':
			return tf('customfields.p_too_long', 'At most {max} characters.', { max: limits.key });
		case 'key_taken':
			return tf('customfields.p_key_taken', 'Another field has this key.');
		case 'label_required':
			return tf('customfields.p_label_required', 'Enter a name.');
		case 'label_too_long':
		case 'choice_too_long':
			return tf('customfields.p_too_long', 'At most {max} characters.', { max: limits.label });
		case 'help_too_long':
			return tf('customfields.p_too_long', 'At most {max} characters.', { max: limits.help });
		case 'choices_required':
			return tf('customfields.p_choices_required', 'Add at least one value to the list.');
		case 'too_many_choices':
			return tf('customfields.p_too_many_choices', 'The list holds at most {max} values.', {
				max: limits.choices
			});
		case 'choice_empty':
			return tf('customfields.p_choice_empty', 'Every value of the list needs a name.');
		case 'choice_separator':
			return tf('customfields.p_choice_separator', "A value of the list can't contain a semicolon.");
		case 'choice_duplicate':
			return tf('customfields.p_choice_duplicate', 'The list has this value twice.');
		case 'required':
			return tf('customfields.p_required', 'This field is required.');
		case 'too_long':
			return tf('customfields.p_value_too_long', 'This value is too long.');
		case 'not_number':
			return tf('customfields.p_not_number', 'Enter a number, such as 42 or 3.5.');
		case 'not_date':
			return tf('customfields.p_not_date', 'Enter a date, such as 2026-12-31.');
		case 'not_link':
			return tf('customfields.p_not_link', 'Enter an address that starts with http:// or https://.');
		case 'not_choice':
			return tf('customfields.p_not_choice', 'Pick a value from the list.');
	}
}
