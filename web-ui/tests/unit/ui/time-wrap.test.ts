/**
 * Last seen in the device list (#678): a relative time stays on one line
 * ("23 hours ago", "vor 23 Stunden"), an older date may break after its
 * comma and nowhere else. Without wrapAtComma the text is as formatted.
 */
import { cleanup, render } from '@testing-library/svelte';
import { afterEach, expect, test } from 'vitest';
import Time from '../../../src/lib/ui/Time.svelte';

afterEach(() => cleanup());

const shown = () => document.querySelector('time')!.firstChild!.textContent!;

test('a relative time keeps no space it could break at', () => {
	render(Time, { value: new Date(Date.now() - 23 * 3600_000).toISOString(), wrapAtComma: true });
	expect(shown()).toMatch(/\u00a0/);
	expect(shown()).not.toMatch(/[ \t]/);
});

test('an older date breaks after a comma only', () => {
	render(Time, { value: '2025-03-04T14:03:00Z', wrapAtComma: true });
	expect(shown()).toContain(', ');
	expect(shown().replace(/, /g, '')).not.toMatch(/[ \t]/);
});

test('without wrapAtComma the text keeps its spaces', () => {
	render(Time, { value: new Date(Date.now() - 23 * 3600_000).toISOString() });
	expect(shown()).toMatch(/ /);
});
