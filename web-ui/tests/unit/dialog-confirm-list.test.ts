/**
 * The confirmation opened from code: a list below the message, one entry
 * per line, a paragraph after it, and a box that must be ticked before
 * the confirm button works, with the hint that says so.
 */
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte';
import { afterEach, expect, test } from 'vitest';
import DialogHost from '../../src/lib/ui/DialogHost.svelte';
import { confirmChecked } from '../../src/lib/ui/dialogs.svelte.ts';

afterEach(cleanup);

test('a list, a closing paragraph and a box that must be ticked', async () => {
	render(DialogHost);
	const answer = confirmChecked({
		title: 'Isolate the device?',
		message: 'It then reaches only these:',
		items: ['API: desk.example.com (443/tcp)', 'Relay: relay.example.com (21117/tcp)'],
		after: 'Name resolution keeps working.',
		confirmLabel: 'Isolate',
		check: { label: 'Isolate it anyway', hint: 'Tick the box to isolate it anyway.', required: true }
	});
	const items = await screen.findAllByRole('listitem');
	expect(items.map((li) => li.textContent)).toEqual([
		'API: desk.example.com (443/tcp)',
		'Relay: relay.example.com (21117/tcp)'
	]);
	expect(screen.getByText('Name resolution keeps working.')).toBeTruthy();
	expect(screen.getByText('Tick the box to isolate it anyway.')).toBeTruthy();
	const confirm = screen.getByRole('button', { name: 'Isolate' }) as HTMLButtonElement;
	expect(confirm.disabled).toBe(true);
	await fireEvent.click(screen.getByRole('checkbox', { name: /Isolate it anyway/ }));
	expect(confirm.disabled).toBe(false);
	await fireEvent.click(confirm);
	expect(await answer).toEqual({ confirmed: true, checked: true });
});
