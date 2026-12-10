import '@testing-library/jest-dom/vitest';
import { afterAll, beforeAll } from 'vitest';

// The shared UI kit reads NeoDesk's data, as the root layout hands it over.
// Loaded in a hook, after the test file's vi.mock calls: kit-host imports the
// session, the API client and the chat client, which tests replace.
beforeAll(async () => {
	const { setupNeoDeskKit } = await import('#lib/kit-host.ts');
	setupNeoDeskKit();
});

// The remote viewer's drop bridge (desktop-dnd.ts) looks for the desktop shell
// every 250 ms for 10 seconds after it loads. A test file that ends sooner
// stops it, so it does not run after jsdom is gone.
afterAll(() => {
	if (typeof window === 'undefined') return;
	const w: Window & { __rdDeskNativeDropRetryTimer?: ReturnType<typeof setInterval> | null } = window;
	if (w.__rdDeskNativeDropRetryTimer) clearInterval(w.__rdDeskNativeDropRetryTimer);
	w.__rdDeskNativeDropRetryTimer = null;
});
