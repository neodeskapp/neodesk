// See https://svelte.dev/docs/kit/types#app.d.ts
declare global {
	/** The demo build (ND_DEMO=1): the server is answered in the browser (lib/demo) */
	const __ND_DEMO__: boolean;
	namespace App {
		interface Error {
			message: string;
			status?: number;
		}
	}
}

export {};
