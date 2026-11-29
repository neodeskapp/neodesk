/**
 * The demo build (ND_DEMO=1) answers the server's requests in the browser:
 * its server starts before the app does (lib/demo/install.ts). In every
 * other build __ND_DEMO__ is false and the import is left out.
 */

export const init = async (): Promise<void> => {
	if (__ND_DEMO__) await (await import('#lib/demo/install.ts')).installDemo();
};
