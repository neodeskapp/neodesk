/**
 * Which app a support bundle's download page offers (/d/<id>): the string
 * key of its product line. Bundles name their product by type. NeoDesk
 * Desktop is agent-client (desktop from the rename on), and also rdclient:
 * the RdClient desktop product went away and its old bundles get Desktop.
 * Everything else is NeoDesk Companion (support-agent, companion, older
 * types). Tested in tests/unit/public/bundle-product.test.ts.
 */

const DESKTOP_TYPES: readonly string[] = ['desktop', 'agent-client', 'rdclient'];

export function bundleProductKey(type: string | null | undefined): string {
	return DESKTOP_TYPES.includes(String(type ?? '').toLowerCase())
		? 'download.product_desktop'
		: 'download.product_companion';
}
