/**
 * Where a wake-on-LAN packet left from, as the server answers a wake: the
 * relay node of the computer's site, or the server itself with the reason
 * no node sent it. Network tools and the Wake action of a device both say
 * it with wakeRouteText.
 */

import * as v from 'valibot';

const Ref = v.optional(
	v.nullable(v.looseObject({ id: v.optional(v.string()), name: v.optional(v.string()) }))
);

/** The members a wake answer carries about its route; all optional, an older server sends none */
export const WakeRoute = v.looseObject({
	via: v.optional(v.nullable(v.string())),
	reason: v.optional(v.nullable(v.string())),
	site: Ref,
	node: Ref
});
export type WakeRoute = v.InferOutput<typeof WakeRoute>;

type Translate = (key: string, fallback: string, params?: Record<string, string | number>) => string;

export interface WakeRouteText {
	text: string;
	/** ok: sent as intended. warning: sent from the server although the computer's site has a relay node */
	tone: 'ok' | 'warning';
}

/**
 * The sentence for a wake's route. tf is the translate function with a
 * fallback; mac and broadcast are named where the server sent the packet
 * itself to an address the user typed. A packet the server sent for a
 * computer at a site gets a second sentence: it stays in the server's
 * own network.
 */
export function wakeRouteText(
	route: WakeRoute,
	tf: Translate,
	sent: { mac?: string; broadcast?: string } = {}
): WakeRouteText {
	const node = route.node?.name || route.node?.id || '';
	const site = route.site?.name || route.site?.id || '';
	const p = { node, site, mac: sent.mac ?? '', broadcast: sent.broadcast ?? '' };
	if (route.via === 'node') {
		return {
			tone: 'ok',
			text: tf(
				'wake.via_node',
				'The relay node {node} at the site {site} sent the wake-up packet into its network.',
				p
			)
		};
	}
	const fromServer = (tone: 'ok' | 'warning', key: string, fallback: string): WakeRouteText => ({
		tone,
		text: `${tf(key, fallback, p)} ${tf('wake.server_only', 'A packet from the server only reaches computers in the server’s own network.')}`
	});
	switch (route.reason) {
		case 'node_outdated':
			return fromServer(
				'warning',
				'wake.node_outdated',
				'The server sent the wake-up packet. The relay node {node} at the site {site} needs an update before it can send one.'
			);
		case 'node_offline':
			return fromServer(
				'warning',
				'wake.node_offline',
				'The server sent the wake-up packet. The relay node {node} at the site {site} is offline.'
			);
		case 'node_failed':
			return fromServer(
				'warning',
				'wake.node_failed',
				'The server sent the wake-up packet. The relay node {node} at the site {site} could not send it.'
			);
		case 'no_node':
			return fromServer(
				'warning',
				'wake.no_node',
				'The server sent the wake-up packet. The site {site} has no relay node.'
			);
		case 'no_site':
			return fromServer(
				'ok',
				'wake.no_site',
				'The server sent the wake-up packet. This computer belongs to no site.'
			);
		case 'no_device':
			return {
				tone: 'ok',
				text: tf(
					'wake.no_device',
					'The server sent a wake-up packet to {mac} through {broadcast}. No computer at a site has this address.',
					p
				)
			};
		default:
			return { tone: 'ok', text: tf('toolkit.wol_sent', 'Magic packet sent') };
	}
}
