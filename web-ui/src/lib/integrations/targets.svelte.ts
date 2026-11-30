/**
 * The targets of Settings › Integrations, loaded once for the whole tab:
 * the webhooks and the notification channels share the routes and are
 * told apart by kind. The tab's notice reads every kind; each section
 * reads its own and calls put/drop after a change, so the notice follows
 * without loading again. The organizations and device groups a target can
 * be scoped to load once too, for both sheets.
 */

import { listDeviceGroups } from '#lib/api/devices.ts';
import { listEventTypes, listTargets, type Target } from '#lib/api/integrations.ts';
import { listOrgs } from '#lib/api/orgs.ts';
import { t } from '#lib/i18n/i18n.svelte.ts';
import type { ScopeChoice } from './ScopeFields.svelte';

export class IntegrationTargets {
	targets = $state.raw<Target[]>([]);
	/** The events a target can subscribe to, in the server's order */
	events = $state.raw<string[]>([]);
	loaded = $state(false);
	error = $state('');
	orgs = $state.raw<ScopeChoice[]>([]);
	groups = $state.raw<ScopeChoice[]>([]);

	async load(): Promise<void> {
		try {
			const [targets, events] = await Promise.all([listTargets(), listEventTypes()]);
			this.targets = targets;
			this.events = events;
			this.error = '';
			this.loaded = true;
		} catch (err) {
			this.error = err instanceof Error && err.message ? err.message : t('errors.server_error');
		}
	}

	/** The scope lists; one that can't be read stays empty (a stored scope still shows by its id) */
	loadScopes(): void {
		listOrgs()
			.then((list) => (this.orgs = list.map((o) => ({ id: o.id, name: o.name || o.id }))))
			.catch(() => (this.orgs = []));
		listDeviceGroups()
			.then(
				(list) =>
					(this.groups = list
						// Only groups the server stores have an id a scope can name (folders don't)
						.filter((g) => g.id !== undefined && g.id !== null && /^\d+$/.test(String(g.id)))
						.map((g) => ({ id: String(g.id), name: g.name || g.guid || String(g.id) })))
			)
			.catch(() => (this.groups = []));
	}

	ofKind(...kinds: string[]): Target[] {
		return this.targets.filter((x) => kinds.includes(x.kind));
	}

	/** A new or changed target, as the server answered it */
	put(target: Target): void {
		const at = this.targets.findIndex((x) => x.id === target.id);
		this.targets = at < 0 ? [...this.targets, target] : this.targets.map((x, i) => (i === at ? target : x));
	}

	drop(id: string): void {
		this.targets = this.targets.filter((x) => x.id !== id);
	}
}
