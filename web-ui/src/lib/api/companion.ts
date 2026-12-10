/**
 * NeoDesk Companion releases (console/routes/phase45): the signed
 * Companion release this server imported from GitHub and serves on
 * /portal. Reading and importing need enrollment.manage.
 */

import * as v from 'valibot';
import { api } from './client.ts';

export const CompanionRelease = v.looseObject({
	tag: v.optional(v.nullable(v.string()), ''),
	imported_at: v.optional(v.nullable(v.union([v.string(), v.number()])), null),
	manifest: v.optional(
		v.nullable(v.looseObject({ assets: v.optional(v.nullable(v.array(v.unknown()))) })),
		null
	)
});
export type CompanionRelease = v.InferOutput<typeof CompanionRelease>;

/** Imported releases, the newest first */
export async function listReleases(signal?: AbortSignal): Promise<CompanionRelease[]> {
	const out = await api(
		v.looseObject({ releases: v.optional(v.nullable(v.array(CompanionRelease))) }),
		'/api/companion-releases',
		{
			signal
		}
	);
	return out.releases ?? [];
}

/**
 * Start importing the latest signed release: the server checks its tag and
 * answers at once, then downloads and checks its files; getAutoImport says
 * importing until the import has ended and what it found. Resolves the
 * release's tag. A 409 import_running means another import runs.
 */
export async function importLatest(): Promise<string> {
	const out = await api(
		v.looseObject({ tag: v.optional(v.nullable(v.string())) }),
		'/api/companion-releases/sync',
		{
			method: 'POST',
			body: {}
		}
	);
	return out.tag ?? '';
}

/** Installers in a release */
export function installerCount(r: CompanionRelease): number {
	return r.manifest?.assets?.length ?? 0;
}

/** How many Companions of a kind (generic, embedded) run a version; '' is no version reported */
export const CompanionVersionCount = v.looseObject({
	kind: v.optional(v.nullable(v.string()), ''),
	version: v.optional(v.nullable(v.string()), ''),
	count: v.optional(v.nullable(v.number()), 0)
});
export type CompanionVersionCount = v.InferOutput<typeof CompanionVersionCount>;

/**
 * The automatic import of new releases (GET and PUT
 * /api/companion-releases/auto-import): whether it is paused, what its last
 * look found, the release installed Companions update to (offered) and the
 * versions of the Companions seen in the last 90 days.
 */
export const AutoImport = v.looseObject({
	paused: v.optional(v.nullable(v.boolean()), false),
	paused_by: v.optional(v.nullable(v.string()), ''),
	paused_at: v.optional(v.nullable(v.string()), ''),
	last_check: v.optional(v.nullable(v.string()), ''),
	/** imported, up_to_date or failed */
	last_result: v.optional(v.nullable(v.string()), ''),
	last_import: v.optional(v.nullable(v.string()), ''),
	last_import_at: v.optional(v.nullable(v.string()), ''),
	last_error: v.optional(v.nullable(v.string()), ''),
	interval_hours: v.optional(v.nullable(v.number()), 6),
	/** An import runs, by hand or the automatic one */
	importing: v.optional(v.nullable(v.boolean()), false),
	/** NEODESK_COMPANION_AUTO_IMPORT=off: the import doesn't run on this server */
	off: v.optional(v.nullable(v.boolean()), false),
	offered: v.optional(v.nullable(v.string()), null),
	versions: v.optional(v.nullable(v.array(CompanionVersionCount)), [])
});
export type AutoImport = v.InferOutput<typeof AutoImport>;

/** The automatic import's state */
export async function getAutoImport(signal?: AbortSignal): Promise<AutoImport> {
	return api(AutoImport, '/api/companion-releases/auto-import', { signal });
}

/** Pause or resume the automatic import; importing by hand works either way */
export async function setAutoImportPaused(paused: boolean): Promise<AutoImport> {
	return api(AutoImport, '/api/companion-releases/auto-import', { method: 'PUT', body: { paused } });
}

const UpdateGroup = v.picklist(['pilot', 'production', '']);
export type UpdateGroup = v.InferOutput<typeof UpdateGroup>;

const Rollout = v.object({
	groups: v.array(
		v.object({
			name: UpdateGroup,
			tag: v.string(),
			version: v.string(),
			rollback_from: v.string(),
			rollback_tags: v.array(v.string()),
			results: v.record(v.string(), v.number())
		})
	),
	devices: v.array(
		v.object({
			device_id: v.string(),
			group: UpdateGroup,
			kind: v.string(),
			version: v.string(),
			platform: v.string(),
			assignable: v.boolean(),
			result: v.string(),
			seen_at: v.string()
		})
	),
	releases: v.array(v.string())
});
export type Rollout = v.InferOutput<typeof Rollout>;

export type RolloutChange =
	| { action: 'assign'; device_id: string; group: UpdateGroup }
	| { action: 'pin' | 'rollback'; group: UpdateGroup; tag: string; expected_tag: string }
	| { action: 'promote'; tag: string; expected_tag: string };

const rolloutPath = '/api/companion-releases/rollout';

export function getRollout(): Promise<Rollout> {
	return api(Rollout, rolloutPath);
}

export function changeRollout(body: RolloutChange): Promise<Rollout> {
	return api(Rollout, rolloutPath, { method: 'PUT', body });
}
