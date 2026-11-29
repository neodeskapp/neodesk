<!--
  Settings › General › Prometheus metrics: the server's metrics settings as
  it read them at its start (GET /api/settings/metrics), read-only. Each is
  a variable of the environment file that takes a restart, so a row shows
  the value in force and where it comes from ("Set in the environment
  file (METRICS_DB), change it there and restart the server" or "Built-in
  default"), and no control. The first row says where /metrics answers.
  METRICS_TOKEN comes only as set or not set; the page never gets the
  token. A setting this page does not know (a newer server) is left out.

  Element ids: the group is metrics-settings, each row metrics-<key>
  (search-index.ts points at them).
-->
<script lang="ts">
	import { getMetricsSettings, type MetricsSetting, type MetricsSettings } from '#lib/api/settings.ts';
	import { t, tf } from '#lib/i18n/i18n.svelte.ts';
	import Notice from '#lib/ui/Notice.svelte';
	import States from '#lib/ui/States.svelte';
	import SettingRow, { type ValueSource } from '#lib/ui/settings/SettingRow.svelte';
	import SettingsGroup from '#lib/ui/settings/SettingsGroup.svelte';
	import { DOCS_URL } from '#lib/util/links.ts';

	const MONITORING_DOCS = `${DOCS_URL}/operations/monitoring`;

	let data = $state.raw<MetricsSettings | null>(null);
	let error = $state('');

	async function load() {
		try {
			data = await getMetricsSettings();
			error = '';
		} catch (err) {
			error = err instanceof Error && err.message ? err.message : t('errors.server_error');
		}
	}

	$effect(() => {
		void load();
	});

	/** The rows this page knows, by the server's key, in the server's order */
	const ROWS: Readonly<Record<string, () => { label: string; help: string }>> = {
		enabled: () => ({
			label: tf('settings.metrics.enabled', 'Metrics'),
			help: tf(
				'settings.metrics.enabled_help',
				'Turns every /metrics address on or off. Off, they answer 404.'
			)
		}),
		runtime: () => ({
			label: tf('settings.metrics.runtime', 'Go runtime and process'),
			help: tf(
				'settings.metrics.runtime_help',
				'Memory, garbage collection, threads, CPU time and open files.'
			)
		}),
		http: () => ({
			label: tf('settings.metrics.http', 'API requests'),
			help: tf(
				'settings.metrics.http_help',
				'Requests to the server and the console by route, with their status and duration.'
			)
		}),
		rendezvous: () => ({
			label: tf('settings.metrics.rendezvous', 'Connection requests'),
			help: tf(
				'settings.metrics.rendezvous_help',
				'Hole punching and relay requests, why they failed and how long they took.'
			)
		}),
		relay: () => ({
			label: tf('settings.metrics.relay', 'Relay traffic'),
			help: tf('settings.metrics.relay_help', 'Bytes relayed and how long relay sessions last.')
		}),
		db: () => ({
			label: tf('settings.metrics.db', 'Database'),
			help: tf('settings.metrics.db_help', 'Query times, query errors and the connection pool.')
		}),
		auth: () => ({
			label: tf('settings.metrics.auth', 'Sign-ins'),
			help: tf('settings.metrics.auth_help', 'Sign-ins by result and failed two-factor codes.')
		}),
		events: () => ({
			label: tf('settings.metrics.events', 'Events'),
			help: tf('settings.metrics.events_help', 'Events the server published and the ones it dropped.')
		}),
		jobs: () => ({
			label: tf('settings.metrics.jobs', 'Background jobs'),
			help: tf(
				'settings.metrics.jobs_help',
				'Runs of scheduled jobs such as backups and cleanups, and whether the last run worked.'
			)
		}),
		console: () => ({
			label: tf('settings.metrics.console', "Console's own metrics"),
			help: tf(
				'settings.metrics.console_help',
				"The console's requests, sign-ins and jobs at /metrics on the console's port."
			)
		}),
		http_buckets: () => ({
			label: tf('settings.metrics.buckets', 'Request duration buckets'),
			help: tf('settings.metrics.buckets_help', 'Upper bounds in seconds of the request duration histogram.')
		}),
		listen: () => ({
			label: tf('settings.metrics.listen', 'Separate metrics address'),
			help: tf(
				'settings.metrics.listen_help',
				"An address of its own for the server's /metrics, such as :21130."
			)
		}),
		public: () => ({
			label: tf('settings.metrics.public', 'Open to everyone'),
			help: tf(
				'settings.metrics.public_help',
				'Anyone who reaches the port can read /metrics without signing in.'
			)
		}),
		ip_allowlist: () => ({
			label: tf('settings.metrics.allowlist', 'Allowed addresses'),
			help: tf(
				'settings.metrics.allowlist_help',
				'IP addresses and networks that may read /metrics without signing in.'
			)
		}),
		token: () => ({
			label: tf('settings.metrics.token', 'Bearer token'),
			help: tf(
				'settings.metrics.token_help',
				'A token Prometheus sends in the Authorization header. It is never shown here.'
			)
		})
	};

	const known = $derived((data?.settings ?? []).filter((s) => Object.hasOwn(ROWS, s.key)));

	const onOff = (v: unknown) => (v === true ? tf('settings.side.on', 'On') : tf('settings.side.off', 'Off'));
	const list = (v: unknown) => (Array.isArray(v) ? v.map(String) : []);

	function valueText(s: MetricsSetting): string {
		switch (s.key) {
			case 'http_buckets':
				return list(s.value).join(', ');
			case 'listen':
				return (
					String(s.value ?? '') || tf('settings.metrics.listen_none', 'None, /metrics is on the API port')
				);
			case 'ip_allowlist':
				return list(s.value).join(', ') || tf('settings.metrics.allowlist_none', 'None');
			case 'token':
				return s.value === true
					? tf('settings.metrics.token_set', 'Set')
					: tf('settings.metrics.token_not_set', 'Not set');
			default:
				return onOff(s.value);
		}
	}

	function source(s: MetricsSetting): ValueSource {
		if (s.value_source === 'environment')
			return {
				kind: 'environment',
				text: tf(
					'settings.metrics.source_env',
					'Set in the environment file ({name}), change it there and restart the server',
					{ name: s.env_var }
				)
			};
		return { kind: 'default', text: tf('settings_ui.source_default', 'Built-in default'), visible: true };
	}

	const endpoints = $derived(
		(data?.endpoints ?? []).map((e) => {
			if (e.target === 'console')
				return e.https
					? tf('settings.metrics.at_console_https', 'Console: port {port} (HTTPS)', { port: e.port ?? '' })
					: tf('settings.metrics.at_console', 'Console: port {port}', { port: e.port ?? '' });
			return e.address
				? tf('settings.metrics.at_listen', 'Server: {address}', { address: e.address })
				: tf('settings.metrics.at_api_port', 'Server: API port {port}', { port: e.port ?? '' });
		})
	);
</script>

<SettingsGroup
	id="metrics-settings"
	title={tf('settings.metrics.title', 'Prometheus metrics')}
	description={tf(
		'settings.metrics.desc',
		'What the server shows Prometheus at /metrics. The server reads these values from its environment file when it starts.'
	)}
	consequence={tf('settings.metrics.effect', 'Change them in the environment file, then restart the server.')}
>
	{#snippet note()}
		<p class="metrics-note" id="metrics-docs">
			<a href={MONITORING_DOCS} target="_blank" rel="noopener noreferrer"
				>{tf('settings.metrics.docs_link', 'Set up monitoring with Prometheus')}</a
			>
		</p>
		{#if error}
			<States kind="error" message={error} onretry={() => void load()} />
		{:else if data && !data.available}
			<Notice
				id="metrics-unavailable"
				message={tf(
					'settings.metrics.unavailable',
					'The server did not send its metrics settings. Look them up in its environment file.'
				)}
			/>
		{/if}
	{/snippet}
	{#if !data && !error}
		<States kind="loading" />
	{:else if data?.available}
		<SettingRow
			id="metrics-endpoints"
			label={tf('settings.metrics.endpoints', 'Where /metrics answers')}
			help={tf(
				'settings.metrics.endpoints_help',
				'Relay nodes have their own address, set with NODE_METRICS_PORT on each node.'
			)}
			group
		>
			{#snippet control(f)}
				<div class="metrics-value" id={f.id}>
					{#if endpoints.length}
						{#each endpoints as line (line)}<p>{line}</p>{/each}
					{:else}
						<p>{tf('settings.metrics.at_nowhere', 'Nowhere, metrics are off')}</p>
					{/if}
				</div>
			{/snippet}
		</SettingRow>
		{#each known as s (s.key)}
			{@const row = ROWS[s.key]?.()}
			<SettingRow
				id={`metrics-${s.key.replaceAll('_', '-')}`}
				label={row?.label ?? s.key}
				help={row?.help}
				keyName={s.env_var}
				source={source(s)}
				group
			>
				{#snippet control(f)}
					<p class="metrics-value" id={f.id} data-value-of={s.env_var}>{valueText(s)}</p>
				{/snippet}
			</SettingRow>
		{/each}
	{/if}
</SettingsGroup>

<style>
	.metrics-note {
		margin: 0;
		font-size: var(--text-sm);
	}
	.metrics-value {
		margin: 0;
		overflow-wrap: anywhere;
		font-variant-numeric: tabular-nums;
	}
	.metrics-value p {
		margin: 0;
	}
</style>
