import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import { Agent } from 'node:http';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';
import { ensureKit } from './vite-plugins/kit.ts';
import { licenses } from './vite-plugins/licenses.ts';
import { protos } from './vite-plugins/protos.ts';
import { withRoutesList } from './vite-plugins/routes.ts';

// The shared UI kit (web-ui/kit) is there before anything reads an import
ensureKit();

// Where the console is served from: the root, or the path in ND_UI_BASE
const base = (process.env.ND_UI_BASE ?? '') as '' | `/${string}`;
// The console of the Go server (neodesk-server, CONSOLE_PORT 5000) that
// answers the API, sockets and its own addresses in dev
const backend = process.env.ND_BACKEND ?? 'http://localhost:5000';
// What the server answers at the root: the API, sockets, its own addresses
// (sign-out, downloads, branding, uploaded files, the old addresses that
// redirect), user fonts in /fonts/<family>/ and the images only the server
// has. The app's own fonts and images come from static/.
const serverPaths =
	'^/(?:api|ws|health|logout|register-status|downloads|dev|generator|tenants|remote-dashboard|remote-cdap|remote-desktop' +
	'|css|branding|uploads|wallpapers|protos|console-boot[.]js|favicon[.]svg|img/neodesk_icon[.]png)(?=[/?]|$)' +
	'|^/img/login-slides/|^/fonts/[^/?]+/';
// The proxy keeps its connections to the server open and reuses them.
// Without an agent it opens a new connection for every request, and from a
// container through host.docker.internal some of those connects stall for
// 10 to 60 s under load. Idle connections close after 4 s, before a server
// that closes idle connections at 5 s does, so a request never goes out on
// a connection that is being closed.
const backendAgent = new Agent({ keepAlive: true, timeout: 4000 });

export default defineConfig({
	// The demo build (ND_DEMO=1, demo.neode.sk): no server, see src/lib/demo
	define: { __ND_DEMO__: JSON.stringify(process.env.ND_DEMO === '1') },
	// Several dev servers share this folder (one per worker); each keeps its own dependency cache
	cacheDir: process.env.ND_VITE_CACHE,
	plugins: [
		// The remote viewer's protobuf messages, generated from neodesk-server/protos
		protos(),
		// licenses.txt next to the code; fails the build on a license the console may not ship
		licenses(),
		sveltekit({
			// routes.json beside index.html: the server answers addresses no page has with 404
			adapter: withRoutesList(
				adapter({
					pages: 'build',
					assets: 'build',
					fallback: 'index.html',
					precompress: true,
					strict: true
				}),
				'build'
			),
			paths: { base, relative: false },
			appDir: '_ui',
			csp: {
				mode: 'hash',
				directives: {
					'default-src': ['self'],
					'script-src': ['self'],
					// Scripts are hash-only. Styles may be inline: xterm (terminals in server
					// management, IoT devices and the device panel) writes <style> elements
					// and per-cell style attributes, and SvelteKit's route announcer has a
					// style attribute. All outside data renders as text, so nothing can
					// inject markup to abuse this.
					'style-src': ['self', 'unsafe-inline'],
					'img-src': ['self', 'data:', 'blob:'],
					'font-src': ['self'],
					'connect-src': ['self'],
					'media-src': ['self', 'blob:'],
					'worker-src': ['self', 'blob:'],
					'frame-src': ['none'],
					'object-src': ['none'],
					'base-uri': ['self'],
					'form-action': ['self']
				}
			},
			version: { pollInterval: 0 },
			compilerOptions: { runes: true }
		})
	],
	server: {
		port: 5173,
		strictPort: true,
		// Windows bind mounts don't deliver file events into containers
		watch: process.env.ND_POLL ? { usePolling: true, interval: 300 } : undefined,
		proxy: {
			// Under another base, everything outside it goes to the server
			[base === '' ? serverPaths : `^/(?!${base.slice(1)}(/|$))`]: {
				target: backend,
				changeOrigin: false,
				ws: true,
				agent: backendAgent
			}
		}
	},
	build: {
		target: 'es2022',
		cssMinify: true,
		reportCompressedSize: true,
		rolldownOptions: {
			output: {
				// Fewer files on first load (about 8 instead of 24 for the device list):
				// over HTTP/1.1 a browser fetches six at a time. "runtime" is Svelte and
				// valibot, "core" the shell, components, state and API client every
				// page uses. Parts that load on demand stay out (terminal, chart, QR,
				// diagram), and so does each page's own code.
				// A group also takes in what its modules import, which here includes
				// SvelteKit's runtime. "boot" keeps the two modules SvelteKit's start
				// and app entries need (Vite's preload helper and SvelteKit's payload)
				// in a chunk of their own: if they sat in "core", the entries would
				// load core, and with it `version = payload.version` in $app/env,
				// before SvelteKit has set the payload. The version would never match
				// and every not-found page would reload forever.
				codeSplitting: {
					groups: [
						{
							name: 'boot',
							test: /(\0vite\/preload-helper\.js|@sveltejs[\\/]kit[\\/]src[\\/]runtime[\\/]client[\\/]payload\.js)$/,
							priority: 4
						},
						{
							name: 'runtime',
							test: /node_modules[\\/](svelte|esm-env|devalue|clsx|valibot)[\\/]/,
							priority: 3
						},
						{
							name: 'core',
							test: (id) =>
								/src[\\/]lib[\\/]((ui|state|shell|i18n|util)[\\/]|nav\.ts|api[\\/](client|console)\.ts)/.test(
									id
								) &&
								!/[\\/](Terminal\.svelte|terminal\.ts|Chart\.svelte|QR\.svelte|ConnectionDiagram\.svelte)/.test(
									id
								),
							priority: 2
						}
					]
				}
			}
		}
	},
	test: {
		include: ['tests/unit/**/*.test.ts', 'src/**/*.test.ts'],
		environment: 'jsdom',
		globals: true,
		setupFiles: ['tests/unit/setup.ts'],
		restoreMocks: true,
		// The remote viewer's libraries run in the test's realm, like the viewer's own
		// code: jsdom's Uint8Array is not Node's, and tweetnacl and protobuf.js check
		// byte arrays with instanceof
		server: { deps: { inline: ['protobufjs', /@protobufjs[\\/]/, 'tweetnacl', 'jmuxer'] } }
	},
	resolve: {
		// protobuf.js asks for long.js, which the remote viewer does without (see the file)
		alias: [
			{
				find: /^long$/,
				replacement: fileURLToPath(new URL('./src/lib/remote/client/no-long.ts', import.meta.url))
			}
		],
		// One Svelte for the console and the kit, also if the kit got a node_modules of its own
		dedupe: ['svelte', '@sveltejs/kit'],
		...(process.env.VITEST ? { conditions: ['browser'] } : {})
	}
});
