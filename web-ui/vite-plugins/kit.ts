/**
 * The shared UI kit is the git submodule web-ui/kit (neodeskapp/ui). A
 * checkout without it (git worktree add, a clone without
 * --recurse-submodules) gets it here, before Vite, vitest or svelte-kit
 * sync read a single import; when that fails, the one line says what to run.
 */
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

export const KIT_DIR = path.resolve(import.meta.dirname, '..', 'kit');

export function ensureKit(dir: string = KIT_DIR): void {
	if (fs.existsSync(path.join(dir, 'package.json'))) return;
	try {
		execFileSync('git', ['submodule', 'update', '--init', '--', path.relative(path.dirname(dir), dir)], {
			cwd: path.dirname(dir),
			stdio: 'ignore'
		});
	} catch {
		/* says so below */
	}
	if (!fs.existsSync(path.join(dir, 'package.json')))
		throw new Error('web-ui/kit is missing: run "git submodule update --init web-ui/kit" in the repository');
}
