/**
 * A flag that follows `when`, turning on two frames later and off at once.
 *
 * Settings › Branding and Appearance show the groups of a custom branding
 * when the branding mode changes. Chromium drops the layout of the mode's
 * own row when that row changes in the same frame in which the big block
 * of groups appears (both sit in size containers for container queries):
 * the row keeps its DOM and computed style but draws nothing. Showing the
 * block once the change has been laid out avoids it. Must be called while a
 * component is set up (it uses $effect).
 */
export function onNextFrame(when: () => boolean): { readonly on: boolean } {
	let on = $state(false);
	$effect(() => {
		if (!when()) {
			on = false;
			return;
		}
		if (typeof requestAnimationFrame !== 'function') {
			const id = setTimeout(() => (on = true), 0);
			return () => clearTimeout(id);
		}
		// Two frames: a callback of the first runs before that frame's layout,
		// so the change itself has to be laid out once before the block shows
		let id = requestAnimationFrame(() => {
			id = requestAnimationFrame(() => (on = true));
		});
		return () => cancelAnimationFrame(id);
	});
	return {
		get on() {
			return on;
		}
	};
}
