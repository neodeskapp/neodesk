/**
 * The logic of the incoming call notice (IncomingCalls.svelte): who calls,
 * and which calls are shown.
 */
import type { NeoPBXIncomingCall } from '#lib/api/neopbx.ts';

/** The caller's name: the first person of this console with the number, else NeoPBX's name, else the number. */
export function callerName(call: NeoPBXIncomingCall): string {
	return call.people[0]?.name || call.name || call.number;
}

/** The calls not dismissed, at most three, the newest first as NeoPBX lists them. */
export function visibleCalls(
	calls: readonly NeoPBXIncomingCall[],
	dismissed: readonly string[]
): NeoPBXIncomingCall[] {
	return calls.filter((c) => !dismissed.includes(c.call_id)).slice(0, 3);
}
