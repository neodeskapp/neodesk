/**
 * "Hold alerts for these devices while the task runs" on a fleet task:
 * which task types offer it and which tick it by default. The API server
 * keeps it with the task, and each run of the task, whatever started it
 * (made to run now, Run now, its schedule), gets a maintenance window for
 * its devices from its start until its last device reports
 * (routes/fleet/hold.go, #618).
 */

/** The task types that can hold the alerts of their devices */
export const HOLD_TYPES: readonly string[] = ['update', 'install', 'restart', 'script'];

/** Whether a task of the type offers the option */
export function canHold(type: string): boolean {
	return HOLD_TYPES.includes(type);
}

/** Whether the option starts ticked on a new task: on for updates and restarts */
export function holdByDefault(type: string): boolean {
	return type === 'update' || type === 'restart';
}

/** The option's state: what the person chose, else the type's default */
export function holdChosen(type: string, chosen: boolean | null): boolean {
	if (!canHold(type)) return false;
	return chosen ?? holdByDefault(type);
}
