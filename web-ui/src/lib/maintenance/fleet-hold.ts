/**
 * "Hold alerts for these devices while the task runs" on a new fleet
 * task: which task types offer it and which tick it by default. The
 * server opens a maintenance window for the task's devices from its start
 * until its last device reports (routes/fleet/hold.go); a repeating task
 * gets none.
 */

/** The task types that can hold the alerts of their devices */
export const HOLD_TYPES: readonly string[] = ['update', 'install', 'restart', 'script'];

/** Whether a new task of the type and schedule offers the option */
export function canHold(type: string, scheduleType: string): boolean {
	return HOLD_TYPES.includes(type) && scheduleType !== 'cron';
}

/** Whether the option starts ticked: on for updates and restarts */
export function holdByDefault(type: string): boolean {
	return type === 'update' || type === 'restart';
}

/** The option's state: what the person chose, else the type's default */
export function holdChosen(type: string, scheduleType: string, chosen: boolean | null): boolean {
	if (!canHold(type, scheduleType)) return false;
	return chosen ?? holdByDefault(type);
}
