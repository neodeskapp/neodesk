/**
 * The values of a Go file's string constants whose names start with prefix:
 * `StageAPILogin = "api.login"`, also with a type (`StageX Stage = "x"`) or
 * a comment after the value (`ReasonMAC = "mac" // a shared MAC`).
 */
export function goConstants(source: string, prefix: string): string[] {
	const line = new RegExp(`^\\s*${prefix}\\w*(?:\\s+\\w+)?\\s*=\\s*"([^"]+)"\\s*(?://.*)?$`, 'gm');
	return [...source.matchAll(line)].map(([, value]) => value ?? '');
}
