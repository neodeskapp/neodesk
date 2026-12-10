/**
 * The names and addresses of the test instance a recording comes from, which
 * the demo must not show (build.ts writes the demo's own instead, check.ts
 * fails when one is left).
 */

/** The demo's server, under the sample company's domain that the demo's data uses */
export const DEMO_HOST = 'desk.fernhill-it.de';

/** The name of a test instance: the local stack's bdgo-<name>, the CI stack's ndgo-<name> */
export const TEST_HOST = /\b(?:bdgo|ndgo)-[a-z0-9-]+\b/g;

/** An address on a Docker network, 172.17.0.0 to 172.31.255.255 (172.16.0.0/12 itself is text) */
export const DOCKER_ADDRESS = /\b172\.(?:1[7-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b/g;

/** Every test instance name and Docker address in a text */
export function testTraces(text: string): string[] {
	return [...text.matchAll(TEST_HOST), ...text.matchAll(DOCKER_ADDRESS)].map((m) => m[0]);
}
