/**
 * The servers a recording names that the demo must not show: the test
 * instance it comes from and the sample company's real domain (build.ts
 * writes the demo's own server instead, check.ts fails when one is left).
 */

/** The demo's server: an example name, so the demo points at no real server */
export const DEMO_HOST = 'desk.example.com';

/** The name of a test instance: the local stack's bdgo-<name>, the CI stack's ndgo-<name> */
export const TEST_HOST = /\b(?:bdgo|ndgo)-[a-z0-9-]+\b/g;

/** An address on a Docker network, 172.17.0.0 to 172.31.255.255 (172.16.0.0/12 itself is text) */
export const DOCKER_ADDRESS = /\b172\.(?:1[7-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b/g;

/**
 * A server under the sample company's domain (the seed's relay), which is a
 * real one; its mail addresses (name@fernhill-it.de) stay
 */
export const SAMPLE_HOST = /\b(?:[a-z0-9-]+\.)+fernhill-it\.de\b/g;

/** Every test instance name, Docker address and sample company server in a text */
export function testTraces(text: string): string[] {
	return [TEST_HOST, DOCKER_ADDRESS, SAMPLE_HOST].flatMap((rx) => [...text.matchAll(rx)].map((m) => m[0]));
}
