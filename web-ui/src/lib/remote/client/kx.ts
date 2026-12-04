/**
 * Key exchange versions of the session stream, as RustDesk's hbb_common
 * numbers them (tcp.rs KX_VERSION_LATEST) and neodesk-server/crypto/kx.go
 * runs them.
 *
 * Version 0 is the original scheme and what an absent field means: one
 * secretbox key for both directions, each side counting its nonces from 1, so
 * the n-th frame each way is sealed under the same key and nonce. Version 1
 * splits the exchanged key into one key per direction, bound to the handshake
 * transcript, and keeps the nonce layout.
 *
 * The device offers its newest version in IdPk.kx_version, inside its signed
 * identity; the viewer, as controller, picks the highest both speak and says
 * so in PublicKey.kx_version. A later version (a hybrid post-quantum exchange)
 * gets the next number and a case in splitSessionKeys.
 */

export const KX_VERSION_LATEST = 1;

/** The version to run against a device that advertised `advertised`: the highest both speak */
export function kxVersionFor(advertised: number): number {
	return Math.min(advertised >>> 0, KX_VERSION_LATEST);
}

/**
 * Why a device that offers `offered` is refused under the server's minimum
 * key exchange version (Settings, Joining, Oldest key exchange), or '' when
 * it is not. The viewer checks it after the device proved its identity and
 * before it sends anything sealed.
 */
export function kxBelowMinimum(offered: number, minimum: number): string {
	const have = offered >>> 0;
	const min = minimum >>> 0;
	if (have >= min) return '';
	return `The device offers key exchange version ${have}; this server accepts version ${min} and newer`;
}

/** What both sides saw during the key exchange, each from its own side of the wire */
export interface KxTranscript {
	/** The ephemeral public key of the side that sent the sealed key (the viewer) */
	initiatorPk: Uint8Array;
	/** The ephemeral public key the sealed key was sealed to (the device's, from its SignedId) */
	responderPk: Uint8Array;
	/** The version the device advertised */
	advertised: number;
	/** The version the viewer picked */
	picked: number;
}

/** A side's sending and receiving key */
export interface KxSessionKeys {
	send: Uint8Array;
	recv: Uint8Array;
}

const SPLIT_CONTEXT = new TextEncoder().encode('rdkx-spl');
const SPLIT_INITIATOR = 1;
const SPLIT_RESPONDER = 2;

const MASK64 = (1n << 64n) - 1n;
const IV = [
	0x6a09e667f3bcc908n,
	0xbb67ae8584caa73bn,
	0x3c6ef372fe94f82bn,
	0xa54ff53a5f1d36f1n,
	0x510e527fade682d1n,
	0x9b05688c2b3e6c1fn,
	0x1f83d9abfb41bd6bn,
	0x5be0cd19137e2179n
];
const SIGMA = [
	[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
	[14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
	[11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
	[7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
	[9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
	[2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
	[12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
	[13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
	[6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
	[10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0]
];

const rotr64 = (x: bigint, n: bigint) => ((x >> n) | (x << (64n - n))) & MASK64;

function readU64(b: Uint8Array, at: number): bigint {
	let v = 0n;
	for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(b[at + i] ?? 0);
	return v;
}

/**
 * Keyed BLAKE2b (RFC 7693), as libsodium's crypto_generichash. Only for the
 * two short derivations per session, so plain BigInt arithmetic.
 */
export function blake2b(data: Uint8Array, key: Uint8Array, outLen = 32): Uint8Array {
	if (outLen < 1 || outLen > 64 || key.length > 64) throw new Error('blake2b: bad length');
	const h = IV.slice();
	h[0] = (h[0] as bigint) ^ 0x01010000n ^ (BigInt(key.length) << 8n) ^ BigInt(outLen);

	// A key is its own first block, zero-padded.
	let input = data;
	if (key.length > 0) {
		input = new Uint8Array(128 + data.length);
		input.set(key);
		input.set(data, 128);
	}
	const blocks = Math.max(1, Math.ceil(input.length / 128));
	const v: bigint[] = new Array(16).fill(0n);
	const m: bigint[] = new Array(16).fill(0n);
	const block = new Uint8Array(128);
	for (let bi = 0; bi < blocks; bi++) {
		const last = bi === blocks - 1;
		block.fill(0);
		block.set(input.subarray(bi * 128, Math.min(input.length, bi * 128 + 128)));
		const counter = BigInt(last ? input.length : (bi + 1) * 128);
		for (let i = 0; i < 16; i++) m[i] = readU64(block, i * 8);
		for (let i = 0; i < 8; i++) {
			v[i] = h[i] as bigint;
			v[i + 8] = IV[i] as bigint;
		}
		v[12] = (v[12] as bigint) ^ (counter & MASK64);
		v[13] = (v[13] as bigint) ^ (counter >> 64n);
		if (last) v[14] = (v[14] as bigint) ^ MASK64;
		const g = (a: number, b: number, c: number, d: number, x: bigint, y: bigint) => {
			v[a] = ((v[a] as bigint) + (v[b] as bigint) + x) & MASK64;
			v[d] = rotr64((v[d] as bigint) ^ (v[a] as bigint), 32n);
			v[c] = ((v[c] as bigint) + (v[d] as bigint)) & MASK64;
			v[b] = rotr64((v[b] as bigint) ^ (v[c] as bigint), 24n);
			v[a] = ((v[a] as bigint) + (v[b] as bigint) + y) & MASK64;
			v[d] = rotr64((v[d] as bigint) ^ (v[a] as bigint), 16n);
			v[c] = ((v[c] as bigint) + (v[d] as bigint)) & MASK64;
			v[b] = rotr64((v[b] as bigint) ^ (v[c] as bigint), 63n);
		};
		for (let r = 0; r < 12; r++) {
			const s = SIGMA[r % 10] as number[];
			const mm = (i: number) => m[s[i] as number] as bigint;
			g(0, 4, 8, 12, mm(0), mm(1));
			g(1, 5, 9, 13, mm(2), mm(3));
			g(2, 6, 10, 14, mm(4), mm(5));
			g(3, 7, 11, 15, mm(6), mm(7));
			g(0, 5, 10, 15, mm(8), mm(9));
			g(1, 6, 11, 12, mm(10), mm(11));
			g(2, 7, 8, 13, mm(12), mm(13));
			g(3, 4, 9, 14, mm(14), mm(15));
		}
		for (let i = 0; i < 8; i++) h[i] = (h[i] as bigint) ^ (v[i] as bigint) ^ (v[i + 8] as bigint);
	}
	const out = new Uint8Array(64);
	for (let i = 0; i < 8; i++) {
		let x = h[i] as bigint;
		for (let j = 0; j < 8; j++) {
			out[i * 8 + j] = Number(x & 0xffn);
			x >>= 8n;
		}
	}
	return out.slice(0, outLen);
}

function le32(n: number): Uint8Array {
	const b = new Uint8Array(4);
	new DataView(b.buffer).setUint32(0, n >>> 0, true);
	return b;
}

/**
 * keyed BLAKE2b-256 over "rdkx-spl" || direction || advertised LE32 ||
 * picked LE32 || initiator pk || responder pk, keyed with the exchanged key:
 * hbb_common's Encrypt::derive_subkey byte for byte.
 */
function deriveSubkey(key: Uint8Array, direction: number, t: KxTranscript): Uint8Array {
	if (t.initiatorPk.length !== 32 || t.responderPk.length !== 32) {
		throw new Error('key exchange transcript has a public key of the wrong length');
	}
	const parts = [
		SPLIT_CONTEXT,
		Uint8Array.of(direction),
		le32(t.advertised),
		le32(t.picked),
		t.initiatorPk,
		t.responderPk
	];
	const data = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
	let at = 0;
	for (const p of parts) {
		data.set(p, at);
		at += p.length;
	}
	return blake2b(data, key, 32);
}

/**
 * One side's sending and receiving key under the picked version: the
 * exchanged key both ways at 0, one derived key per direction at 1. Any other
 * version is refused rather than run as one of these.
 */
export function splitSessionKeys(key: Uint8Array, isInitiator: boolean, t: KxTranscript): KxSessionKeys {
	switch (t.picked) {
		case 0:
			return { send: key, recv: key };
		case 1: {
			const initiator = deriveSubkey(key, SPLIT_INITIATOR, t);
			const responder = deriveSubkey(key, SPLIT_RESPONDER, t);
			return isInitiator ? { send: initiator, recv: responder } : { send: responder, recv: initiator };
		}
		default:
			throw new Error(`unsupported key exchange version ${t.picked}`);
	}
}
