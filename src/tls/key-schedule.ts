import { ml_kem1024, ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { TLS_HANDSHAKE_TYPE } from "./constants";

type Tls13HashName = "SHA-256" | "SHA-384";

interface EphemeralClientKeys {
	x25519KeyPair: CryptoKeyPair;
	x25519PublicBytes: Uint8Array;
	mlkem768PublicBytes: Uint8Array;
	mlkem768SecretBytes: Uint8Array;
	x25519Mlkem768OfferBytes: Uint8Array; // 1216 bytes: mlkem768_ek (1184) || x25519_pub (32) per RFC 10024 §4.1
	// Optional keys generated on-demand if a server requests HelloRetryRequest for another group
	p256KeyPair?: CryptoKeyPair;
	p384KeyPair?: CryptoKeyPair;
	mlkem1024SecretBytes?: Uint8Array;
}

async function exportRawPublicKey(publicKey: CryptoKey): Promise<Uint8Array> {
	const raw = (await crypto.subtle.exportKey("raw", publicKey)) as ArrayBuffer;
	return new Uint8Array(raw);
}

function ecdhDeriveParams(
	name: "X25519" | "ECDH",
	peerPublicKey: CryptoKey,
): SubtleCryptoDeriveKeyAlgorithm {
	// workerd's generated .d.ts escapes C++ keyword `public` as `$public`, while Web Crypto runtime uses `public`
	return { name, public: peerPublicKey } as unknown as SubtleCryptoDeriveKeyAlgorithm;
}

/**
 * Generate ephemeral client key shares for a 1-RTT TLS 1.3 handshake supporting both
 * `X25519MLKEM768` (0x11ec, RFC 10024) and classical `x25519` (0x001d).
 */
export async function generateInitialClientKeyShares(
	includePqc: boolean,
): Promise<EphemeralClientKeys> {
	const x25519KeyPair = (await crypto.subtle.generateKey({ name: "X25519" }, true, [
		"deriveBits",
	])) as CryptoKeyPair;
	const x25519PublicBytes = await exportRawPublicKey(x25519KeyPair.publicKey);

	if (!includePqc) {
		return {
			x25519KeyPair,
			x25519PublicBytes,
			mlkem768PublicBytes: new Uint8Array(0),
			mlkem768SecretBytes: new Uint8Array(0),
			x25519Mlkem768OfferBytes: new Uint8Array(0),
		};
	}

	const mlkem = ml_kem768.keygen();
	// RFC 10024 §4.1: For X25519MLKEM768, client share = ML-KEM-768 ek (1184B) || X25519 share (32B)
	const x25519Mlkem768OfferBytes = new Uint8Array(1184 + 32);
	x25519Mlkem768OfferBytes.set(mlkem.publicKey, 0);
	x25519Mlkem768OfferBytes.set(x25519PublicBytes, 1184);

	return {
		x25519KeyPair,
		x25519PublicBytes,
		mlkem768PublicBytes: mlkem.publicKey,
		mlkem768SecretBytes: mlkem.secretKey,
		x25519Mlkem768OfferBytes,
	};
}

/**
 * Generate an on-demand client key share when a TLS 1.3 server responds with `HelloRetryRequest`
 * selecting a group not included in `ClientHello1.key_share` (e.g. `secp256r1`, `secp384r1`,
 * `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM768`, or `MLKEM1024`).
 */
export async function generateHrrKeyShareForGroup(
	group: number,
	keys: EphemeralClientKeys,
): Promise<Uint8Array | null> {
	switch (group) {
		case 0x001d: // x25519
			return keys.x25519PublicBytes;

		case 0x11ec: // X25519MLKEM768
			return keys.x25519Mlkem768OfferBytes;

		case 0x0201: {
			// Pure MLKEM768
			if (keys.mlkem768PublicBytes.length === 1184) {
				return keys.mlkem768PublicBytes;
			}
			const kp = ml_kem768.keygen();
			keys.mlkem768PublicBytes = kp.publicKey;
			keys.mlkem768SecretBytes = kp.secretKey;
			return kp.publicKey;
		}

		case 0x0202: {
			// Pure MLKEM1024
			const kp = ml_kem1024.keygen();
			keys.mlkem1024SecretBytes = kp.secretKey;
			return kp.publicKey;
		}

		case 0x0017: {
			// secp256r1 (65-byte uncompressed point)
			const kp = (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, [
				"deriveBits",
			])) as CryptoKeyPair;
			keys.p256KeyPair = kp;
			return exportRawPublicKey(kp.publicKey);
		}

		case 0x0018: {
			// secp384r1 (97-byte uncompressed point)
			const kp = (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-384" }, true, [
				"deriveBits",
			])) as CryptoKeyPair;
			keys.p384KeyPair = kp;
			return exportRawPublicKey(kp.publicKey);
		}

		case 0x11eb: {
			// SecP256r1MLKEM768 (RFC 10024 §4.1: secp256r1 (65B) || ML-KEM-768 ek (1184B) = 1249B)
			const kp = (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, [
				"deriveBits",
			])) as CryptoKeyPair;
			keys.p256KeyPair = kp;
			const p256Pub = await exportRawPublicKey(kp.publicKey);
			if (keys.mlkem768PublicBytes.length !== 1184) {
				const mk = ml_kem768.keygen();
				keys.mlkem768PublicBytes = mk.publicKey;
				keys.mlkem768SecretBytes = mk.secretKey;
			}
			const combined = new Uint8Array(65 + 1184);
			combined.set(p256Pub, 0);
			combined.set(keys.mlkem768PublicBytes, 65);
			return combined;
		}

		case 0x11ed: {
			// SecP384r1MLKEM1024 (RFC 10024 §4.1: secp384r1 (97B) || ML-KEM-1024 ek (1568B) = 1665B)
			const kp = (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-384" }, true, [
				"deriveBits",
			])) as CryptoKeyPair;
			keys.p384KeyPair = kp;
			const p384Pub = await exportRawPublicKey(kp.publicKey);
			const mk1024 = ml_kem1024.keygen();
			keys.mlkem1024SecretBytes = mk1024.secretKey;
			const combined = new Uint8Array(97 + 1568);
			combined.set(p384Pub, 0);
			combined.set(mk1024.publicKey, 97);
			return combined;
		}

		default:
			return null;
	}
}

/**
 * Derive the TLS 1.3 shared secret (`DHE` or `PQ/T Hybrid`) from the server's `KeyShareEntry`.
 * Verified against RFC 8446 §7.4.2 and RFC 10024 §4.2–4.3.
 */
export async function computeTls13SharedSecret(
	group: number,
	serverKeyShare: Uint8Array,
	keys: EphemeralClientKeys,
): Promise<Uint8Array> {
	switch (group) {
		case 0x11ec: {
			// X25519MLKEM768 (RFC 10024 §4.2 & §4.3):
			// Server share = ML-KEM-768 ct (1088B) || X25519 share (32B) = 1120B
			// Shared secret = ML-KEM ss (32B) || X25519 ss (32B) = 64B
			if (serverKeyShare.length !== 1120) {
				throw new Error(`Invalid X25519MLKEM768 server key share length (${serverKeyShare.length})`);
			}
			const ct = serverKeyShare.subarray(0, 1088);
			const peerX25519 = serverKeyShare.subarray(1088, 1120);
			const mlkemSs = ml_kem768.decapsulate(ct, keys.mlkem768SecretBytes);
			const x25519Ss = await deriveX25519SharedSecret(keys.x25519KeyPair.privateKey, peerX25519);
			const combined = new Uint8Array(64);
			combined.set(mlkemSs, 0);
			combined.set(x25519Ss, 32);
			return combined;
		}

		case 0x001d: {
			// x25519 (32B)
			if (serverKeyShare.length !== 32) {
				throw new Error(`Invalid X25519 server key share length (${serverKeyShare.length})`);
			}
			return deriveX25519SharedSecret(keys.x25519KeyPair.privateKey, serverKeyShare);
		}

		case 0x0201: {
			// Pure MLKEM768 (1088B ct)
			if (serverKeyShare.length !== 1088) {
				throw new Error(`Invalid MLKEM768 server ciphertext length (${serverKeyShare.length})`);
			}
			return ml_kem768.decapsulate(serverKeyShare, keys.mlkem768SecretBytes);
		}

		case 0x0202: {
			// Pure MLKEM1024 (1568B ct)
			if (serverKeyShare.length !== 1568 || !keys.mlkem1024SecretBytes) {
				throw new Error(`Invalid MLKEM1024 server ciphertext length (${serverKeyShare.length})`);
			}
			return ml_kem1024.decapsulate(serverKeyShare, keys.mlkem1024SecretBytes);
		}

		case 0x0017: {
			// secp256r1 (65B uncompressed point)
			if (serverKeyShare.length !== 65 || !keys.p256KeyPair) {
				throw new Error("Invalid secp256r1 server key share");
			}
			const peerKey = await crypto.subtle.importKey(
				"raw",
				serverKeyShare,
				{ name: "ECDH", namedCurve: "P-256" },
				false,
				[],
			);
			return new Uint8Array(
				await crypto.subtle.deriveBits(
					ecdhDeriveParams("ECDH", peerKey),
					keys.p256KeyPair.privateKey,
					256,
				),
			);
		}

		case 0x0018: {
			// secp384r1 (97B uncompressed point)
			if (serverKeyShare.length !== 97 || !keys.p384KeyPair) {
				throw new Error("Invalid secp384r1 server key share");
			}
			const peerKey = await crypto.subtle.importKey(
				"raw",
				serverKeyShare,
				{ name: "ECDH", namedCurve: "P-384" },
				false,
				[],
			);
			return new Uint8Array(
				await crypto.subtle.deriveBits(
					ecdhDeriveParams("ECDH", peerKey),
					keys.p384KeyPair.privateKey,
					384,
				),
			);
		}

		case 0x11eb: {
			// SecP256r1MLKEM768 (RFC 10024 §4.2 & §4.3):
			// Server share = secp256r1 (65B) || ML-KEM-768 ct (1088B) = 1153B
			// Shared secret = ECDHE ss (32B) || ML-KEM ss (32B) = 64B
			if (serverKeyShare.length !== 1153 || !keys.p256KeyPair) {
				throw new Error(`Invalid SecP256r1MLKEM768 server share (${serverKeyShare.length})`);
			}
			const peerP256 = serverKeyShare.subarray(0, 65);
			const ct = serverKeyShare.subarray(65, 1153);
			const peerKey = await crypto.subtle.importKey(
				"raw",
				peerP256,
				{ name: "ECDH", namedCurve: "P-256" },
				false,
				[],
			);
			const ecdhSs = new Uint8Array(
				await crypto.subtle.deriveBits(
					ecdhDeriveParams("ECDH", peerKey),
					keys.p256KeyPair.privateKey,
					256,
				),
			);
			const mlkemSs = ml_kem768.decapsulate(ct, keys.mlkem768SecretBytes);
			const combined = new Uint8Array(64);
			combined.set(ecdhSs, 0);
			combined.set(mlkemSs, 32);
			return combined;
		}

		case 0x11ed: {
			// SecP384r1MLKEM1024 (RFC 10024 §4.2 & §4.3):
			// Server share = secp384r1 (97B) || ML-KEM-1024 ct (1568B) = 1665B
			// Shared secret = ECDHE ss (48B) || ML-KEM ss (32B) = 80B
			if (serverKeyShare.length !== 1665 || !keys.p384KeyPair || !keys.mlkem1024SecretBytes) {
				throw new Error(`Invalid SecP384r1MLKEM1024 server share (${serverKeyShare.length})`);
			}
			const peerP384 = serverKeyShare.subarray(0, 97);
			const ct = serverKeyShare.subarray(97, 1665);
			const peerKey = await crypto.subtle.importKey(
				"raw",
				peerP384,
				{ name: "ECDH", namedCurve: "P-384" },
				false,
				[],
			);
			const ecdhSs = new Uint8Array(
				await crypto.subtle.deriveBits(
					ecdhDeriveParams("ECDH", peerKey),
					keys.p384KeyPair.privateKey,
					384,
				),
			);
			const mlkemSs = ml_kem1024.decapsulate(ct, keys.mlkem1024SecretBytes);
			const combined = new Uint8Array(80);
			combined.set(ecdhSs, 0);
			combined.set(mlkemSs, 48);
			return combined;
		}

		default:
			throw new Error(`Unsupported TLS 1.3 key exchange group 0x${group.toString(16)}`);
	}
}

async function deriveX25519SharedSecret(
	privateKey: CryptoKey,
	peerPublicBytes: Uint8Array,
): Promise<Uint8Array> {
	const peerKey = await crypto.subtle.importKey("raw", peerPublicBytes, { name: "X25519" }, false, []);
	const bits = new Uint8Array(
		await crypto.subtle.deriveBits(ecdhDeriveParams("X25519", peerKey), privateKey, 256),
	);
	// RFC 8446 §7.4.2 / RFC 7748 all-zero shared secret check
	let nonZero = 0;
	for (let i = 0; i < bits.length; i++) nonZero |= bits[i];
	if (nonZero === 0) {
		throw new Error("Invalid X25519 all-zero shared secret");
	}
	return bits;
}

// --- RFC 8446 §7.1 TLS 1.3 Key Schedule & §5.2 AES-GCM Record Decryptor ---

export class Tls13ServerRecordDecryptor {
	private readonly key: CryptoKey;
	private readonly iv: Uint8Array;
	private seq = 0n;

	private constructor(key: CryptoKey, iv: Uint8Array) {
		this.key = key;
		this.iv = iv;
	}

	static async create(params: {
		hashName: Tls13HashName;
		keyBytesLen: 16 | 32;
		sharedSecret: Uint8Array;
		transcriptMessages: Uint8Array[];
	}): Promise<Tls13ServerRecordDecryptor> {
		const hashLen = params.hashName === "SHA-384" ? 48 : 32;
		const zeros = new Uint8Array(hashLen);

		// 1. Early Secret = HKDF-Extract(0^Hash.length, 0^Hash.length)
		const earlySecret = await hkdfExtract(params.hashName, zeros, zeros);

		// 2. Derived = Derive-Secret(Early Secret, "derived", "")
		const emptyHash = new Uint8Array(await crypto.subtle.digest(params.hashName, new Uint8Array(0)));
		const derivedSecret = await hkdfExpandLabel(
			params.hashName,
			earlySecret,
			"derived",
			emptyHash,
			hashLen,
		);

		// 3. Handshake Secret = HKDF-Extract(Derived, DHE/Hybrid Shared Secret)
		const handshakeSecret = await hkdfExtract(params.hashName, derivedSecret, params.sharedSecret);

		// 4. server_handshake_traffic_secret = Derive-Secret(Handshake Secret, "s hs traffic", Transcript)
		const transcriptBytes = concatByteArrays(params.transcriptMessages);
		const transcriptHash = new Uint8Array(
			await crypto.subtle.digest(params.hashName, transcriptBytes),
		);
		const serverHsTrafficSecret = await hkdfExpandLabel(
			params.hashName,
			handshakeSecret,
			"s hs traffic",
			transcriptHash,
			hashLen,
		);

		// 5. server_write_key & server_write_iv
		const rawKey = await hkdfExpandLabel(
			params.hashName,
			serverHsTrafficSecret,
			"key",
			new Uint8Array(0),
			params.keyBytesLen,
		);
		const iv = await hkdfExpandLabel(
			params.hashName,
			serverHsTrafficSecret,
			"iv",
			new Uint8Array(0),
			12,
		);

		const cryptoKey = await crypto.subtle.importKey("raw", rawKey, { name: "AES-GCM" }, false, [
			"decrypt",
		]);
		return new Tls13ServerRecordDecryptor(cryptoKey, iv);
	}

	/**
	 * Decrypt a TLS 1.3 `TLSCiphertext` (`0x17 0x03 0x03 <uint16 len> <encrypted_record>`),
	 * incrementing the per-record sequence number and stripping TLSInnerPlaintext padding.
	 */
	async decryptRecord(
		fiveByteHeader: Uint8Array,
		ciphertextWithTag: Uint8Array,
	): Promise<{ innerContentType: number; content: Uint8Array }> {
		const nonce = new Uint8Array(this.iv);
		let s = this.seq++;
		for (let i = 11; i >= 4; i--) {
			nonce[i] ^= Number(s & 0xffn);
			s >>= 8n;
		}

		const decrypted = new Uint8Array(
			await crypto.subtle.decrypt(
				{
					name: "AES-GCM",
					iv: nonce,
					additionalData: fiveByteHeader,
					tagLength: 128,
				},
				this.key,
				ciphertextWithTag,
			),
		);

		// RFC 8446 §5.2: Scan backwards past zero padding to find ContentType byte
		let idx = decrypted.length - 1;
		while (idx >= 0 && decrypted[idx] === 0x00) {
			idx--;
		}
		if (idx < 0) {
			throw new Error("Malformed TLS 1.3 inner plaintext: missing content type octet");
		}
		return {
			innerContentType: decrypted[idx],
			content: decrypted.subarray(0, idx),
		};
	}
}

/**
 * RFC 8446 §4.4.1 Transcript Hash Synthetic `message_hash` constructor when `HelloRetryRequest` occurs:
 * Handshake { msg_type = message_hash(254), length = Hash.length, Hash(ClientHello1) }
 */
export async function buildHrrSyntheticMessageHash(
	hashName: Tls13HashName,
	clientHello1HandshakeBytes: Uint8Array,
): Promise<Uint8Array> {
	const digest = new Uint8Array(
		await crypto.subtle.digest(hashName, clientHello1HandshakeBytes),
	);
	const out = new Uint8Array(4 + digest.length);
	out[0] = TLS_HANDSHAKE_TYPE.MESSAGE_HASH;
	out[1] = 0x00;
	out[2] = 0x00;
	out[3] = digest.length;
	out.set(digest, 4);
	return out;
}

async function hkdfExtract(
	hashName: Tls13HashName,
	salt: Uint8Array,
	ikm: Uint8Array,
): Promise<Uint8Array> {
	const hmacKey = await crypto.subtle.importKey(
		"raw",
		salt,
		{ name: "HMAC", hash: hashName },
		false,
		["sign"],
	);
	return new Uint8Array(await crypto.subtle.sign("HMAC", hmacKey, ikm));
}

export async function hkdfExpandLabel(
	hashName: Tls13HashName,
	secret: Uint8Array,
	label: string,
	context: Uint8Array,
	length: number,
): Promise<Uint8Array> {
	const fullLabel = new TextEncoder().encode("tls13 " + label);
	const hkdfLabel = new Uint8Array(2 + 1 + fullLabel.length + 1 + context.length);
	hkdfLabel[0] = (length >> 8) & 0xff;
	hkdfLabel[1] = length & 0xff;
	hkdfLabel[2] = fullLabel.length;
	hkdfLabel.set(fullLabel, 3);
	hkdfLabel[3 + fullLabel.length] = context.length;
	hkdfLabel.set(context, 4 + fullLabel.length);

	return hkdfExpand(hashName, secret, hkdfLabel, length);
}

async function hkdfExpand(
	hashName: Tls13HashName,
	prk: Uint8Array,
	info: Uint8Array,
	length: number,
): Promise<Uint8Array> {
	const hashLen = hashName === "SHA-384" ? 48 : 32;
	const hmacKey = await crypto.subtle.importKey(
		"raw",
		prk,
		{ name: "HMAC", hash: hashName },
		false,
		["sign"],
	);
	const blocks = Math.ceil(length / hashLen);
	const out = new Uint8Array(blocks * hashLen);
	let prev = new Uint8Array(0);

	for (let i = 1; i <= blocks; i++) {
		const input = new Uint8Array(prev.length + info.length + 1);
		input.set(prev, 0);
		input.set(info, prev.length);
		input[prev.length + info.length] = i;
		prev = new Uint8Array(await crypto.subtle.sign("HMAC", hmacKey, input));
		out.set(prev, (i - 1) * hashLen);
	}
	return out.subarray(0, length);
}

function concatByteArrays(arrays: readonly Uint8Array[]): Uint8Array {
	let total = 0;
	for (const a of arrays) total += a.length;
	const out = new Uint8Array(total);
	let offset = 0;
	for (const a of arrays) {
		out.set(a, offset);
		offset += a.length;
	}
	return out;
}
