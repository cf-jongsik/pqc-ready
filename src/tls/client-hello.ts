import { TLS_EXT, TLS_HANDSHAKE_TYPE, TLS_RECORD_TYPE } from "./constants";

interface KeyShareOffer {
	group: number;
	publicKeyBytes: Uint8Array;
}

interface ClientHelloOptions {
	hostname: string;
	isIpLiteral: boolean;
	sessionId: Uint8Array;
	includePqcGroups: boolean;
	supportedGroups?: number[];
	keyShares: KeyShareOffer[];
	includeTrustAnchorsProbe?: boolean;
}

interface BuiltClientHello {
	/** Full TLS record (`0x16 0x03 0x01 ...`) ready to write to socket */
	recordBytes: Uint8Array;
	/** Handshake message bytes (`0x01 <uint24 len> ...`, without 5-byte record header) for TLS 1.3 transcript */
	handshakeBytes: Uint8Array;
	sessionId: Uint8Array;
}

/**
 * Build a standards-compliant TLS 1.3 (+ TLS 1.2 fallback) ClientHello matching Chrome's
 * preference ordering, advertising ML-KEM hybrid key agreement + ML-DSA/SLH-DSA signature schemes
 * + empty `trust_anchors` probe (draft-ietf-tls-trust-anchor-ids-08 §5.6).
 */
export function buildTlsClientHello(opts: ClientHelloOptions): BuiltClientHello {
	const extensions: Uint8Array[] = [];

	// 1. SNI (0x0000) — MUST be omitted for IPv4/IPv6 literals per RFC 6066 §3
	if (!opts.isIpLiteral && opts.hostname) {
		const hostBytes = new TextEncoder().encode(opts.hostname);
		const listLen = 3 + hostBytes.length;
		const payload = new Uint8Array(2 + listLen);
		const v = new DataView(payload.buffer);
		v.setUint16(0, listLen);
		payload[2] = 0x00; // host_name
		v.setUint16(3, hostBytes.length);
		payload.set(hostBytes, 5);
		extensions.push(wrapExtension(TLS_EXT.SERVER_NAME, payload));
	}

	// 2. extended_master_secret (0x0017) & renegotiation_info (0xff01) for strict TLS 1.2 servers
	extensions.push(wrapExtension(TLS_EXT.EXTENDED_MASTER_SECRET, new Uint8Array(0)));
	extensions.push(wrapExtension(TLS_EXT.RENEGOTIATION_INFO, new Uint8Array([0x00])));

	// 3. supported_groups (0x000a)
	const groups =
		opts.supportedGroups ??
		(opts.includePqcGroups
			? [
					0x11ec, // X25519MLKEM768 (RFC 10024 Recommended)
					0x11eb, // SecP256r1MLKEM768 (RFC 10024)
					0x11ed, // SecP384r1MLKEM1024 (RFC 10024)
					0x0201, // MLKEM768
					0x0202, // MLKEM1024
					0x001d, // x25519
					0x0017, // secp256r1
					0x0018, // secp384r1
					0x0019, // secp521r1
					0x6399, // X25519Kyber768Draft00 (placed after standard groups to detect draft-only legacy servers)
				]
			: [0x001d, 0x0017, 0x0018, 0x0019]);
	extensions.push(wrapExtension(TLS_EXT.SUPPORTED_GROUPS, encodeUint16Vector(groups)));

	// 4. ec_point_formats (0x000b) — uncompressed (0x00) for TLS 1.2 compatibility
	extensions.push(wrapExtension(TLS_EXT.EC_POINT_FORMATS, new Uint8Array([0x01, 0x00])));

	// 5. status_request (0x0005 — OCSP stapling) & signed_certificate_timestamp (0x0012 — CT SCT)
	extensions.push(
		wrapExtension(TLS_EXT.STATUS_REQUEST, new Uint8Array([0x01, 0x00, 0x00, 0x00, 0x00])),
	);
	extensions.push(wrapExtension(TLS_EXT.SIGNED_CERTIFICATE_TIMESTAMP, new Uint8Array(0)));

	// 6. ALPN (0x0010): ["h2", "http/1.1"]
	extensions.push(
		wrapExtension(
			TLS_EXT.ALPN,
			new Uint8Array([
				0x00, 0x0c,
				0x02, 0x68, 0x32, // "h2"
				0x08, 0x68, 0x74, 0x74, 0x70, 0x2f, 0x31, 0x2e, 0x31, // "http/1.1"
			]),
		),
	);

	// 7. signature_algorithms (0x000d) & signature_algorithms_cert (0x0032)
	const sigSchemes = opts.includePqcGroups
		? [
				0x0904, // mldsa44
				0x0905, // mldsa65
				0x0906, // mldsa87
				0x0403, // ecdsa_secp256r1_sha256 (Chrome primary classical preference)
				0x0804, // rsa_pss_rsae_sha256
				0x0401, // rsa_pkcs1_sha256
				0x0503, // ecdsa_secp384r1_sha384
				0x0805, // rsa_pss_rsae_sha384
				0x0501, // rsa_pkcs1_sha384
				0x0806, // rsa_pss_rsae_sha512
				0x0601, // rsa_pkcs1_sha512
				0x0603, // ecdsa_secp521r1_sha512
				0x0807, // ed25519
				0x0808, // ed448
				0x0911, // slhdsa_sha2_128s
				0x0917, // slhdsa_shake_128s
				0x0201, // rsa_pkcs1_sha1 (legacy fallback)
			]
		: [
				0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0603, 0x0807, 0x0201,
			];
	const encodedSigSchemes = encodeUint16Vector(sigSchemes);
	extensions.push(wrapExtension(TLS_EXT.SIGNATURE_ALGORITHMS, encodedSigSchemes));
	extensions.push(wrapExtension(TLS_EXT.SIGNATURE_ALGORITHMS_CERT, encodedSigSchemes));

	// 8. psk_key_exchange_modes (0x002d): psk_dhe_ke (0x01)
	extensions.push(wrapExtension(TLS_EXT.PSK_KEY_EXCHANGE_MODES, new Uint8Array([0x01, 0x01])));

	// 9. supported_versions (0x002b): TLS 1.3 (0x0304), TLS 1.2 (0x0303)
	extensions.push(
		wrapExtension(TLS_EXT.SUPPORTED_VERSIONS, new Uint8Array([0x04, 0x03, 0x04, 0x03, 0x03])),
	);

	// 10. Optional trust_anchors (0xca34) empty list probe:
	// Per draft-ietf-tls-trust-anchor-ids-08 §5.1 & §5.6, sending an empty RequestedTrustAnchorList (`0x00 0x00`)
	// prompts Trust-Anchor-ID-capable servers (such as MTC servers) to advertise AvailableTrustAnchorList
	// in EncryptedExtensions while safely selecting their default fallback certificate!
	if (opts.includeTrustAnchorsProbe) {
		extensions.push(wrapExtension(TLS_EXT.TRUST_ANCHORS, new Uint8Array([0x00, 0x00])));
	}

	// 11. key_share (0x0033)
	let sharesBytesLen = 0;
	for (const ks of opts.keyShares) {
		sharesBytesLen += 4 + ks.publicKeyBytes.length;
	}
	const keySharePayload = new Uint8Array(2 + sharesBytesLen);
	const ksView = new DataView(keySharePayload.buffer);
	ksView.setUint16(0, sharesBytesLen);
	let ksOffset = 2;
	for (const ks of opts.keyShares) {
		ksView.setUint16(ksOffset, ks.group);
		ksView.setUint16(ksOffset + 2, ks.publicKeyBytes.length);
		keySharePayload.set(ks.publicKeyBytes, ksOffset + 4);
		ksOffset += 4 + ks.publicKeyBytes.length;
	}
	extensions.push(wrapExtension(TLS_EXT.KEY_SHARE, keySharePayload));

	// Cipher suites:
	// Notice we offer TLS 1.3 AES-256-GCM (0x1302) and mandatory-to-implement AES-128-GCM (0x1301),
	// ensuring 100% of TLS 1.3 servers negotiate native Web Crypto AES-GCM, followed by TLS 1.2 suites.
	const cipherSuiteCodes = [
		0x1302, // TLS_AES_256_GCM_SHA384
		0x1301, // TLS_AES_128_GCM_SHA256
		0xc02c, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
		0xc02b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
		0xc030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
		0xc02f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
		0xcca9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
		0xcca8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
		0xc014, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
		0xc013, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
		0xc00a, // TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
		0xc009, // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
		0x009d, // TLS_RSA_WITH_AES_256_GCM_SHA384
		0x009c, // TLS_RSA_WITH_AES_128_GCM_SHA256
		0x0035, // TLS_RSA_WITH_AES_256_CBC_SHA
		0x002f, // TLS_RSA_WITH_AES_128_CBC_SHA
	];
	const cipherSuitesBytes = new Uint8Array(cipherSuiteCodes.length * 2);
	const csView = new DataView(cipherSuitesBytes.buffer);
	for (let i = 0; i < cipherSuiteCodes.length; i++) {
		csView.setUint16(i * 2, cipherSuiteCodes[i]);
	}

	let totalExtLen = 0;
	for (const ext of extensions) totalExtLen += ext.length;

	const random = crypto.getRandomValues(new Uint8Array(32));
	const sessionId = opts.sessionId;

	const bodyLen =
		2 + // legacy_version (0x0303)
		32 + // random
		1 +
		sessionId.length +
		2 +
		cipherSuitesBytes.length +
		2 + // legacy_compression_methods (len=1, 0x00)
		2 +
		totalExtLen;

	const handshakeLen = 4 + bodyLen;
	const recordBytes = new Uint8Array(5 + handshakeLen);
	const view = new DataView(recordBytes.buffer);

	// TLS Record Header
	recordBytes[0] = TLS_RECORD_TYPE.HANDSHAKE;
	view.setUint16(1, 0x0301); // legacy_record_version
	view.setUint16(3, handshakeLen);

	// Handshake Header
	recordBytes[5] = TLS_HANDSHAKE_TYPE.CLIENT_HELLO;
	recordBytes[6] = (bodyLen >> 16) & 0xff;
	recordBytes[7] = (bodyLen >> 8) & 0xff;
	recordBytes[8] = bodyLen & 0xff;

	let offset = 9;
	view.setUint16(offset, 0x0303); // legacy_version TLS 1.2
	offset += 2;
	recordBytes.set(random, offset);
	offset += 32;

	recordBytes[offset++] = sessionId.length;
	recordBytes.set(sessionId, offset);
	offset += sessionId.length;

	view.setUint16(offset, cipherSuitesBytes.length);
	offset += 2;
	recordBytes.set(cipherSuitesBytes, offset);
	offset += cipherSuitesBytes.length;

	recordBytes[offset++] = 0x01;
	recordBytes[offset++] = 0x00;

	view.setUint16(offset, totalExtLen);
	offset += 2;
	for (const ext of extensions) {
		recordBytes.set(ext, offset);
		offset += ext.length;
	}

	return {
		recordBytes,
		handshakeBytes: recordBytes.subarray(5),
		sessionId,
	};
}

function wrapExtension(extType: number, payload: Uint8Array): Uint8Array {
	const out = new Uint8Array(4 + payload.length);
	const v = new DataView(out.buffer);
	v.setUint16(0, extType);
	v.setUint16(2, payload.length);
	out.set(payload, 4);
	return out;
}

function encodeUint16Vector(values: readonly number[]): Uint8Array {
	const out = new Uint8Array(2 + values.length * 2);
	const v = new DataView(out.buffer);
	v.setUint16(0, values.length * 2);
	for (let i = 0; i < values.length; i++) {
		v.setUint16(2 + i * 2, values[i]);
	}
	return out;
}
