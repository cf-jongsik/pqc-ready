import type { CryptoQuantumCategory } from "../types";

export const TLS_RECORD_TYPE = {
	CHANGE_CIPHER_SPEC: 0x14,
	ALERT: 0x15,
	HANDSHAKE: 0x16,
	APPLICATION_DATA: 0x17,
} as const;

export const TLS_HANDSHAKE_TYPE = {
	CLIENT_HELLO: 0x01,
	SERVER_HELLO: 0x02,
	ENCRYPTED_EXTENSIONS: 0x08,
	CERTIFICATE: 0x0b,
	SERVER_KEY_EXCHANGE: 0x0c,
	SERVER_HELLO_DONE: 0x0e,
	CERTIFICATE_VERIFY: 0x0f,
	FINISHED: 0x14,
	MESSAGE_HASH: 0xfe,
} as const;

export const TLS_EXT = {
	SERVER_NAME: 0x0000,
	STATUS_REQUEST: 0x0005,
	SUPPORTED_GROUPS: 0x000a,
	EC_POINT_FORMATS: 0x000b,
	SIGNATURE_ALGORITHMS: 0x000d,
	ALPN: 0x0010,
	SIGNED_CERTIFICATE_TIMESTAMP: 0x0012,
	EXTENDED_MASTER_SECRET: 0x0017,
	SUPPORTED_VERSIONS: 0x002b,
	PSK_KEY_EXCHANGE_MODES: 0x002d,
	SIGNATURE_ALGORITHMS_CERT: 0x0032,
	KEY_SHARE: 0x0033,
	TRUST_ANCHORS: 0xca34, // 51764 (draft-ietf-tls-trust-anchor-ids-08 §5.1)
	RENEGOTIATION_INFO: 0xff01,
} as const;

/** RFC 8446 §4.1.3 Magic `ServerHello.random` indicating `HelloRetryRequest` */
export const HELLO_RETRY_REQUEST_RANDOM = new Uint8Array([
	0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
	0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
	0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
]);

interface NamedGroupSpec {
	code: number;
	name: string;
	quantumCategory: CryptoQuantumCategory;
	isObsoleteDraft: boolean;
}

/** IANA TLS Supported Groups Registry (RFC 8446, RFC 10024, RFC-ietf-tls-mlkem-10) */
export const TLS_NAMED_GROUPS: Readonly<Record<number, NamedGroupSpec>> = {
	0x0017: { code: 0x0017, name: "secp256r1", quantumCategory: "classical", isObsoleteDraft: false },
	0x0018: { code: 0x0018, name: "secp384r1", quantumCategory: "classical", isObsoleteDraft: false },
	0x0019: { code: 0x0019, name: "secp521r1", quantumCategory: "classical", isObsoleteDraft: false },
	0x001d: { code: 0x001d, name: "x25519", quantumCategory: "classical", isObsoleteDraft: false },
	0x001e: { code: 0x001e, name: "x448", quantumCategory: "classical", isObsoleteDraft: false },
	0x0100: { code: 0x0100, name: "ffdhe2048", quantumCategory: "classical", isObsoleteDraft: false },
	0x0101: { code: 0x0101, name: "ffdhe3072", quantumCategory: "classical", isObsoleteDraft: false },
	0x0200: { code: 0x0200, name: "MLKEM512", quantumCategory: "pqc", isObsoleteDraft: false },
	0x0201: { code: 0x0201, name: "MLKEM768", quantumCategory: "pqc", isObsoleteDraft: false },
	0x0202: { code: 0x0202, name: "MLKEM1024", quantumCategory: "pqc", isObsoleteDraft: false },
	0x11e9: { code: 0x11e9, name: "SecP256r1MLKEM512", quantumCategory: "hybrid-pqc", isObsoleteDraft: false },
	0x11ea: { code: 0x11ea, name: "MLKEM512X25519", quantumCategory: "hybrid-pqc", isObsoleteDraft: false },
	0x11eb: { code: 0x11eb, name: "SecP256r1MLKEM768", quantumCategory: "hybrid-pqc", isObsoleteDraft: false },
	0x11ec: { code: 0x11ec, name: "X25519MLKEM768", quantumCategory: "hybrid-pqc", isObsoleteDraft: false },
	0x11ed: { code: 0x11ed, name: "SecP384r1MLKEM1024", quantumCategory: "hybrid-pqc", isObsoleteDraft: false },
	0x11ee: { code: 0x11ee, name: "curveSM2MLKEM768", quantumCategory: "hybrid-pqc", isObsoleteDraft: false },
	0x11ef: { code: 0x11ef, name: "MLKEM1024X448", quantumCategory: "hybrid-pqc", isObsoleteDraft: false },
	0x6399: { code: 0x6399, name: "X25519Kyber768Draft00 (Obsolete)", quantumCategory: "hybrid-pqc", isObsoleteDraft: true },
	0x639a: { code: 0x639a, name: "SecP256r1Kyber768Draft00 (Obsolete)", quantumCategory: "hybrid-pqc", isObsoleteDraft: true },
};

interface SignatureSchemeSpec {
	code: number;
	name: string;
	isPqc: boolean;
}

/** IANA TLS SignatureScheme Registry (RFC 8446, draft-ietf-tls-mldsa-06, draft-reddy-tls-slhdsa) */
export const TLS_SIGNATURE_SCHEMES: Readonly<Record<number, SignatureSchemeSpec>> = {
	0x0904: { code: 0x0904, name: "mldsa44", isPqc: true },
	0x0905: { code: 0x0905, name: "mldsa65", isPqc: true },
	0x0906: { code: 0x0906, name: "mldsa87", isPqc: true },
	0x0911: { code: 0x0911, name: "slhdsa_sha2_128s", isPqc: true },
	0x0912: { code: 0x0912, name: "slhdsa_sha2_128f", isPqc: true },
	0x0913: { code: 0x0913, name: "slhdsa_sha2_192s", isPqc: true },
	0x0914: { code: 0x0914, name: "slhdsa_sha2_192f", isPqc: true },
	0x0915: { code: 0x0915, name: "slhdsa_sha2_256s", isPqc: true },
	0x0916: { code: 0x0916, name: "slhdsa_sha2_256f", isPqc: true },
	0x0917: { code: 0x0917, name: "slhdsa_shake_128s", isPqc: true },
	0x0918: { code: 0x0918, name: "slhdsa_shake_128f", isPqc: true },
	0x0919: { code: 0x0919, name: "slhdsa_shake_192s", isPqc: true },
	0x091a: { code: 0x091a, name: "slhdsa_shake_192f", isPqc: true },
	0x091b: { code: 0x091b, name: "slhdsa_shake_256s", isPqc: true },
	0x091c: { code: 0x091c, name: "slhdsa_shake_256f", isPqc: true },
	0x0403: { code: 0x0403, name: "ecdsa_secp256r1_sha256", isPqc: false },
	0x0503: { code: 0x0503, name: "ecdsa_secp384r1_sha384", isPqc: false },
	0x0603: { code: 0x0603, name: "ecdsa_secp521r1_sha512", isPqc: false },
	0x0807: { code: 0x0807, name: "ed25519", isPqc: false },
	0x0808: { code: 0x0808, name: "ed448", isPqc: false },
	0x0804: { code: 0x0804, name: "rsa_pss_rsae_sha256", isPqc: false },
	0x0805: { code: 0x0805, name: "rsa_pss_rsae_sha384", isPqc: false },
	0x0806: { code: 0x0806, name: "rsa_pss_rsae_sha512", isPqc: false },
	0x0809: { code: 0x0809, name: "rsa_pss_pss_sha256", isPqc: false },
	0x080a: { code: 0x080a, name: "rsa_pss_pss_sha384", isPqc: false },
	0x080b: { code: 0x080b, name: "rsa_pss_pss_sha512", isPqc: false },
	0x0401: { code: 0x0401, name: "rsa_pkcs1_sha256", isPqc: false },
	0x0501: { code: 0x0501, name: "rsa_pkcs1_sha384", isPqc: false },
	0x0601: { code: 0x0601, name: "rsa_pkcs1_sha512", isPqc: false },
	0x0201: { code: 0x0201, name: "rsa_pkcs1_sha1", isPqc: false },
	0x0203: { code: 0x0203, name: "ecdsa_sha1", isPqc: false },
};

interface CipherSuiteSpec {
	code: number;
	name: string;
	is256Bit: boolean;
	tls13Hash: "SHA-256" | "SHA-384" | null;
	tls13KeyBytes: 16 | 32 | null;
}

export const TLS_CIPHER_SUITES: Readonly<Record<number, CipherSuiteSpec>> = {
	// TLS 1.3 AEAD suites (AES-GCM natively supported in Web Crypto)
	0x1302: {
		code: 0x1302,
		name: "TLS_AES_256_GCM_SHA384",
		is256Bit: true,
		tls13Hash: "SHA-384",
		tls13KeyBytes: 32,
	},
	0x1301: {
		code: 0x1301,
		name: "TLS_AES_128_GCM_SHA256",
		is256Bit: false,
		tls13Hash: "SHA-256",
		tls13KeyBytes: 16,
	},
	0x1303: {
		code: 0x1303,
		name: "TLS_CHACHA20_POLY1305_SHA256",
		is256Bit: true,
		tls13Hash: "SHA-256",
		tls13KeyBytes: 32,
	},
	// TLS 1.2 suites
	0xc02c: { code: 0xc02c, name: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", is256Bit: true, tls13Hash: null, tls13KeyBytes: null },
	0xc02b: { code: 0xc02b, name: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", is256Bit: false, tls13Hash: null, tls13KeyBytes: null },
	0xc030: { code: 0xc030, name: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", is256Bit: true, tls13Hash: null, tls13KeyBytes: null },
	0xc02f: { code: 0xc02f, name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", is256Bit: false, tls13Hash: null, tls13KeyBytes: null },
	0xcca9: { code: 0xcca9, name: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", is256Bit: true, tls13Hash: null, tls13KeyBytes: null },
	0xcca8: { code: 0xcca8, name: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", is256Bit: true, tls13Hash: null, tls13KeyBytes: null },
	0xc024: { code: 0xc024, name: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", is256Bit: true, tls13Hash: null, tls13KeyBytes: null },
	0xc023: { code: 0xc023, name: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", is256Bit: false, tls13Hash: null, tls13KeyBytes: null },
	0xc028: { code: 0xc028, name: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", is256Bit: true, tls13Hash: null, tls13KeyBytes: null },
	0xc027: { code: 0xc027, name: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", is256Bit: false, tls13Hash: null, tls13KeyBytes: null },
	0xc00a: { code: 0xc00a, name: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", is256Bit: true, tls13Hash: null, tls13KeyBytes: null },
	0xc009: { code: 0xc009, name: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", is256Bit: false, tls13Hash: null, tls13KeyBytes: null },
	0xc014: { code: 0xc014, name: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", is256Bit: true, tls13Hash: null, tls13KeyBytes: null },
	0xc013: { code: 0xc013, name: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", is256Bit: false, tls13Hash: null, tls13KeyBytes: null },
	0x009d: { code: 0x009d, name: "TLS_RSA_WITH_AES_256_GCM_SHA384", is256Bit: true, tls13Hash: null, tls13KeyBytes: null },
	0x009c: { code: 0x009c, name: "TLS_RSA_WITH_AES_128_GCM_SHA256", is256Bit: false, tls13Hash: null, tls13KeyBytes: null },
	0x0035: { code: 0x0035, name: "TLS_RSA_WITH_AES_256_CBC_SHA", is256Bit: true, tls13Hash: null, tls13KeyBytes: null },
	0x002f: { code: 0x002f, name: "TLS_RSA_WITH_AES_128_CBC_SHA", is256Bit: false, tls13Hash: null, tls13KeyBytes: null },
};

export const TLS_ALERT_DESCRIPTIONS: Readonly<Record<number, string>> = {
	0: "close_notify",
	10: "unexpected_message",
	20: "bad_record_mac",
	22: "record_overflow",
	40: "handshake_failure",
	42: "bad_certificate",
	43: "unsupported_certificate",
	44: "certificate_revoked",
	45: "certificate_expired",
	46: "certificate_unknown",
	47: "illegal_parameter",
	48: "unknown_ca",
	50: "decode_error",
	51: "decrypt_error",
	70: "protocol_version",
	71: "insufficient_security",
	80: "internal_error",
	86: "inappropriate_fallback",
	90: "user_canceled",
	109: "missing_extension",
	110: "unsupported_extension",
	112: "unrecognized_name",
	116: "certificate_required",
	120: "no_application_protocol",
};
