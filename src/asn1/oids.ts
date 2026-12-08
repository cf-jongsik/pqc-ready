import type { CryptoQuantumCategory } from "../types";

/** X.500 / PKIX Distinguished Name Attribute OIDs */
export const DN_ATTRIBUTE_OIDS: Readonly<Record<string, string>> = {
	"2.5.4.3": "CN",
	"2.5.4.4": "SN",
	"2.5.4.5": "serialNumber",
	"2.5.4.6": "C",
	"2.5.4.7": "L",
	"2.5.4.8": "ST",
	"2.5.4.9": "street",
	"2.5.4.10": "O",
	"2.5.4.11": "OU",
	"2.5.4.12": "title",
	"2.5.4.15": "businessCategory",
	"2.5.4.17": "postalCode",
	"2.5.4.42": "GN",
	"2.5.4.97": "organizationIdentifier",
	"1.2.840.113549.1.9.1": "emailAddress",
	"0.9.2342.19200300.100.1.25": "DC",
	"1.3.6.1.4.1.311.60.2.1.1": "jurisdictionL",
	"1.3.6.1.4.1.311.60.2.1.2": "jurisdictionST",
	"1.3.6.1.4.1.311.60.2.1.3": "jurisdictionC",
	// TLS Trust Anchor IDs (draft-ietf-tls-trust-anchor-ids-08 §4.1)
	"1.3.6.1.5.5.7.25.3": "trustAnchorID",
	// Experimental Cloudflare/Chrome Phase 1 MTC Bootstrap Issuer RDN
	"1.3.6.1.4.1.44363.47.1": "mtcBootstrapCA",
};

/** X.509v3 Extension & Access Description OIDs */
export const X509_EXT_OIDS = {
	SUBJECT_KEY_IDENTIFIER: "2.5.29.14",
	SUBJECT_ALT_NAME: "2.5.29.17",
	BASIC_CONSTRAINTS: "2.5.29.19",
	AUTHORITY_KEY_IDENTIFIER: "2.5.29.35",
	AUTHORITY_INFO_ACCESS: "1.3.6.1.5.5.7.1.1",
	AD_CA_ISSUERS: "1.3.6.1.5.5.7.48.2",
	SCT_LIST: "1.3.6.1.4.1.11129.2.4.2",
	PKCS7_SIGNED_DATA: "1.2.840.113549.1.7.2",
} as const;

interface EllipticCurveSpec {
	name: string;
	nistName: string;
	bitLength: number;
	classicalSecurityBits: number;
	isP256: boolean;
	isCnsa10Compliant: boolean;
}

export const EC_CURVE_OIDS: Readonly<Record<string, EllipticCurveSpec>> = {
	"1.2.840.10045.3.1.7": {
		name: "prime256v1",
		nistName: "P-256",
		bitLength: 256,
		classicalSecurityBits: 128,
		isP256: true,
		isCnsa10Compliant: false,
	},
	"1.3.132.0.34": {
		name: "secp384r1",
		nistName: "P-384",
		bitLength: 384,
		classicalSecurityBits: 192,
		isP256: false,
		isCnsa10Compliant: true,
	},
	"1.3.132.0.35": {
		name: "secp521r1",
		nistName: "P-521",
		bitLength: 521,
		classicalSecurityBits: 256,
		isP256: false,
		isCnsa10Compliant: true,
	},
	"1.3.132.0.10": {
		name: "secp256k1",
		nistName: "secp256k1",
		bitLength: 256,
		classicalSecurityBits: 128,
		isP256: false,
		isCnsa10Compliant: false,
	},
	"1.3.36.3.3.2.8.1.1.7": {
		name: "brainpoolP256r1",
		nistName: "brainpoolP256r1",
		bitLength: 256,
		classicalSecurityBits: 128,
		isP256: false,
		isCnsa10Compliant: false,
	},
	"1.3.36.3.3.2.8.1.1.11": {
		name: "brainpoolP384r1",
		nistName: "brainpoolP384r1",
		bitLength: 384,
		classicalSecurityBits: 192,
		isP256: false,
		isCnsa10Compliant: false,
	},
	"1.3.36.3.3.2.8.1.1.13": {
		name: "brainpoolP512r1",
		nistName: "brainpoolP512r1",
		bitLength: 512,
		classicalSecurityBits: 256,
		isP256: false,
		isCnsa10Compliant: false,
	},
};

interface PqcAlgorithmSpec {
	name: string;
	family: "ML-DSA" | "SLH-DSA" | "FN-DSA" | "Composite-PQC";
	quantumCategory: CryptoQuantumCategory;
	nistSecurityCategory: 1 | 2 | 3 | 4 | 5;
	classicalSecurityBits: number;
	hashAlgorithm: string | null;
}

/**
 * Authoritative Post-Quantum & PQ/T Composite X.509 OIDs:
 * - RFC 9881: ML-DSA-44, ML-DSA-65, ML-DSA-87 (FIPS 204)
 * - RFC 9909: Pure SLH-DSA & HashSLH-DSA (FIPS 205)
 * - IETF LAMPS PQ/T Composite ML-DSA (draft-ietf-lamps-pq-composite-sigs)
 */
export const PQC_ALGORITHM_OIDS: Readonly<Record<string, PqcAlgorithmSpec>> = {
	// FIPS 204 / RFC 9881: ML-DSA
	"2.16.840.1.101.3.4.3.17": { name: "ML-DSA-44", family: "ML-DSA", quantumCategory: "pqc", nistSecurityCategory: 2, classicalSecurityBits: 128, hashAlgorithm: "SHAKE256" },
	"2.16.840.1.101.3.4.3.18": { name: "ML-DSA-65", family: "ML-DSA", quantumCategory: "pqc", nistSecurityCategory: 3, classicalSecurityBits: 192, hashAlgorithm: "SHAKE256" },
	"2.16.840.1.101.3.4.3.19": { name: "ML-DSA-87", family: "ML-DSA", quantumCategory: "pqc", nistSecurityCategory: 5, classicalSecurityBits: 256, hashAlgorithm: "SHAKE256" },
	// HashML-DSA (FIPS 204 §5.4 — disallowed in RFC 9881 §8.3, detected for completeness)
	"2.16.840.1.101.3.4.3.32": { name: "HashML-DSA-44-SHA512", family: "ML-DSA", quantumCategory: "pqc", nistSecurityCategory: 2, classicalSecurityBits: 128, hashAlgorithm: "SHA-512" },
	"2.16.840.1.101.3.4.3.33": { name: "HashML-DSA-65-SHA512", family: "ML-DSA", quantumCategory: "pqc", nistSecurityCategory: 3, classicalSecurityBits: 192, hashAlgorithm: "SHA-512" },
	"2.16.840.1.101.3.4.3.34": { name: "HashML-DSA-87-SHA512", family: "ML-DSA", quantumCategory: "pqc", nistSecurityCategory: 5, classicalSecurityBits: 256, hashAlgorithm: "SHA-512" },

	// FIPS 205 / RFC 9909: Pure SLH-DSA
	"2.16.840.1.101.3.4.3.20": { name: "SLH-DSA-SHA2-128s", family: "SLH-DSA", quantumCategory: "pqc", nistSecurityCategory: 1, classicalSecurityBits: 128, hashAlgorithm: "SHA-256" },
	"2.16.840.1.101.3.4.3.21": { name: "SLH-DSA-SHA2-128f", family: "SLH-DSA", quantumCategory: "pqc", nistSecurityCategory: 1, classicalSecurityBits: 128, hashAlgorithm: "SHA-256" },
	"2.16.840.1.101.3.4.3.22": { name: "SLH-DSA-SHA2-192s", family: "SLH-DSA", quantumCategory: "pqc", nistSecurityCategory: 3, classicalSecurityBits: 192, hashAlgorithm: "SHA-512" },
	"2.16.840.1.101.3.4.3.23": { name: "SLH-DSA-SHA2-192f", family: "SLH-DSA", quantumCategory: "pqc", nistSecurityCategory: 3, classicalSecurityBits: 192, hashAlgorithm: "SHA-512" },
	"2.16.840.1.101.3.4.3.24": { name: "SLH-DSA-SHA2-256s", family: "SLH-DSA", quantumCategory: "pqc", nistSecurityCategory: 5, classicalSecurityBits: 256, hashAlgorithm: "SHA-512" },
	"2.16.840.1.101.3.4.3.25": { name: "SLH-DSA-SHA2-256f", family: "SLH-DSA", quantumCategory: "pqc", nistSecurityCategory: 5, classicalSecurityBits: 256, hashAlgorithm: "SHA-512" },
	"2.16.840.1.101.3.4.3.26": { name: "SLH-DSA-SHAKE-128s", family: "SLH-DSA", quantumCategory: "pqc", nistSecurityCategory: 1, classicalSecurityBits: 128, hashAlgorithm: "SHAKE256" },
	"2.16.840.1.101.3.4.3.27": { name: "SLH-DSA-SHAKE-128f", family: "SLH-DSA", quantumCategory: "pqc", nistSecurityCategory: 1, classicalSecurityBits: 128, hashAlgorithm: "SHAKE256" },
	"2.16.840.1.101.3.4.3.28": { name: "SLH-DSA-SHAKE-192s", family: "SLH-DSA", quantumCategory: "pqc", nistSecurityCategory: 3, classicalSecurityBits: 192, hashAlgorithm: "SHAKE256" },
	"2.16.840.1.101.3.4.3.29": { name: "SLH-DSA-SHAKE-192f", family: "SLH-DSA", quantumCategory: "pqc", nistSecurityCategory: 3, classicalSecurityBits: 192, hashAlgorithm: "SHAKE256" },
	"2.16.840.1.101.3.4.3.30": { name: "SLH-DSA-SHAKE-256s", family: "SLH-DSA", quantumCategory: "pqc", nistSecurityCategory: 5, classicalSecurityBits: 256, hashAlgorithm: "SHAKE256" },
	"2.16.840.1.101.3.4.3.31": { name: "SLH-DSA-SHAKE-256f", family: "SLH-DSA", quantumCategory: "pqc", nistSecurityCategory: 5, classicalSecurityBits: 256, hashAlgorithm: "SHAKE256" },
	// FIPS 205 / RFC 9909: HashSLH-DSA
	"2.16.840.1.101.3.4.3.35": { name: "HashSLH-DSA-SHA2-128s-SHA256", family: "SLH-DSA", quantumCategory: "pqc", nistSecurityCategory: 1, classicalSecurityBits: 128, hashAlgorithm: "SHA-256" },
	"2.16.840.1.101.3.4.3.36": { name: "HashSLH-DSA-SHA2-128f-SHA256", family: "SLH-DSA", quantumCategory: "pqc", nistSecurityCategory: 1, classicalSecurityBits: 128, hashAlgorithm: "SHA-256" },
	"2.16.840.1.101.3.4.3.37": { name: "HashSLH-DSA-SHA2-192s-SHA512", family: "SLH-DSA", quantumCategory: "pqc", nistSecurityCategory: 3, classicalSecurityBits: 192, hashAlgorithm: "SHA-512" },
	"2.16.840.1.101.3.4.3.38": { name: "HashSLH-DSA-SHA2-192f-SHA512", family: "SLH-DSA", quantumCategory: "pqc", nistSecurityCategory: 3, classicalSecurityBits: 192, hashAlgorithm: "SHA-512" },
	"2.16.840.1.101.3.4.3.39": { name: "HashSLH-DSA-SHA2-256s-SHA512", family: "SLH-DSA", quantumCategory: "pqc", nistSecurityCategory: 5, classicalSecurityBits: 256, hashAlgorithm: "SHA-512" },
	"2.16.840.1.101.3.4.3.40": { name: "HashSLH-DSA-SHA2-256f-SHA512", family: "SLH-DSA", quantumCategory: "pqc", nistSecurityCategory: 5, classicalSecurityBits: 256, hashAlgorithm: "SHA-512" },
	"2.16.840.1.101.3.4.3.41": { name: "HashSLH-DSA-SHAKE-128s-SHAKE128", family: "SLH-DSA", quantumCategory: "pqc", nistSecurityCategory: 1, classicalSecurityBits: 128, hashAlgorithm: "SHAKE128" },
	"2.16.840.1.101.3.4.3.42": { name: "HashSLH-DSA-SHAKE-128f-SHAKE128", family: "SLH-DSA", quantumCategory: "pqc", nistSecurityCategory: 1, classicalSecurityBits: 128, hashAlgorithm: "SHAKE128" },
	"2.16.840.1.101.3.4.3.43": { name: "HashSLH-DSA-SHAKE-192s-SHAKE256", family: "SLH-DSA", quantumCategory: "pqc", nistSecurityCategory: 3, classicalSecurityBits: 192, hashAlgorithm: "SHAKE256" },
	"2.16.840.1.101.3.4.3.44": { name: "HashSLH-DSA-SHAKE-192f-SHAKE256", family: "SLH-DSA", quantumCategory: "pqc", nistSecurityCategory: 3, classicalSecurityBits: 192, hashAlgorithm: "SHAKE256" },
	"2.16.840.1.101.3.4.3.45": { name: "HashSLH-DSA-SHAKE-256s-SHAKE256", family: "SLH-DSA", quantumCategory: "pqc", nistSecurityCategory: 5, classicalSecurityBits: 256, hashAlgorithm: "SHAKE256" },
	"2.16.840.1.101.3.4.3.46": { name: "HashSLH-DSA-SHAKE-256f-SHAKE256", family: "SLH-DSA", quantumCategory: "pqc", nistSecurityCategory: 5, classicalSecurityBits: 256, hashAlgorithm: "SHAKE256" },

	// IETF LAMPS PQ/T Composite ML-DSA (PKIX algorithms 1.3.6.1.5.5.7.6.37..54)
	"1.3.6.1.5.5.7.6.37": { name: "MLDSA44-RSA2048-PSS-SHA256", family: "Composite-PQC", quantumCategory: "hybrid-pqc", nistSecurityCategory: 2, classicalSecurityBits: 128, hashAlgorithm: "SHA-256" },
	"1.3.6.1.5.5.7.6.38": { name: "MLDSA44-RSA2048-PKCS15-SHA256", family: "Composite-PQC", quantumCategory: "hybrid-pqc", nistSecurityCategory: 2, classicalSecurityBits: 128, hashAlgorithm: "SHA-256" },
	"1.3.6.1.5.5.7.6.39": { name: "MLDSA44-Ed25519-SHA512", family: "Composite-PQC", quantumCategory: "hybrid-pqc", nistSecurityCategory: 2, classicalSecurityBits: 128, hashAlgorithm: "SHA-512" },
	"1.3.6.1.5.5.7.6.40": { name: "MLDSA44-ECDSA-P256-SHA256", family: "Composite-PQC", quantumCategory: "hybrid-pqc", nistSecurityCategory: 2, classicalSecurityBits: 128, hashAlgorithm: "SHA-256" },
	"1.3.6.1.5.5.7.6.41": { name: "MLDSA65-RSA3072-PSS-SHA512", family: "Composite-PQC", quantumCategory: "hybrid-pqc", nistSecurityCategory: 3, classicalSecurityBits: 192, hashAlgorithm: "SHA-512" },
	"1.3.6.1.5.5.7.6.42": { name: "MLDSA65-RSA3072-PKCS15-SHA512", family: "Composite-PQC", quantumCategory: "hybrid-pqc", nistSecurityCategory: 3, classicalSecurityBits: 192, hashAlgorithm: "SHA-512" },
	"1.3.6.1.5.5.7.6.43": { name: "MLDSA65-RSA4096-PSS-SHA512", family: "Composite-PQC", quantumCategory: "hybrid-pqc", nistSecurityCategory: 3, classicalSecurityBits: 192, hashAlgorithm: "SHA-512" },
	"1.3.6.1.5.5.7.6.44": { name: "MLDSA65-RSA4096-PKCS15-SHA512", family: "Composite-PQC", quantumCategory: "hybrid-pqc", nistSecurityCategory: 3, classicalSecurityBits: 192, hashAlgorithm: "SHA-512" },
	"1.3.6.1.5.5.7.6.45": { name: "MLDSA65-ECDSA-P256-SHA512", family: "Composite-PQC", quantumCategory: "hybrid-pqc", nistSecurityCategory: 3, classicalSecurityBits: 192, hashAlgorithm: "SHA-512" },
	"1.3.6.1.5.5.7.6.46": { name: "MLDSA65-ECDSA-P384-SHA512", family: "Composite-PQC", quantumCategory: "hybrid-pqc", nistSecurityCategory: 3, classicalSecurityBits: 192, hashAlgorithm: "SHA-512" },
	"1.3.6.1.5.5.7.6.48": { name: "MLDSA65-Ed25519-SHA512", family: "Composite-PQC", quantumCategory: "hybrid-pqc", nistSecurityCategory: 3, classicalSecurityBits: 192, hashAlgorithm: "SHA-512" },
	"1.3.6.1.5.5.7.6.49": { name: "MLDSA87-ECDSA-P384-SHA512", family: "Composite-PQC", quantumCategory: "hybrid-pqc", nistSecurityCategory: 5, classicalSecurityBits: 256, hashAlgorithm: "SHA-512" },
	"1.3.6.1.5.5.7.6.51": { name: "MLDSA87-Ed448-SHAKE256", family: "Composite-PQC", quantumCategory: "hybrid-pqc", nistSecurityCategory: 5, classicalSecurityBits: 256, hashAlgorithm: "SHAKE256" },
	"1.3.6.1.5.5.7.6.54": { name: "MLDSA87-ECDSA-P521-SHA512", family: "Composite-PQC", quantumCategory: "hybrid-pqc", nistSecurityCategory: 5, classicalSecurityBits: 256, hashAlgorithm: "SHA-512" },
};

/** Merkle Tree Certificate (MTC) Signature Algorithm OIDs */
export const MTC_PROOF_OIDS = {
	/** IETF PLANTS Standard MTC signature algorithm (draft-ietf-plants-merkle-tree-certs-09 §6.2) */
	ID_ALG_MTC_PROOF: "1.3.6.1.5.5.7.6.67",
	/** Cloudflare/Chrome Phase 1 Experimental Bootstrap MTC signature algorithm */
	CF_BOOTSTRAP_MTC_PROOF: "1.3.6.1.4.1.44363.47.0",
} as const;

/** Classical Public Key Algorithm OIDs */
export const CLASSICAL_KEY_OIDS = {
	EC_PUBLIC_KEY: "1.2.840.10045.2.1",
	RSA_ENCRYPTION: "1.2.840.113549.1.1.1",
	RSASSA_PSS: "1.2.840.113549.1.1.10",
	ED25519: "1.3.101.112",
	ED448: "1.3.101.113",
} as const;

interface ClassicalSigSpec {
	name: string;
	family: "ECDSA" | "RSA" | "EdDSA" | "DSA";
	hashAlgorithm: string | null;
	isCnsa10HashCompliant: boolean;
}

export const CLASSICAL_SIGNATURE_OIDS: Readonly<Record<string, ClassicalSigSpec>> = {
	"1.2.840.10045.4.1": { name: "ecdsa-with-SHA1", family: "ECDSA", hashAlgorithm: "SHA-1", isCnsa10HashCompliant: false },
	"1.2.840.10045.4.3.1": { name: "ecdsa-with-SHA224", family: "ECDSA", hashAlgorithm: "SHA-224", isCnsa10HashCompliant: false },
	"1.2.840.10045.4.3.2": { name: "ecdsa-with-SHA256", family: "ECDSA", hashAlgorithm: "SHA-256", isCnsa10HashCompliant: false },
	"1.2.840.10045.4.3.3": { name: "ecdsa-with-SHA384", family: "ECDSA", hashAlgorithm: "SHA-384", isCnsa10HashCompliant: true },
	"1.2.840.10045.4.3.4": { name: "ecdsa-with-SHA512", family: "ECDSA", hashAlgorithm: "SHA-512", isCnsa10HashCompliant: true },
	"1.2.840.113549.1.1.4": { name: "md5WithRSAEncryption", family: "RSA", hashAlgorithm: "MD5", isCnsa10HashCompliant: false },
	"1.2.840.113549.1.1.5": { name: "sha1WithRSAEncryption", family: "RSA", hashAlgorithm: "SHA-1", isCnsa10HashCompliant: false },
	"1.2.840.113549.1.1.11": { name: "sha256WithRSAEncryption", family: "RSA", hashAlgorithm: "SHA-256", isCnsa10HashCompliant: false },
	"1.2.840.113549.1.1.12": { name: "sha384WithRSAEncryption", family: "RSA", hashAlgorithm: "SHA-384", isCnsa10HashCompliant: true },
	"1.2.840.113549.1.1.13": { name: "sha512WithRSAEncryption", family: "RSA", hashAlgorithm: "SHA-512", isCnsa10HashCompliant: true },
	"1.2.840.113549.1.1.14": { name: "sha224WithRSAEncryption", family: "RSA", hashAlgorithm: "SHA-224", isCnsa10HashCompliant: false },
	"1.2.840.113549.1.1.10": { name: "RSASSA-PSS", family: "RSA", hashAlgorithm: null, isCnsa10HashCompliant: false },
	"1.3.101.112": { name: "Ed25519", family: "EdDSA", hashAlgorithm: "SHA-512", isCnsa10HashCompliant: false },
	"1.3.101.113": { name: "Ed448", family: "EdDSA", hashAlgorithm: "SHAKE256", isCnsa10HashCompliant: false },
};

export const HASH_ALGORITHM_OIDS: Readonly<Record<string, string>> = {
	"1.3.14.3.2.26": "SHA-1",
	"2.16.840.1.101.3.4.2.1": "SHA-256",
	"2.16.840.1.101.3.4.2.2": "SHA-384",
	"2.16.840.1.101.3.4.2.3": "SHA-512",
	"2.16.840.1.101.3.4.2.4": "SHA-224",
};
