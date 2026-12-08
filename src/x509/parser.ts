import {
	type Asn1Node,
	bytesToHex,
	decodeAsn1Time,
	decodeOid,
	decodeRelativeOid,
	parseChildren,
	parseDistinguishedName,
	positiveIntegerBitLength,
	readAsn1,
} from "../asn1/der";
import {
	CLASSICAL_KEY_OIDS,
	CLASSICAL_SIGNATURE_OIDS,
	EC_CURVE_OIDS,
	HASH_ALGORITHM_OIDS,
	MTC_PROOF_OIDS,
	PQC_ALGORITHM_OIDS,
	X509_EXT_OIDS,
} from "../asn1/oids";
import type {
	CertificateRole,
	CertificateSource,
	MtcCosignerInfo,
	MtcProofInfo,
	ParsedCertificate,
	PublicKeyDetails,
	ReadinessStatus,
	SignatureDetails,
} from "../types";
import { lookupMtcCosigner } from "./root-store";

const MS_PER_DAY = 86_400_000;

interface ParseX509Options {
	index?: number;
	role?: CertificateRole;
	source?: CertificateSource;
	now?: Date;
}

/**
 * Parse a DER-encoded X.509v3 certificate (including IETF PLANTS Merkle Tree Certificates,
 * ML-DSA RFC 9881, SLH-DSA RFC 9909, Composite PQC, ECDSA, EdDSA, and RSA/RSASSA-PSS).
 */
export async function parseX509Certificate(
	der: Uint8Array,
	options: ParseX509Options = {},
): Promise<ParsedCertificate> {
	const now = options.now ?? new Date();
	const root = readAsn1(der, 0);
	if (root.tag !== 0x30) {
		throw new Error("Invalid X.509 certificate: outer ASN.1 element is not a SEQUENCE");
	}

	const certChildren = parseChildren(root.value, 1);
	if (certChildren.length < 3) {
		throw new Error("Invalid X.509 certificate: missing TBSCertificate, signatureAlgorithm, or signatureValue");
	}

	const [tbsNode, outerSigAlgNode, sigValueNode] = certChildren;
	const tbsFields = parseChildren(tbsNode.value, 2);

	// Optional [0] EXPLICIT Version
	const idx = tbsFields[0]?.tag === 0xa0 ? 1 : 0;
	if (tbsFields.length < idx + 6) {
		throw new Error("Invalid X.509 TBSCertificate: insufficient mandatory fields");
	}

	const serialNode = tbsFields[idx + 0];
	const issuerNode = tbsFields[idx + 2];
	const validityNode = tbsFields[idx + 3];
	const subjectNode = tbsFields[idx + 4];
	const spkiNode = tbsFields[idx + 5];

	const serialNumberHex = bytesToHex(serialNode.value);
	const issuerDn = parseDistinguishedName(issuerNode.value, 3);
	const subjectDn = parseDistinguishedName(subjectNode.value, 3);

	const validityChildren = parseChildren(validityNode.value, 3);
	const notBeforeDate = validityChildren[0] ? decodeAsn1Time(validityChildren[0]) : null;
	const notAfterDate = validityChildren[1] ? decodeAsn1Time(validityChildren[1]) : null;

	const validityDaysTotal =
		notBeforeDate && notAfterDate
			? Math.round(((notAfterDate.getTime() - notBeforeDate.getTime()) / MS_PER_DAY) * 10) / 10
			: null;
	const daysUntilExpiry = notAfterDate
		? Math.round(((notAfterDate.getTime() - now.getTime()) / MS_PER_DAY) * 10) / 10
		: null;
	const isExpired = notAfterDate ? now.getTime() > notAfterDate.getTime() : false;
	const isNotYetValid = notBeforeDate ? now.getTime() < notBeforeDate.getTime() : false;

	const publicKey = parseSubjectPublicKeyInfo(spkiNode);
	const signature = parseCertificateSignature(outerSigAlgNode, sigValueNode);

	// Parse optional X.509v3 extensions [3] EXPLICIT
	let isCa: boolean | null = null;
	let subjectKeyIdentifier: string | null = null;
	let authorityKeyIdentifier: string | null = null;
	const sanDnsNames: string[] = [];
	const sanIpAddresses: string[] = [];
	const aiaCaIssuersUrls: string[] = [];
	let sctCount = 0;

	for (let i = idx + 6; i < tbsFields.length; i++) {
		const field = tbsFields[i];
		if (field.tag === 0xa3) {
			const extSeqNode = readAsn1(field.value, 0, 3);
			const extNodes = parseChildren(extSeqNode.value, 4);
			for (const extNode of extNodes) {
				const extParts = parseChildren(extNode.value, 5);
				if (extParts.length < 2) continue;
				const extOid = decodeOid(extParts[0].value);
				const extOctetNode = extParts[extParts.length - 1];
				if (extOctetNode.tag !== 0x04) continue;

				try {
					switch (extOid) {
						case X509_EXT_OIDS.BASIC_CONSTRAINTS: {
							const bc = readAsn1(extOctetNode.value, 0, 6);
							const bcChildren = parseChildren(bc.value, 7);
							isCa =
								bcChildren[0]?.tag === 0x01 &&
								bcChildren[0].value.length > 0 &&
								bcChildren[0].value[0] !== 0x00;
							break;
						}
						case X509_EXT_OIDS.SUBJECT_KEY_IDENTIFIER: {
							const skiNode = readAsn1(extOctetNode.value, 0, 6);
							if (skiNode.tag === 0x04) {
								subjectKeyIdentifier = bytesToHex(skiNode.value);
							}
							break;
						}
						case X509_EXT_OIDS.AUTHORITY_KEY_IDENTIFIER: {
							const akiSeq = readAsn1(extOctetNode.value, 0, 6);
							for (const child of parseChildren(akiSeq.value, 7)) {
								// [0] IMPLICIT KeyIdentifier
								if (child.tag === 0x80) {
									authorityKeyIdentifier = bytesToHex(child.value);
								}
							}
							break;
						}
						case X509_EXT_OIDS.SUBJECT_ALT_NAME: {
							const sanSeq = readAsn1(extOctetNode.value, 0, 6);
							for (const gn of parseChildren(sanSeq.value, 7)) {
								if (gn.tag === 0x82) {
									// dNSName [2] IA5String
									const dns = new TextDecoder().decode(gn.value).trim();
									if (dns) sanDnsNames.push(dns);
								} else if (gn.tag === 0x87) {
									// iPAddress [7] OCTET STRING (4 bytes IPv4 or 16 bytes IPv6)
									const ip = formatIpBytes(gn.value);
									if (ip) sanIpAddresses.push(ip);
								}
							}
							break;
						}
						case X509_EXT_OIDS.AUTHORITY_INFO_ACCESS: {
							const aiaSeq = readAsn1(extOctetNode.value, 0, 6);
							for (const ad of parseChildren(aiaSeq.value, 7)) {
								const adParts = parseChildren(ad.value, 8);
								if (adParts.length < 2) continue;
								const methodOid = decodeOid(adParts[0].value);
								const loc = adParts[1];
								// uniformResourceIdentifier [6] IA5String
								if (methodOid === X509_EXT_OIDS.AD_CA_ISSUERS && loc.tag === 0x86) {
									const uri = new TextDecoder().decode(loc.value).trim();
									if (/^https?:\/\//i.test(uri)) {
										aiaCaIssuersUrls.push(uri);
									}
								}
							}
							break;
						}
						case X509_EXT_OIDS.SCT_LIST: {
							const sctOctets = readAsn1(extOctetNode.value, 0, 6);
							sctCount = countEmbeddedScts(sctOctets.value);
							break;
						}
					}
				} catch {
					// Malformed non-critical extension payload should not abort whole cert parse
				}
			}
		}
	}

	const isSelfSigned =
		!signature.isMtcProof &&
		subjectDn.formatted !== "(empty)" &&
		subjectDn.formatted === issuerDn.formatted &&
		(!authorityKeyIdentifier ||
			!subjectKeyIdentifier ||
			authorityKeyIdentifier === subjectKeyIdentifier);

	const digest = await crypto.subtle.digest("SHA-256", der);
	const sha256Fingerprint = bytesToHex(new Uint8Array(digest));

	const role: CertificateRole =
		options.role ?? (isSelfSigned && isCa !== false ? "root" : isCa ? "intermediate" : "leaf");
	const { certPqcStatus, certPqcSummary } = evaluateSingleCertPqcStatus(role, publicKey, signature);

	return {
		index: options.index ?? 0,
		role,
		source: options.source ?? "tls-handshake",
		subject: subjectDn.formatted,
		issuer: issuerDn.formatted,
		commonName: subjectDn.commonName ?? sanDnsNames[0] ?? null,
		issuerCommonName: issuerDn.commonName,
		serialNumberHex,
		notBefore: notBeforeDate ? notBeforeDate.toISOString() : null,
		notAfter: notAfterDate ? notAfterDate.toISOString() : null,
		validityDaysTotal,
		daysUntilExpiry,
		isExpired,
		isNotYetValid,
		isSelfSigned,
		isCa,
		subjectKeyIdentifier,
		authorityKeyIdentifier,
		sanDnsNames,
		sanIpAddresses,
		aiaCaIssuersUrls,
		sctCount,
		sha256Fingerprint,
		publicKey,
		signature,
		certPqcStatus,
		certPqcSummary,
	};
}

export function evaluateSingleCertPqcStatus(
	role: CertificateRole,
	publicKey: PublicKeyDetails,
	signature: SignatureDetails,
): { certPqcStatus: ReadinessStatus; certPqcSummary: string } {
	const keyIsPqc =
		publicKey.quantumCategory === "pqc" || publicKey.quantumCategory === "hybrid-pqc";
	const sigIsPqc =
		role === "root"
			? keyIsPqc // Root trust anchors rely on out-of-band trust store distribution of their public key
			: signature.quantumCategory === "pqc" || signature.quantumCategory === "hybrid-pqc";

	if (keyIsPqc && sigIsPqc) {
		return {
			certPqcStatus: "ready",
			certPqcSummary: signature.isMtcProof
				? `PQC Ready (${publicKey.algorithmName} key + Merkle Tree Certificate proof)`
				: `PQC Ready (${publicKey.algorithmName} key${role === "root" ? " trust anchor" : ` + ${signature.algorithmName} signature`})`,
		};
	}
	if (keyIsPqc || sigIsPqc) {
		return {
			certPqcStatus: "partial",
			certPqcSummary: keyIsPqc
				? `Transitional (${publicKey.algorithmName} PQC key signed with classical ${signature.algorithmName})`
				: `Transitional (Classical ${publicKey.displaySummary} key with ${signature.algorithmName} attestation)`,
		};
	}
	return {
		certPqcStatus: "not-ready",
		certPqcSummary: `Classical (${publicKey.displaySummary}; quantum-vulnerable to Shor's algorithm)`,
	};
}

function parseSubjectPublicKeyInfo(spkiNode: Asn1Node): PublicKeyDetails {
	const spkiFields = parseChildren(spkiNode.value, 3);
	if (spkiFields.length < 2) {
		throw new Error("Invalid SubjectPublicKeyInfo");
	}

	const algFields = parseChildren(spkiFields[0].value, 4);
	const algOid = decodeOid(algFields[0].value);
	const bitString = spkiFields[1].value;
	if (bitString.length < 1) {
		throw new Error("Empty SubjectPublicKeyInfo BIT STRING");
	}
	const keyBytes = bitString.subarray(1); // skip unused-bits octet

	// 1. Check Post-Quantum & PQ/T Composite OIDs (RFC 9881 ML-DSA, RFC 9909 SLH-DSA, LAMPS Composite)
	const pqcSpec = PQC_ALGORITHM_OIDS[algOid];
	if (pqcSpec) {
		return {
			algorithmOid: algOid,
			algorithmName: pqcSpec.name,
			family: pqcSpec.family,
			curveOid: null,
			curveName: null,
			bitLength: keyBytes.length * 8,
			rawKeyBytes: keyBytes.length,
			classicalSecurityBits: pqcSpec.classicalSecurityBits,
			quantumSecurityCategory: pqcSpec.nistSecurityCategory,
			quantumCategory: pqcSpec.quantumCategory,
			isP256: false,
			isCnsa10Compliant: true,
			displaySummary: `${pqcSpec.name} (${keyBytes.length} bytes, NIST PQC Level ${pqcSpec.nistSecurityCategory})`,
		};
	}

	// 2. Elliptic Curve Public Key (ECDSA)
	if (algOid === CLASSICAL_KEY_OIDS.EC_PUBLIC_KEY) {
		const curveOid = algFields[1]?.tag === 0x06 ? decodeOid(algFields[1].value) : null;
		const curveSpec = curveOid ? EC_CURVE_OIDS[curveOid] : undefined;
		const curveName = curveSpec?.name ?? curveOid ?? "unknown-curve";
		const bitLength = curveSpec?.bitLength ?? null;
		const secBits = curveSpec?.classicalSecurityBits ?? null;
		const isP256 = curveSpec?.isP256 ?? curveOid === "1.2.840.10045.3.1.7";
		const isCnsa10Compliant = curveSpec?.isCnsa10Compliant ?? (bitLength !== null && bitLength >= 384);

		return {
			algorithmOid: algOid,
			algorithmName: `ECDSA ${curveSpec?.nistName ?? curveName}`,
			family: "ECDSA",
			curveOid,
			curveName,
			bitLength,
			rawKeyBytes: keyBytes.length,
			classicalSecurityBits: secBits,
			quantumSecurityCategory: 0,
			quantumCategory: "classical",
			isP256,
			isCnsa10Compliant,
			displaySummary: bitLength
				? `ECDSA ${curveSpec?.nistName ?? curveName} (${bitLength}-bit field, ${secBits}-bit classical security)`
				: `ECDSA (${curveName})`,
		};
	}

	// 3. RSA / RSASSA-PSS Public Key
	if (algOid === CLASSICAL_KEY_OIDS.RSA_ENCRYPTION || algOid === CLASSICAL_KEY_OIDS.RSASSA_PSS) {
		let modBits = 0;
		try {
			const rsaSeqNode = readAsn1(keyBytes, 0, 5);
			const rsaSeq = parseChildren(rsaSeqNode.value, 6);
			if (rsaSeq[0]?.tag === 0x02) {
				modBits = positiveIntegerBitLength(rsaSeq[0].value);
			}
		} catch {
			modBits = keyBytes.length * 8;
		}
		const classicalSec =
			modBits >= 15360 ? 256 : modBits >= 7680 ? 192 : modBits >= 3072 ? 128 : modBits >= 2048 ? 112 : 80;
		return {
			algorithmOid: algOid,
			algorithmName: algOid === CLASSICAL_KEY_OIDS.RSASSA_PSS ? "RSASSA-PSS" : "RSA",
			family: "RSA",
			curveOid: null,
			curveName: null,
			bitLength: modBits,
			rawKeyBytes: keyBytes.length,
			classicalSecurityBits: classicalSec,
			quantumSecurityCategory: 0,
			quantumCategory: "classical",
			isP256: false,
			isCnsa10Compliant: modBits >= 3072,
			displaySummary: `RSA (${modBits} bit)`,
		};
	}

	// 4. EdDSA (Ed25519 / Ed448, RFC 8410 — raw bytes, no ASN.1 wrapping)
	if (algOid === CLASSICAL_KEY_OIDS.ED25519 || algOid === CLASSICAL_KEY_OIDS.ED448) {
		const is25519 = algOid === CLASSICAL_KEY_OIDS.ED25519;
		const name = is25519 ? "Ed25519" : "Ed448";
		const bits = is25519 ? 256 : 456;
		const sec = is25519 ? 128 : 224;
		return {
			algorithmOid: algOid,
			algorithmName: name,
			family: "EdDSA",
			curveOid: null,
			curveName: name,
			bitLength: bits,
			rawKeyBytes: keyBytes.length,
			classicalSecurityBits: sec,
			quantumSecurityCategory: 0,
			quantumCategory: "classical",
			isP256: false,
			isCnsa10Compliant: false,
			displaySummary: `${name} (${bits} bit, ${sec}-bit classical security)`,
		};
	}

	// 5. Graceful fallback for unrecognized / experimental public key OIDs
	return {
		algorithmOid: algOid,
		algorithmName: algOid,
		family: "Unknown",
		curveOid: null,
		curveName: null,
		bitLength: keyBytes.length * 8,
		rawKeyBytes: keyBytes.length,
		classicalSecurityBits: null,
		quantumSecurityCategory: null,
		quantumCategory: "unknown",
		isP256: false,
		isCnsa10Compliant: false,
		displaySummary: `OID ${algOid} (${keyBytes.length} bytes)`,
	};
}

function parseCertificateSignature(sigAlgNode: Asn1Node, sigValueNode: Asn1Node): SignatureDetails {
	const algChildren = parseChildren(sigAlgNode.value, 3);
	const algOid = decodeOid(algChildren[0].value);
	const sigBitString = sigValueNode.value;
	const sigBytes = sigBitString.length > 0 ? sigBitString.subarray(1) : new Uint8Array(0);

	// 1. Merkle Tree Certificate Proof (IETF PLANTS id-alg-mtcProof or Cloudflare Phase 1 Bootstrap)
	if (
		algOid === MTC_PROOF_OIDS.ID_ALG_MTC_PROOF ||
		algOid === MTC_PROOF_OIDS.CF_BOOTSTRAP_MTC_PROOF
	) {
		const isBootstrap = algOid === MTC_PROOF_OIDS.CF_BOOTSTRAP_MTC_PROOF;
		const mtcProof = parseMtcProof(sigBytes, isBootstrap);
		return {
			algorithmOid: algOid,
			algorithmName: isBootstrap ? "MTC-Bootstrap-Proof" : "id-alg-mtcProof (Merkle Tree Certificate)",
			hashAlgorithm: "SHA-256",
			quantumCategory: isBootstrap ? "hybrid-pqc" : "pqc",
			isMtcProof: true,
			mtcProof,
			inferredIssuerEcdsaCurveBits: null,
			isCnsa10Compliant: true,
		};
	}

	// 2. Post-Quantum / Composite X.509 Signatures
	const pqcSig = PQC_ALGORITHM_OIDS[algOid];
	if (pqcSig) {
		return {
			algorithmOid: algOid,
			algorithmName: pqcSig.name,
			hashAlgorithm: pqcSig.hashAlgorithm,
			quantumCategory: pqcSig.quantumCategory,
			isMtcProof: false,
			mtcProof: null,
			inferredIssuerEcdsaCurveBits: null,
			isCnsa10Compliant: true,
		};
	}

	// 3. Classical Signatures (ECDSA, RSA, RSASSA-PSS, EdDSA)
	const classical = CLASSICAL_SIGNATURE_OIDS[algOid];
	if (classical) {
		let hashAlg = classical.hashAlgorithm;
		let isCnsa10Hash = classical.isCnsa10HashCompliant;

		// Extract hashAlgorithm from RSASSA-PSS-params ::= SEQUENCE { [0] hashAlgorithm ... }
		if (algOid === CLASSICAL_KEY_OIDS.RSASSA_PSS) {
			hashAlg = "SHA-1"; // RFC 4055 default when omitted
			if (algChildren[1]?.tag === 0x30) {
				for (const param of parseChildren(algChildren[1].value, 4)) {
					if (param.tag === 0xa0) {
						const hashSeq = readAsn1(param.value, 0, 5);
						const hashSeqParts = parseChildren(hashSeq.value, 6);
						if (hashSeqParts[0]?.tag === 0x06) {
							const hOid = decodeOid(hashSeqParts[0].value);
							hashAlg = HASH_ALGORITHM_OIDS[hOid] ?? hOid;
						}
					}
				}
			}
			isCnsa10Hash = hashAlg === "SHA-384" || hashAlg === "SHA-512";
		}

		// Mathematically deduce issuing CA's ECDSA curve bit-width from (r, s) integer sizes!
		const inferredIssuerEcdsaCurveBits =
			classical.family === "ECDSA" ? inferEcdsaSignerCurveBits(sigBytes) : null;

		return {
			algorithmOid: algOid,
			algorithmName:
				algOid === CLASSICAL_KEY_OIDS.RSASSA_PSS && hashAlg
					? `RSASSA-PSS (${hashAlg})`
					: classical.name,
			hashAlgorithm: hashAlg,
			quantumCategory: "classical",
			isMtcProof: false,
			mtcProof: null,
			inferredIssuerEcdsaCurveBits,
			isCnsa10Compliant:
				isCnsa10Hash &&
				(classical.family !== "ECDSA" ||
					(inferredIssuerEcdsaCurveBits !== null && inferredIssuerEcdsaCurveBits >= 384)),
		};
	}

	return {
		algorithmOid: algOid,
		algorithmName: algOid,
		hashAlgorithm: null,
		quantumCategory: "unknown",
		isMtcProof: false,
		mtcProof: null,
		inferredIssuerEcdsaCurveBits: null,
		isCnsa10Compliant: false,
	};
}

/**
 * In ECDSA, `ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }` where `1 <= r, s < n`
 * and `n` is the signing CA curve's base-point order (~2^256 for P-256, ~2^384 for P-384, ~2^521 for P-521).
 * Because `r` and `s` are uniform mod `n`, max(bitLength(r), bitLength(s)) deterministically reveals
 * the issuing CA's elliptic curve size even when the issuing CA certificate was omitted on the wire!
 */
function inferEcdsaSignerCurveBits(sigBytes: Uint8Array): 256 | 384 | 521 | null {
	try {
		const seq = readAsn1(sigBytes, 0, 1);
		if (seq.tag !== 0x30) return null;
		const parts = parseChildren(seq.value, 2);
		if (parts.length !== 2 || parts[0].tag !== 0x02 || parts[1].tag !== 0x02) return null;
		const maxBits = Math.max(
			positiveIntegerBitLength(parts[0].value),
			positiveIntegerBitLength(parts[1].value),
		);
		if (maxBits > 128 && maxBits <= 256) return 256;
		if (maxBits > 256 && maxBits <= 384) return 384;
		if (maxBits > 384 && maxBits <= 521) return 521;
		return null;
	} catch {
		return null;
	}
}

/**
 * Parse `MTCProof` TLS presentation structure (draft-ietf-plants-merkle-tree-certs-09 §6.2):
 * struct {
 *   MTCLogEntryExtension extensions<0..2^16-1>;
 *   uint48 start;
 *   uint48 end;
 *   opaque inclusion_proof<0..2^16-1>;
 *   Cosignature signatures<0..2^24-1>;
 * } MTCProof;
 */
function parseMtcProof(bytes: Uint8Array, isExperimentalBootstrap: boolean): MtcProofInfo | null {
	if (isExperimentalBootstrap) {
		// Phase 1 bootstrap proof: uint64 index/tree_size + raw 32-byte SHA-256 inclusion hashes
		if (bytes.length < 16) return null;
		const proofBytes = bytes.length - 16;
		return {
			mode: "landmark-relative",
			subtreeStart: "0",
			subtreeEnd: readUint64BigInt(bytes, 8).toString(),
			inclusionProofHashes: Math.floor(proofBytes / 32),
			cosigners: [],
			isExperimentalBootstrap: true,
		};
	}

	try {
		let offset = 0;
		if (offset + 2 > bytes.length) return null;
		const extLen = (bytes[offset] << 8) | bytes[offset + 1];
		offset += 2 + extLen;

		if (offset + 14 > bytes.length) return null;
		const start = readUint48BigInt(bytes, offset);
		offset += 6;
		const end = readUint48BigInt(bytes, offset);
		offset += 6;

		const proofLen = (bytes[offset] << 8) | bytes[offset + 1];
		offset += 2;
		if (offset + proofLen + 3 > bytes.length) return null;
		const inclusionProofHashes = Math.floor(proofLen / 32);
		offset += proofLen;

		const sigsTotalLen = (bytes[offset] << 16) | (bytes[offset + 1] << 8) | bytes[offset + 2];
		offset += 3;
		if (offset + sigsTotalLen > bytes.length) return null;

		const sigsEnd = offset + sigsTotalLen;
		const cosigners: MtcCosignerInfo[] = [];
		while (offset < sigsEnd) {
			if (offset + 1 > sigsEnd) break;
			const idLen = bytes[offset++];
			if (offset + idLen + 2 > sigsEnd) break;
			const idBytes = bytes.subarray(offset, offset + idLen);
			offset += idLen;
			let cosignerId: string;
			try {
				cosignerId = decodeRelativeOid(idBytes);
			} catch {
				cosignerId = bytesToHex(idBytes);
			}
			const sigLen = (bytes[offset] << 8) | bytes[offset + 1];
			offset += 2;
			if (offset + sigLen > sigsEnd) break;
			offset += sigLen;

			const known = lookupMtcCosigner(cosignerId);
			cosigners.push({
				cosignerId,
				operatorName: known?.operatorName ?? null,
				role: known?.role ?? "unknown",
				signatureBytes: sigLen,
			});
		}

		return {
			mode: cosigners.length > 0 ? "standalone" : "landmark-relative",
			subtreeStart: start.toString(),
			subtreeEnd: end.toString(),
			inclusionProofHashes,
			cosigners,
			isExperimentalBootstrap: false,
		};
	} catch {
		return null;
	}
}

function readUint48BigInt(bytes: Uint8Array, offset: number): bigint {
	let val = 0n;
	for (let i = 0; i < 6; i++) {
		val = (val << 8n) | BigInt(bytes[offset + i]);
	}
	return val;
}

function readUint64BigInt(bytes: Uint8Array, offset: number): bigint {
	let val = 0n;
	for (let i = 0; i < 8; i++) {
		val = (val << 8n) | BigInt(bytes[offset + i]);
	}
	return val;
}

function countEmbeddedScts(sctListBytes: Uint8Array): number {
	if (sctListBytes.length < 2) return 0;
	const totalLen = (sctListBytes[0] << 8) | sctListBytes[1];
	let offset = 2;
	const end = Math.min(sctListBytes.length, 2 + totalLen);
	let count = 0;
	while (offset + 2 <= end) {
		const sctLen = (sctListBytes[offset] << 8) | sctListBytes[offset + 1];
		offset += 2 + sctLen;
		if (sctLen > 0 && offset <= end) {
			count++;
		}
	}
	return count;
}

function formatIpBytes(bytes: Uint8Array): string | null {
	if (bytes.length === 4) {
		return `${bytes[0]}.${bytes[1]}.${bytes[2]}.${bytes[3]}`;
	}
	if (bytes.length === 16) {
		const groups: string[] = [];
		for (let i = 0; i < 16; i += 2) {
			groups.push(((bytes[i] << 8) | bytes[i + 1]).toString(16));
		}
		return groups.join(":");
	}
	return null;
}

/** Extract X.509 DER certificate(s) from raw DER, PEM, or PKCS#7 SignedData (.p7c) bytes. */
export function extractDerCertificatesFromBytes(payload: Uint8Array): Uint8Array[] {
	// 1. Check PEM ("-----BEGIN CERTIFICATE-----")
	const textPreview = new TextDecoder("latin1").decode(payload.subarray(0, Math.min(64, payload.length)));
	if (textPreview.includes("-----BEGIN")) {
		const fullText = new TextDecoder("latin1").decode(payload);
		const matches = fullText.match(/-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----/g);
		if (!matches) return [];
		return matches.map((block) => {
			const b64 = block
				.replace(/-----BEGIN CERTIFICATE-----/g, "")
				.replace(/-----END CERTIFICATE-----/g, "")
				.replace(/\s+/g, "");
			const bin = atob(b64);
			const out = new Uint8Array(bin.length);
			for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
			return out;
		});
	}

	// 2. Check DER ContentInfo (PKCS#7 SignedData) vs direct X.509 Certificate
	const outer = readAsn1(payload, 0, 0);
	if (outer.tag !== 0x30) return [];
	const children = parseChildren(outer.value, 1);
	if (
		children[0]?.tag === 0x06 &&
		decodeOid(children[0].value) === X509_EXT_OIDS.PKCS7_SIGNED_DATA &&
		children[1]?.tag === 0xa0
	) {
		const signedDataSeq = readAsn1(children[1].value, 0, 2);
		const sdFields = parseChildren(signedDataSeq.value, 3);
		const certs: Uint8Array[] = [];
		for (const field of sdFields) {
			if (field.tag === 0xa0) {
				// certificates [0] IMPLICIT CertificateSet
				for (const certNode of parseChildren(field.value, 4)) {
					if (certNode.tag === 0x30) {
						certs.push(certNode.raw);
					}
				}
			}
		}
		return certs;
	}

	return [outer.raw];
}
