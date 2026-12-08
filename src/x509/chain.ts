import type {
	LegacyCertInfo,
	ParsedCertificate,
	PublicKeyDetails,
	SignatureDetails,
} from "../types";
import { validateSafeHttpUrl } from "../security/validation";
import {
	evaluateSingleCertPqcStatus,
	extractDerCertificatesFromBytes,
	parseX509Certificate,
} from "./parser";
import { lookupChromeRootCa } from "./root-store";

const MAX_AIA_HOPS = 3;
const MAX_AIA_BYTES = 32 * 1024; // 32 KB ceiling per AIA certificate fetch
const AIA_TIMEOUT_MS = 4_000;
const AIA_CACHE_TTL_SECONDS = 86_400; // 24h in Edge Cache

/**
 * Assemble a complete, ordered `[Leaf, ...Intermediates, Root]` certificate chain:
 * 1. Normalizes roles (`leaf` vs `intermediate` vs `root`) on the wire certificates.
 * 2. Walks X.509v3 AIA `caIssuers` URLs (cached + SSRF-guarded) when intermediates/roots were omitted.
 * 3. Resolves any remaining omitted Root Trust Anchor from Chrome's official Root Store
 *    or deterministically infers the issuing CA's key type/curve from the top certificate's signature!
 */
export async function buildCompleteCertificateChain(
	wireCerts: ParsedCertificate[],
	options: { enableAiaFetch?: boolean; now?: Date } = {},
): Promise<ParsedCertificate[]> {
	if (wireCerts.length === 0) return [];
	const enableAia = options.enableAiaFetch ?? true;
	const now = options.now ?? new Date();

	const chain: ParsedCertificate[] = [];
	for (let i = 0; i < wireCerts.length; i++) {
		const cert = wireCerts[i];
		const isDirectChromeTrustAnchor =
			i > 0 &&
			lookupChromeRootCa(cert.subject, cert.subjectKeyIdentifier) !== null;
		const role =
			i === 0
				? "leaf"
				: (cert.isSelfSigned && cert.isCa !== false) || isDirectChromeTrustAnchor
					? "root"
					: "intermediate";
		const { certPqcStatus, certPqcSummary } = evaluateSingleCertPqcStatus(
			role,
			cert.publicKey,
			cert.signature,
		);
		chain.push({ ...cert, index: i, role, certPqcStatus, certPqcSummary });
		// Short-circuit path building once a direct Chrome Root Store trust anchor is reached
		// (ignoring legacy cross-certificates appended for ancient non-Chrome clients).
		if (role === "root") {
			break;
		}
	}

	// Merkle Tree Certificates (MTCs) do not use X.509 certificate chains
	if (chain[0].signature.isMtcProof) {
		return chain;
	}

	const seenFingerprints = new Set<string>(
		chain.map((c) => c.sha256Fingerprint).filter((x): x is string => Boolean(x)),
	);

	// 1. Follow AIA `caIssuers` for omitted intermediates / cross-signed roots
	if (enableAia) {
		let hops = 0;
		while (hops < MAX_AIA_HOPS) {
			const top = chain[chain.length - 1];
			if (top.isSelfSigned || top.role === "root") break;
			// If top's issuer is already in Chrome Root Store, no need to make an external AIA HTTP call!
			if (lookupChromeRootCa(top.issuer, top.authorityKeyIdentifier)) {
				break;
			}
			const aiaUrl = top.aiaCaIssuersUrls[0];
			if (!aiaUrl) break;

			hops++;
			const fetchedCert = await fetchAiaIssuerCertificate(aiaUrl, top.issuer, now);
			if (!fetchedCert) break;
			if (fetchedCert.sha256Fingerprint && seenFingerprints.has(fetchedCert.sha256Fingerprint)) {
				break;
			}
			if (fetchedCert.sha256Fingerprint) {
				seenFingerprints.add(fetchedCert.sha256Fingerprint);
			}

			const role =
				fetchedCert.isSelfSigned ||
				lookupChromeRootCa(fetchedCert.subject, fetchedCert.subjectKeyIdentifier) !== null
					? "root"
					: "intermediate";
			const { certPqcStatus, certPqcSummary } = evaluateSingleCertPqcStatus(
				role,
				fetchedCert.publicKey,
				fetchedCert.signature,
			);
			chain.push({
				...fetchedCert,
				index: chain.length,
				role,
				source: "aia-fetched",
				certPqcStatus,
				certPqcSummary,
			});
		}
	}

	// 2. If the top certificate is still not a self-signed root, resolve the omitted Root CA
	const top = chain[chain.length - 1];
	if (!top.isSelfSigned && top.role !== "root") {
		const knownRoot = lookupChromeRootCa(top.issuer, top.authorityKeyIdentifier);
		if (knownRoot) {
			chain.push(synthesizeKnownChromeRootCert(knownRoot, chain.length));
		} else {
			const inferred = synthesizeSignatureInferredIssuerCert(top, chain.length);
			if (inferred) {
				chain.push(inferred);
			}
		}
	}

	return chain;
}

async function fetchAiaIssuerCertificate(
	rawUrl: string,
	expectedSubjectDn: string,
	now: Date,
): Promise<ParsedCertificate | null> {
	const safeUrl = await validateSafeHttpUrl(rawUrl);
	if (!safeUrl) return null;

	try {
		const cache = typeof caches !== "undefined" ? caches.default : null;
		const cacheKey = new Request(`https://aia-cache.internal/${encodeURIComponent(safeUrl.toString())}`);
		let derBytes: Uint8Array | null = null;

		if (cache) {
			const hit = await cache.match(cacheKey);
			if (hit) {
				derBytes = new Uint8Array(await hit.arrayBuffer());
			}
		}

		if (!derBytes) {
			const res = await fetch(safeUrl.toString(), {
				method: "GET",
				redirect: "manual",
				signal: AbortSignal.timeout(AIA_TIMEOUT_MS),
				headers: { "User-Agent": "pqc-ready-tls-inspector/1.0" },
			});
			if (!res.ok || !res.body) return null;
			derBytes = await readStreamBounded(res.body, MAX_AIA_BYTES);
			if (!derBytes) return null;

			if (cache) {
				await cache.put(
					cacheKey,
					new Response(derBytes, {
						headers: {
							"Content-Type": "application/pkix-cert",
							"Cache-Control": `public, max-age=${AIA_CACHE_TTL_SECONDS}`,
						},
					}),
				);
			}
		}

		const derCerts = extractDerCertificatesFromBytes(derBytes);
		if (derCerts.length === 0) return null;

		const parsedCandidates: ParsedCertificate[] = [];
		for (const candidateDer of derCerts) {
			try {
				parsedCandidates.push(
					await parseX509Certificate(candidateDer, {
						role: "intermediate",
						source: "aia-fetched",
						now,
					}),
				);
			} catch {
				// Skip unparseable cert in PKCS#7 bundle
			}
		}
		if (parsedCandidates.length === 0) return null;

		return (
			parsedCandidates.find((c) => c.subject === expectedSubjectDn) ?? parsedCandidates[0]
		);
	} catch {
		return null;
	}
}

async function readStreamBounded(
	stream: ReadableStream<Uint8Array>,
	maxBytes: number,
): Promise<Uint8Array | null> {
	const reader = stream.getReader();
	const chunks: Uint8Array[] = [];
	let total = 0;
	try {
		while (true) {
			const { value, done } = await reader.read();
			if (done) break;
			if (!value) continue;
			total += value.length;
			if (total > maxBytes) {
				await reader.cancel();
				return null;
			}
			chunks.push(value);
		}
	} finally {
		reader.releaseLock();
	}
	const out = new Uint8Array(total);
	let offset = 0;
	for (const c of chunks) {
		out.set(c, offset);
		offset += c.length;
	}
	return out;
}

function synthesizeKnownChromeRootCert(
	root: NonNullable<ReturnType<typeof lookupChromeRootCa>>,
	index: number,
): ParsedCertificate {
	const isEcdsa = root.family === "ECDSA";
	const isP256 = root.curve === "prime256v1";
	const nistName =
		root.curve === "prime256v1"
			? "P-256"
			: root.curve === "secp384r1"
				? "P-384"
				: root.curve === "secp521r1"
					? "P-521"
					: null;
	const secBits = isEcdsa
		? Math.floor(root.bits / 2)
		: root.bits >= 3072
			? 128
			: 112;
	const isCnsa10 = isEcdsa ? root.bits >= 384 : root.bits >= 3072;

	const publicKey: PublicKeyDetails = {
		algorithmOid: isEcdsa ? "1.2.840.10045.2.1" : "1.2.840.113549.1.1.1",
		algorithmName: isEcdsa ? `ECDSA ${nistName ?? root.curve}` : "RSA",
		family: root.family,
		curveOid:
			root.curve === "prime256v1"
				? "1.2.840.10045.3.1.7"
				: root.curve === "secp384r1"
					? "1.3.132.0.34"
					: root.curve === "secp521r1"
						? "1.3.132.0.35"
						: null,
		curveName: root.curve,
		bitLength: root.bits,
		rawKeyBytes: Math.ceil(root.bits / 8),
		classicalSecurityBits: secBits,
		quantumSecurityCategory: 0,
		quantumCategory: "classical",
		isP256,
		isCnsa10Compliant: isCnsa10,
		displaySummary: isEcdsa
			? `ECDSA ${nistName ?? root.curve} (${root.bits}-bit field, ${secBits}-bit classical security)`
			: `RSA (${root.bits} bit)`,
	};

	const signature: SignatureDetails = {
		algorithmOid: isEcdsa
			? isP256
				? "1.2.840.10045.4.3.2"
				: "1.2.840.10045.4.3.3"
			: "1.2.840.113549.1.1.11",
		algorithmName: isEcdsa
			? isP256
				? "ecdsa-with-SHA256"
				: "ecdsa-with-SHA384"
			: "sha256WithRSAEncryption",
		hashAlgorithm: isEcdsa && !isP256 ? "SHA-384" : "SHA-256",
		quantumCategory: "classical",
		isMtcProof: false,
		mtcProof: null,
		inferredIssuerEcdsaCurveBits: isEcdsa ? (root.bits as 256 | 384 | 521) : null,
		isCnsa10Compliant: isCnsa10,
	};

	const { certPqcStatus, certPqcSummary } = evaluateSingleCertPqcStatus(
		"root",
		publicKey,
		signature,
	);

	return {
		index,
		role: "root",
		source: "chrome-root-store",
		subject: root.subject,
		issuer: root.subject,
		commonName: root.cn,
		issuerCommonName: root.cn,
		serialNumberHex: null,
		notBefore: null,
		notAfter: null,
		validityDaysTotal: null,
		daysUntilExpiry: null,
		isExpired: false,
		isNotYetValid: false,
		isSelfSigned: true,
		isCa: true,
		subjectKeyIdentifier: root.ski,
		authorityKeyIdentifier: root.ski,
		sanDnsNames: [],
		sanIpAddresses: [],
		aiaCaIssuersUrls: [],
		sctCount: 0,
		sha256Fingerprint: root.sha256,
		publicKey,
		signature,
		certPqcStatus,
		certPqcSummary,
	};
}

/**
 * When the top certificate's issuing CA was omitted on the wire AND is not in Chrome's public Root Store
 * (e.g. enterprise/custom CA or omitted intermediate with unreachable AIA), deduce the issuing CA's key
 * algorithm & ECDSA curve size directly from `topCert.signature`!
 */
function synthesizeSignatureInferredIssuerCert(
	topCert: ParsedCertificate,
	index: number,
): ParsedCertificate | null {
	const sig = topCert.signature;
	if (!topCert.issuer || topCert.issuer === "(empty)") return null;

	let publicKey: PublicKeyDetails;
	if (sig.inferredIssuerEcdsaCurveBits !== null || sig.algorithmName.startsWith("ecdsa-")) {
		const bits =
			sig.inferredIssuerEcdsaCurveBits ??
			(sig.algorithmName === "ecdsa-with-SHA256"
				? 256
				: sig.algorithmName === "ecdsa-with-SHA384"
					? 384
					: sig.algorithmName === "ecdsa-with-SHA512"
						? 521
						: null);
		const isP256 = bits === 256;
		const curveName =
			bits === 256 ? "prime256v1" : bits === 384 ? "secp384r1" : bits === 521 ? "secp521r1" : "unknown";
		const nist = bits === 256 ? "P-256" : bits === 384 ? "P-384" : bits === 521 ? "P-521" : "ECDSA";

		publicKey = {
			algorithmOid: "1.2.840.10045.2.1",
			algorithmName: `ECDSA ${nist}`,
			family: "ECDSA",
			curveOid: isP256 ? "1.2.840.10045.3.1.7" : bits === 384 ? "1.3.132.0.34" : null,
			curveName,
			bitLength: bits,
			rawKeyBytes: bits ? Math.ceil(bits / 8) : 0,
			classicalSecurityBits: bits ? Math.floor(bits / 2) : null,
			quantumSecurityCategory: 0,
			quantumCategory: "classical",
			isP256,
			isCnsa10Compliant: bits !== null && bits >= 384,
			displaySummary: bits
				? `ECDSA ${nist} (${bits}-bit curve deduced from issuer signature)`
				: "ECDSA (curve deduced from issuer signature)",
		};
	} else if (
		sig.algorithmName.includes("RSA") ||
		sig.algorithmName.includes("rsa")
	) {
		publicKey = {
			algorithmOid: "1.2.840.113549.1.1.1",
			algorithmName: "RSA",
			family: "RSA",
			curveOid: null,
			curveName: null,
			bitLength: null,
			rawKeyBytes: 0,
			classicalSecurityBits: null,
			quantumSecurityCategory: 0,
			quantumCategory: "classical",
			isP256: false,
			isCnsa10Compliant: false,
			displaySummary: "RSA (omitted issuing CA deduced from RSA signature)",
		};
	} else if (sig.quantumCategory === "pqc" || sig.quantumCategory === "hybrid-pqc") {
		publicKey = {
			algorithmOid: sig.algorithmOid,
			algorithmName: sig.algorithmName,
			family: sig.algorithmName.startsWith("ML-DSA")
				? "ML-DSA"
				: sig.algorithmName.startsWith("SLH-DSA") || sig.algorithmName.startsWith("HashSLH-DSA")
					? "SLH-DSA"
					: "Composite-PQC",
			curveOid: null,
			curveName: null,
			bitLength: null,
			rawKeyBytes: 0,
			classicalSecurityBits: 128,
			quantumSecurityCategory: 2,
			quantumCategory: sig.quantumCategory,
			isP256: false,
			isCnsa10Compliant: true,
			displaySummary: `${sig.algorithmName} (omitted issuing CA deduced from PQC signature)`,
		};
	} else {
		return null;
	}

	const { certPqcStatus, certPqcSummary } = evaluateSingleCertPqcStatus("root", publicKey, sig);

	return {
		index,
		role: "root",
		source: "signature-inferred",
		subject: topCert.issuer,
		issuer: topCert.issuer,
		commonName: topCert.issuerCommonName ?? topCert.issuer,
		issuerCommonName: topCert.issuerCommonName ?? topCert.issuer,
		serialNumberHex: null,
		notBefore: null,
		notAfter: null,
		validityDaysTotal: null,
		daysUntilExpiry: null,
		isExpired: false,
		isNotYetValid: false,
		isSelfSigned: true,
		isCa: true,
		subjectKeyIdentifier: topCert.authorityKeyIdentifier,
		authorityKeyIdentifier: topCert.authorityKeyIdentifier,
		sanDnsNames: [],
		sanIpAddresses: [],
		aiaCaIssuersUrls: [],
		sctCount: 0,
		sha256Fingerprint: null,
		publicKey,
		signature: sig,
		certPqcStatus,
		certPqcSummary,
	};
}

/**
 * RFC 6125 §6.4 / RFC 5280 Hostname-to-Certificate SAN Verification.
 * Supports exact DNS matches, single-label leading wildcards (`*.example.com`), and IP SANs.
 */
export function verifyHostnameMatchesCertificate(
	hostname: string,
	cert: ParsedCertificate,
	isIpLiteral = false,
): boolean {
	const needle = hostname.toLowerCase();
	if (isIpLiteral) {
		return cert.sanIpAddresses.some((ip) => ip.toLowerCase() === needle);
	}

	const candidates =
		cert.sanDnsNames.length > 0
			? cert.sanDnsNames
			: cert.commonName
				? [cert.commonName]
				: [];

	for (const rawPattern of candidates) {
		const pattern = rawPattern.toLowerCase().replace(/\.$/, "");
		if (pattern === needle) return true;

		// Single-label leftmost wildcard `*.example.com` (RFC 6125 §6.4.3)
		if (pattern.startsWith("*.")) {
			const suffix = pattern.slice(2); // "example.com"
			if (!suffix.includes(".")) continue; // Disallow `*.com`
			if (!needle.endsWith("." + suffix)) continue;
			const leftPart = needle.slice(0, needle.length - suffix.length - 1);
			if (leftPart.length > 0 && !leftPart.includes(".")) {
				return true;
			}
		}
	}
	return false;
}

/** Format OpenSSL-style text summary + backward-compatible `LegacyCertInfo[]`. */
export function toLegacyCertInfos(certs: ParsedCertificate[]): LegacyCertInfo[] {
	return certs.map((c) => ({
		issuer: c.issuer,
		subject: c.subject,
		publicKey: c.publicKey.displaySummary,
		oidName: c.publicKey.curveName ?? c.publicKey.algorithmName,
	}));
}

export function formatOpenSslStyleReport(certs: ParsedCertificate[]): string {
	return certs
		.map((c) => {
			const sourceTag =
				c.source === "tls-handshake"
					? "sent by server"
					: c.source === "aia-fetched"
						? "fetched via AIA caIssuers"
						: c.source === "ct-log"
							? "active in Certificate Transparency"
							: c.source === "chrome-root-store"
								? "omitted on wire; matched Chrome Root Store"
								: "omitted on wire; deduced from issuer signature";
			const lines = [
				`  [${c.index}] ${c.role.toUpperCase()} (${sourceTag})`,
				`        Subject: ${c.subject}`,
				`        Issuer:  ${c.issuer}`,
				`        Public-Key: ${c.publicKey.displaySummary}`,
				`        Signature:  ${c.signature.algorithmName}`,
			];
			if (c.publicKey.curveName) {
				lines.push(`        ASN1 OID:   ${c.publicKey.curveName} (${c.publicKey.curveOid ?? c.publicKey.algorithmOid})`);
			} else {
				lines.push(`        ASN1 OID:   ${c.publicKey.algorithmOid}`);
			}
			if (c.notBefore && c.notAfter) {
				lines.push(`        Validity:   ${c.notBefore} -> ${c.notAfter}`);
			}
			lines.push(`        PQC Status: ${c.certPqcSummary}`);
			return lines.join("\n");
		})
		.join("\n\n");
}
