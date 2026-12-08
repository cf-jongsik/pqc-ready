import type {
	ChainPqcAssessment,
	CheckResponse,
	ChromeP256PolicyAssessment,
	DnsSecurityTelemetry,
	ImpactedCaDetail,
	InspectionMode,
	LeafPqcAssessment,
	OverallReadinessTier,
	ParsedCertificate,
	RecommendationItem,
	TlsHandshakeTelemetry,
} from "../types";
import {
	formatOpenSslStyleReport,
	toLegacyCertInfos,
	verifyHostnameMatchesCertificate,
} from "../x509/chain";

const CHROME_P256_CA_DISTRUST_DATE = "2027-03-15" as const;
const CHROME_P256_CA_DISTRUST_MS = Date.parse("2027-03-15T00:00:00Z");
const CHROME_BLOG_URL =
	"https://blog.google/security/keeping-https-connections-safe-in-chrome/" as const;

interface BuildReportInput {
	hostname: string;
	port: number;
	isIpLiteral: boolean;
	inspectionMode: InspectionMode;
	inspectionNote: string | null;
	certificates: ParsedCertificate[];
	tls: TlsHandshakeTelemetry;
	dns: DnsSecurityTelemetry;
	durationMs: number;
	now?: Date;
}

export function buildPqcReadinessReport(input: BuildReportInput): CheckResponse {
	const now = input.now ?? new Date();
	const certs = input.certificates;
	if (certs.length === 0) {
		throw new Error("Cannot build PQC readiness report: certificate chain is empty");
	}

	const leaf = certs[0];
	const leafPqc = evaluateLeafPqc(leaf, input.hostname, input.isIpLiteral);
	const chainPqc = evaluateChainPqc(certs);
	const chromeP256Policy = evaluateChromeP256Policy(certs, input.tls);
	const { overallTier, overallLabel, overallSummary } = evaluateOverallTier(
		leafPqc,
		chainPqc,
		chromeP256Policy,
		input.tls,
	);
	const recommendations = buildRecommendations({
		leaf,
		leafPqc,
		chainPqc,
		chromeP256Policy,
		tls: input.tls,
		dns: input.dns,
	});

	return {
		hostname: input.hostname,
		port: input.port,
		inspectedAt: now.toISOString(),
		durationMs: input.durationMs,
		cached: false,
		inspectionMode: input.inspectionMode,
		inspectionNote: input.inspectionNote,
		overallTier,
		overallLabel,
		overallSummary,
		leafPqc,
		chainPqc,
		chromeP256Policy,
		tls: input.tls,
		dns: input.dns,
		certificates: certs,
		recommendations,
		p256CaWarning: chromeP256Policy.affected,
		output: formatOpenSslStyleReport(certs),
		certs: toLegacyCertInfos(certs),
	};
}

function evaluateLeafPqc(
	leaf: ParsedCertificate,
	hostname: string,
	isIpLiteral: boolean,
): LeafPqcAssessment {
	const publicKeyPqc =
		leaf.publicKey.quantumCategory === "pqc" || leaf.publicKey.quantumCategory === "hybrid-pqc";
	const signatureOrMtcPqc = leaf.isSelfSigned
		? publicKeyPqc
		: leaf.signature.quantumCategory === "pqc" || leaf.signature.quantumCategory === "hybrid-pqc";
	const isMerkleTreeCert = leaf.signature.isMtcProof;
	const hostnameMatchesSan = verifyHostnameMatchesCertificate(hostname, leaf, isIpLiteral);
	const shortLivedAcmeReady =
		leaf.validityDaysTotal !== null ? leaf.validityDaysTotal <= 90 : false;

	if (publicKeyPqc && signatureOrMtcPqc) {
		return {
			status: "ready",
			isPqcReady: true,
			publicKeyPqc: true,
			signatureOrMtcPqc: true,
			isMerkleTreeCert,
			algorithmSummary: leaf.publicKey.displaySummary,
			signatureSummary: formatSignatureSummary(leaf),
			hostnameMatchesSan,
			validityDaysTotal: leaf.validityDaysTotal,
			daysUntilExpiry: leaf.daysUntilExpiry,
			shortLivedAcmeReady,
			explanation: isMerkleTreeCert
				? `Leaf certificate is Post-Quantum Ready: uses a quantum-resistant ${leaf.publicKey.algorithmName} subject public key authenticated via a Merkle Tree Certificate (${leaf.signature.mtcProof?.mode ?? "MTC"} proof).`
				: `Leaf certificate is Post-Quantum Ready: uses a quantum-resistant ${leaf.publicKey.algorithmName} subject public key and ${leaf.signature.algorithmName} certificate signature.`,
		};
	}

	if (publicKeyPqc || signatureOrMtcPqc) {
		return {
			status: "partial",
			isPqcReady: false,
			publicKeyPqc,
			signatureOrMtcPqc,
			isMerkleTreeCert,
			algorithmSummary: leaf.publicKey.displaySummary,
			signatureSummary: formatSignatureSummary(leaf),
			hostnameMatchesSan,
			validityDaysTotal: leaf.validityDaysTotal,
			daysUntilExpiry: leaf.daysUntilExpiry,
			shortLivedAcmeReady,
			explanation: isMerkleTreeCert
				? `Transitional Merkle Tree Certificate: CA issuance uses an MTC inclusion proof (${leaf.signature.mtcProof?.mode ?? "MTC"}), but the leaf server key itself is still classical (${leaf.publicKey.displaySummary}) rather than ML-DSA.`
				: publicKeyPqc
					? `Partial PQC Leaf: server public key uses quantum-resistant ${leaf.publicKey.algorithmName}, but the issuing CA signed the certificate with classical ${leaf.signature.algorithmName}.`
					: `Partial PQC Leaf: certificate signature uses ${leaf.signature.algorithmName}, but the leaf public key is still classical (${leaf.publicKey.displaySummary}).`,
		};
	}

	return {
		status: "not-ready",
		isPqcReady: false,
		publicKeyPqc: false,
		signatureOrMtcPqc: false,
		isMerkleTreeCert: false,
		algorithmSummary: leaf.publicKey.displaySummary,
		signatureSummary: formatSignatureSummary(leaf),
		hostnameMatchesSan,
		validityDaysTotal: leaf.validityDaysTotal,
		daysUntilExpiry: leaf.daysUntilExpiry,
		shortLivedAcmeReady,
		explanation: `Leaf certificate uses classical cryptography (${leaf.publicKey.displaySummary}, signed with ${leaf.signature.algorithmName}). Note: Chrome does not accept traditional X.509 PQC certificates on the public web; public PQC leaf authentication will transition via Merkle Tree Certificates (MTCs) under the Chrome Quantum-resistant Root Program (Phase 2 in Q1 2027, Phase 3 in Q3 2027).`,
	};
}

function evaluateChainPqc(certs: ParsedCertificate[]): ChainPqcAssessment {
	const leaf = certs[0];
	const totalCertificates = certs.length;
	const pqcReadyCertificates = certs.filter((c) => c.certPqcStatus === "ready").length;
	const anyPartial = certs.some((c) => c.certPqcStatus === "partial");
	const aiaFetchedCount = certs.filter((c) => c.source === "aia-fetched").length;
	const top = certs[certs.length - 1];
	const hasCompleteRoot = leaf.signature.isMtcProof || top.role === "root" || top.isSelfSigned;

	const isAllPqcReady =
		totalCertificates > 0 && pqcReadyCertificates === totalCertificates && hasCompleteRoot;

	if (isAllPqcReady) {
		return {
			status: "ready",
			isAllPqcReady: true,
			totalCertificates,
			pqcReadyCertificates,
			hasCompleteRoot,
			aiaFetchedCount,
			explanation: leaf.signature.isMtcProof
				? "Entire authentication path is Post-Quantum Ready via Merkle Tree Certificate inclusion proof (no classical intermediate/root signature chain required)."
				: `All ${totalCertificates}/${totalCertificates} certificates in the chain (Leaf through Root Trust Anchor) use quantum-resistant keys and signatures.`,
		};
	}

	if (pqcReadyCertificates > 0 || anyPartial) {
		return {
			status: "partial",
			isAllPqcReady: false,
			totalCertificates,
			pqcReadyCertificates,
			hasCompleteRoot,
			aiaFetchedCount,
			explanation: `Mixed / transitional chain: ${pqcReadyCertificates} of ${totalCertificates} certificate(s) are fully PQC-ready. Full chain quantum resistance requires migrating every classical certificate or adopting Merkle Tree Certificates (MTCs).`,
		};
	}

	return {
		status: "not-ready",
		isAllPqcReady: false,
		totalCertificates,
		pqcReadyCertificates: 0,
		hasCompleteRoot,
		aiaFetchedCount,
		explanation: `0 of ${totalCertificates} certificates in the resolved chain use Post-Quantum Cryptography (${certs.map((c) => `${c.role}: ${c.publicKey.algorithmName}`).join(" -> ")}).`,
	};
}

function evaluateChromeP256Policy(
	certs: ParsedCertificate[],
	tls: TlsHandshakeTelemetry,
): ChromeP256PolicyAssessment {
	const leaf = certs[0];
	const leafUsesP256Key = leaf.publicKey.isP256;
	const supportsHybridMlKem = tls.isKeyExchangePqcReady && !tls.usesObsoleteDraftKyber;

	// Merkle Tree Certificates do not chain to traditional ECDSA X.509 CAs
	if (leaf.signature.isMtcProof) {
		return {
			effectiveDate: CHROME_P256_CA_DISTRUST_DATE,
			referenceUrl: CHROME_BLOG_URL,
			affected: false,
			verdict: "not-affected",
			currentCertLivesPastDeadline: false,
			impactedCaCertificates: [],
			leafUsesP256Key,
			caChainIsCnsa10Compliant: true,
			supportsHybridMlKem,
			headline: "Not Affected by Chrome March 15, 2027 ECDSA P-256 CA Distrust",
			explanation:
				"Site uses a Merkle Tree Certificate (MTC) rather than chaining to a classical ECDSA P-256 X.509 Certification Authority.",
			actionRequired: "None for the March 15, 2027 CA distrust policy.",
		};
	}

	// Self-signed single leaf certificate edge case
	if (certs.length === 1 && leaf.isSelfSigned) {
		const isSelfSignedCaP256 = leaf.isCa === true && leaf.publicKey.isP256;
		return {
			effectiveDate: CHROME_P256_CA_DISTRUST_DATE,
			referenceUrl: CHROME_BLOG_URL,
			affected: isSelfSignedCaP256,
			verdict: isSelfSignedCaP256 ? "affected" : "unknown",
			currentCertLivesPastDeadline:
				isSelfSignedCaP256 &&
				leaf.notAfter !== null &&
				Date.parse(leaf.notAfter) >= CHROME_P256_CA_DISTRUST_MS,
			impactedCaCertificates: isSelfSignedCaP256
				? [
						{
							index: 0,
							role: "root",
							source: leaf.source,
							commonName: leaf.commonName ?? leaf.subject,
							subject: leaf.subject,
							reason: "Self-signed CA certificate uses ECDSA P-256 (prime256v1).",
						},
					]
				: [],
			leafUsesP256Key,
			caChainIsCnsa10Compliant: leaf.publicKey.isCnsa10Compliant,
			supportsHybridMlKem,
			headline: isSelfSignedCaP256
				? "Affected: Self-Signed CA Key Uses ECDSA P-256"
				: "Self-Signed Certificate (Not Issued by a Public Chrome Root Store CA)",
			explanation:
				"Server presented a single self-signed certificate rather than a publicly trusted WebPKI CA chain. Self-signed certificates already trigger a browser trust warning in Chrome unless locally installed.",
			actionRequired:
				"Install a publicly trusted certificate issued by a non-P-256 CA (ideally CNSA 1.0 compliant such as ECDSA P-384 or RSA-3072+).",
		};
	}

	const caCerts = certs.slice(1);
	const impactedCaCertificates: ImpactedCaDetail[] = [];
	const flaggedIndices = new Set<number>();

	for (const ca of caCerts) {
		if (ca.publicKey.isP256) {
			flaggedIndices.add(ca.index);
			impactedCaCertificates.push({
				index: ca.index,
				role: ca.role,
				source: ca.source,
				commonName: ca.commonName ?? ca.subject,
				subject: ca.subject,
				reason:
					ca.source === "chrome-root-store"
						? `Omitted Root CA matched in Chrome Root Store (${ca.commonName ?? ca.subject}) uses an ECDSA P-256 (secp256r1) key.`
						: ca.source === "signature-inferred"
							? `Omitted issuing CA (${ca.commonName ?? ca.subject}) signed with a 256-bit ECDSA P-256 key.`
							: `${ca.role === "root" ? "Root" : "Intermediate"} CA (${ca.commonName ?? ca.subject}) uses an ECDSA P-256 (prime256v1 / secp256r1) key.`,
			});
		}
	}

	// Defense-in-depth against misordered wire chains: verify every non-self-signed certificate's
	// mathematical ECDSA signature bit-width so an omitted/misordered P-256 signing CA cannot hide!
	for (let i = 0; i < certs.length; i++) {
		const c = certs[i];
		if (c.isSelfSigned || c.role === "root") continue;
		if (c.signature.inferredIssuerEcdsaCurveBits === 256) {
			const parentCert = certs[i + 1];
			if (!parentCert || !flaggedIndices.has(parentCert.index)) {
				impactedCaCertificates.push({
					index: parentCert?.index ?? i + 1,
					role: parentCert?.role ?? "intermediate",
					source: "signature-inferred",
					commonName: c.issuerCommonName ?? c.issuer,
					subject: c.issuer,
					reason: `Certificate [${i}] (${c.commonName ?? c.subject}) carries a 256-bit ECDSA signature produced by P-256 CA "${c.issuerCommonName ?? c.issuer}".`,
				});
			}
		}
	}

	const top = certs[certs.length - 1];
	const chainComplete = top.role === "root" || top.isSelfSigned;

	// CNSA 1.0 check on CA hierarchy: CA public keys must be P-384+ or RSA-3072+ (or PQC)
	// and CA signatures on issued certs must use SHA-384+ (or PQC)
	const nonRootCerts = certs.filter((c) => !c.isSelfSigned && c.role !== "root");
	const caChainIsCnsa10Compliant =
		caCerts.length > 0 &&
		chainComplete &&
		caCerts.every((c) => c.publicKey.isCnsa10Compliant) &&
		nonRootCerts.every((c) => c.signature.isCnsa10Compliant);

	if (impactedCaCertificates.length > 0) {
		const currentCertLivesPastDeadline =
			leaf.notAfter !== null && Date.parse(leaf.notAfter) >= CHROME_P256_CA_DISTRUST_MS;
		const caNames = impactedCaCertificates.map((c) => c.commonName).join(", ");

		return {
			effectiveDate: CHROME_P256_CA_DISTRUST_DATE,
			referenceUrl: CHROME_BLOG_URL,
			affected: true,
			verdict: "affected",
			currentCertLivesPastDeadline,
			impactedCaCertificates,
			leafUsesP256Key,
			caChainIsCnsa10Compliant: false,
			supportsHybridMlKem,
			headline: currentCertLivesPastDeadline
				? `AFFECTED — Currently Deployed Certificate Will Break in Chrome on March 15, 2027`
				: `AFFECTED CA HIERARCHY — Chains to ECDSA P-256 CA (${caNames})`,
			explanation: currentCertLivesPastDeadline
				? `Starting March 15, 2027, Chrome stops trusting CA keys using ECDSA P-256 (secp256r1) and displays a full-page security interstitial. This chain depends on ECDSA P-256 CA(s): ${caNames}, AND the currently installed leaf certificate expires on ${leaf.notAfter?.slice(0, 10)} (on or after March 15, 2027).`
				: `Starting March 15, 2027, Chrome stops trusting CA keys using ECDSA P-256 (secp256r1). Your active chain currently uses ECDSA P-256 CA(s): ${caNames}. While this specific leaf certificate expires on ${leaf.notAfter?.slice(0, 10) ?? "an earlier date"} (before March 15, 2027), any renewal issued from this same P-256 CA hierarchy will trigger a full-page Chrome error interstitial on and after March 15, 2027.`,
			actionRequired: currentCertLivesPastDeadline
				? `Replace this certificate before March 15, 2027 with one chaining to a non-P-256 CA (ideally CNSA 1.0 compliant: ECDSA P-384 or RSA-3072+/4096 with SHA-384).`
				: `Verify with your CA, ACME client, or CDN/hosting provider that automated renewals switch away from ${caNames} to a non-P-256 CA hierarchy (ideally ECDSA P-384 or RSA-3072+) prior to March 15, 2027.`,
		};
	}

	if (!chainComplete) {
		return {
			effectiveDate: CHROME_P256_CA_DISTRUST_DATE,
			referenceUrl: CHROME_BLOG_URL,
			affected: false,
			verdict: "unknown",
			currentCertLivesPastDeadline: false,
			impactedCaCertificates: [],
			leafUsesP256Key,
			caChainIsCnsa10Compliant: false,
			supportsHybridMlKem,
			headline: "Incomplete Certificate Chain — Root CA Could Not Be Verified",
			explanation:
				"None of the certificates sent by the server use an ECDSA P-256 CA key, but the server omitted an intermediate/root CA that could not be fetched via AIA or matched in Chrome's Root Store.",
			actionRequired:
				"Configure the TLS server to send the complete intermediate certificate chain and verify the root CA does not use ECDSA P-256.",
		};
	}

	const advisoryNotes: string[] = [];
	if (leafUsesP256Key) {
		advisoryNotes.push(
			"Note: Your leaf (server) key uses ECDSA P-256 — this will NOT trigger Chrome's March 15, 2027 interstitial (which targets CA keys only), though Chrome strongly encourages migrating server keys off P-256 as well.",
		);
	}
	if (!caChainIsCnsa10Compliant) {
		advisoryNotes.push(
			"Note: While safe from P-256 CA distrust, the CA chain uses 2048-bit RSA or SHA-256 rather than Chrome's recommended CNSA 1.0 baseline (ECDSA P-384 or RSA-3072+ with SHA-384).",
		);
	}

	return {
		effectiveDate: CHROME_P256_CA_DISTRUST_DATE,
		referenceUrl: CHROME_BLOG_URL,
		affected: false,
		verdict: "not-affected",
		currentCertLivesPastDeadline: false,
		impactedCaCertificates: [],
		leafUsesP256Key,
		caChainIsCnsa10Compliant,
		supportsHybridMlKem,
		headline: "Not Affected by Chrome March 15, 2027 ECDSA P-256 CA Distrust",
		explanation: [
			`All Intermediate and Root CA keys in this chain (${caCerts.map((c) => `${c.commonName ?? c.role}: ${c.publicKey.displaySummary}`).join(" -> ")}) have been verified and none use ECDSA P-256 (secp256r1).`,
			...advisoryNotes,
		].join(" "),
		actionRequired: leafUsesP256Key
			? "No urgent action needed for March 15, 2027 trust; consider rotating your server's own leaf key from ECDSA P-256 to ECDSA P-384 on a routine renewal."
			: "None required for Chrome's March 15, 2027 P-256 CA policy.",
	};
}

function evaluateOverallTier(
	leafPqc: LeafPqcAssessment,
	chainPqc: ChainPqcAssessment,
	chromePolicy: ChromeP256PolicyAssessment,
	tls: TlsHandshakeTelemetry,
): { overallTier: OverallReadinessTier; overallLabel: string; overallSummary: string } {
	if (tls.protocolVersion !== "TLS 1.3") {
		return {
			overallTier: "tier-0-legacy-tls",
			overallLabel: "Not PQC Ready — Legacy TLS (Requires TLS 1.3)",
			overallSummary: `Server negotiated ${tls.protocolVersion}. Post-quantum key exchange (X25519MLKEM768) and post-quantum authentication (ML-DSA / MTCs) require TLS 1.3.`,
		};
	}

	const stdPqKex = tls.isKeyExchangePqcReady && !tls.usesObsoleteDraftKyber;
	if (stdPqKex && leafPqc.isPqcReady && chainPqc.isAllPqcReady) {
		return {
			overallTier: "tier-3-full-pqc",
			overallLabel: "Full End-to-End Post-Quantum Ready (Key Exchange + Authentication)",
			overallSummary: `Server negotiates TLS 1.3 with post-quantum key agreement (${tls.keyExchangeGroupName}) AND authenticates with a full post-quantum certificate path.`,
		};
	}

	if (stdPqKex) {
		const p256Caveat = chromePolicy.affected
			? " However, its certificate chain uses an ECDSA P-256 CA that must be rotated before Chrome's March 15, 2027 distrust deadline."
			: "";
		return {
			overallTier: "tier-2-kex-pqc-only",
			overallLabel: "PQC Key Exchange Ready (Protected Against Harvest-Now-Decrypt-Later)",
			overallSummary: `Encrypted traffic is protected today via TLS 1.3 ${tls.keyExchangeGroupName} hybrid post-quantum key agreement, while certificate authentication remains classical pending 2027 Merkle Tree Certificate (MTC) WebPKI availability.${p256Caveat}`,
		};
	}

	return {
		overallTier: "tier-1-classical-tls13",
		overallLabel: "Classical TLS 1.3 Only — Vulnerable to Harvest-Now-Decrypt-Later",
		overallSummary: tls.usesObsoleteDraftKyber
			? `Server supports TLS 1.3 but only offers obsolete pre-standard Kyber (${tls.keyExchangeGroupName}), which modern browsers dropped in favor of RFC 10024 X25519MLKEM768.`
			: `Server supports TLS 1.3 (${tls.keyExchangeGroupName ?? "classical ECDHE"}), but has not enabled hybrid ML-KEM key agreement (X25519MLKEM768) or post-quantum certificates.`,
	};
}

function buildRecommendations(ctx: {
	leaf: ParsedCertificate;
	leafPqc: LeafPqcAssessment;
	chainPqc: ChainPqcAssessment;
	chromeP256Policy: ChromeP256PolicyAssessment;
	tls: TlsHandshakeTelemetry;
	dns: DnsSecurityTelemetry;
}): RecommendationItem[] {
	const items: RecommendationItem[] = [];

	if (ctx.leaf.isExpired || ctx.leaf.isNotYetValid) {
		items.push({
			priority: "critical",
			title: ctx.leaf.isExpired ? "Leaf Certificate Has Expired" : "Leaf Certificate Is Not Yet Valid",
			detail: `Leaf validity window is ${ctx.leaf.notBefore ?? "?"} to ${ctx.leaf.notAfter ?? "?"}. Renew and deploy a valid certificate immediately.`,
		});
	}

	if (!ctx.leafPqc.hostnameMatchesSan) {
		items.push({
			priority: "critical",
			title: "Hostname Does Not Match Leaf Certificate SAN",
			detail:
				"The certificate presented by the server does not include a matching Subject Alternative Name (SAN), which causes browser TLS verification failure and indicates a default/fallback vhost certificate may have been inspected.",
		});
	}

	if (ctx.chromeP256Policy.affected) {
		items.push({
			priority: ctx.chromeP256Policy.currentCertLivesPastDeadline ? "critical" : "high",
			title: "Migrate Off ECDSA P-256 CA Chain Before March 15, 2027",
			detail: ctx.chromeP256Policy.actionRequired,
		});
	}

	if (ctx.tls.pqClientHelloIntoleranceDetected) {
		items.push({
			priority: "critical",
			title: "Fix Post-Quantum ClientHello Middlebox / TLS Stack Intolerance",
			detail:
				"The server failed or timed out when sent a ~1.5 KB TLS 1.3 ClientHello containing an X25519MLKEM768 key share, succeeding only on a small classical ClientHello. Upgrade load balancers, firewalls/IDS, or TLS termination software that drop multi-packet TLS ClientHellos (see tldr.fail).",
		});
	}

	if (ctx.tls.protocolVersion !== "TLS 1.3") {
		items.push({
			priority: "critical",
			title: "Enable TLS 1.3 Immediately",
			detail: `Server negotiated ${ctx.tls.protocolVersion}. Upgrade your TLS terminator (OpenSSL 3.5+, BoringSSL, AWS-LC, Go 1.24+, Rustls, or Cloudflare proxy) to enable TLS 1.3 and X25519MLKEM768.`,
		});
	} else if (!ctx.tls.isKeyExchangePqcReady || ctx.tls.usesObsoleteDraftKyber) {
		items.push({
			priority: "high",
			title: ctx.tls.usesObsoleteDraftKyber
				? "Upgrade From Obsolete Draft Kyber to RFC 10024 X25519MLKEM768"
				: "Enable Hybrid Post-Quantum Key Agreement (X25519MLKEM768)",
			detail:
				"Protect transit traffic today against Harvest-Now, Decrypt-Later quantum recording by enabling X25519MLKEM768 (0x11ec) in your TLS stack (default in OpenSSL 3.5+, Go 1.24+, Rustls 0.23.27+, Caddy 2.10+, and Cloudflare Edge).",
		});
	}

	if (ctx.chromeP256Policy.leafUsesP256Key) {
		items.push({
			priority: "medium",
			title: "Migrate Server Leaf Key Off ECDSA P-256",
			detail:
				"Chrome's December 3, 2026 security guidance strongly encourages website operators to migrate their own server keys away from ECDSA P-256 (e.g., generate leaf CSRs with ECDSA P-384 / secp384r1) ahead of full PQC authentication.",
		});
	} else if (!ctx.chromeP256Policy.caChainIsCnsa10Compliant && !ctx.chromeP256Policy.affected) {
		items.push({
			priority: "info",
			title: "Consider Upgrading CA Chain to CNSA 1.0 (ECDSA P-384 or RSA-3072+ with SHA-384)",
			detail:
				"Your chain is safe from Chrome's P-256 CA distrust, but uses RSA-2048 or SHA-256 signatures. Chrome recommends selecting a CNSA 1.0 compliant CA hierarchy during interim classical renewals.",
		});
	}

	if (ctx.leaf.validityDaysTotal !== null && ctx.leaf.validityDaysTotal > 47) {
		items.push({
			priority: ctx.leaf.validityDaysTotal > 90 ? "medium" : "info",
			title: "Prepare ACME Automation for Short-Lived Certificates & 2027 MTCs",
			detail: `Current leaf validity is ${Math.round(ctx.leaf.validityDaysTotal)} days. CA/Browser Forum Ballot SC-081 reduces max lifetimes toward 47 days, and Chrome Quantum-resistant Root Program (CQRP) Merkle Tree Certificates enforce 7-day or 47-day lifetimes via automated ACME + ARI (RFC 9773).`,
		});
	}

	if (!ctx.chainPqc.isAllPqcReady) {
		items.push({
			priority: "info",
			title: "Track 2027 Chrome Quantum-Resistant Root Program (CQRP) MTC Rollout",
			detail:
				"Public WebPKI post-quantum certificates are transitioning via IETF PLANTS Merkle Tree Certificates (MTCs) — Phase 2 public bootstrapping in Q1 2027 and Phase 3 CQRS onboarding & downgrade protection in Q3 2027 (towards Google's 2029 full PQC deadline).",
		});
	}

	return items;
}

function formatSignatureSummary(cert: ParsedCertificate): string {
	if (cert.signature.isMtcProof && cert.signature.mtcProof) {
		const p = cert.signature.mtcProof;
		return `${cert.signature.algorithmName} [${p.mode}, ${p.inclusionProofHashes} Merkle hashes, ${p.cosigners.length} inline cosigner(s)]`;
	}
	return cert.signature.algorithmName;
}
