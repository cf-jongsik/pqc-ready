export type CryptoQuantumCategory = "pqc" | "hybrid-pqc" | "classical" | "unknown";

export type CertificateRole = "leaf" | "intermediate" | "root";

export type CertificateSource =
	| "tls-handshake"
	| "aia-fetched"
	| "ct-log"
	| "chrome-root-store"
	| "signature-inferred";

export type InspectionMode =
	| "direct-tls"
	| "container-tls-relay"
	| "cloudflare-edge-ct-fallback";

export type ReadinessStatus = "ready" | "partial" | "not-ready" | "unknown";

export type OverallReadinessTier =
	| "tier-3-full-pqc"
	| "tier-2-kex-pqc-only"
	| "tier-1-classical-tls13"
	| "tier-0-legacy-tls";

export interface MtcCosignerInfo {
	cosignerId: string;
	operatorName: string | null;
	role: "issuer" | "mirror" | "unknown";
	signatureBytes: number;
}

export interface MtcProofInfo {
	mode: "standalone" | "landmark-relative";
	subtreeStart: string;
	subtreeEnd: string;
	inclusionProofHashes: number;
	cosigners: MtcCosignerInfo[];
	isExperimentalBootstrap: boolean;
}

export interface PublicKeyDetails {
	algorithmOid: string;
	algorithmName: string;
	family: "ECDSA" | "RSA" | "EdDSA" | "ML-DSA" | "SLH-DSA" | "FN-DSA" | "Composite-PQC" | "Unknown";
	curveOid: string | null;
	curveName: string | null;
	bitLength: number | null;
	rawKeyBytes: number;
	classicalSecurityBits: number | null;
	quantumSecurityCategory: number | null; // NIST PQC Category 1-5 (0 if broken by Shor's algorithm)
	quantumCategory: CryptoQuantumCategory;
	isP256: boolean;
	isCnsa10Compliant: boolean;
	displaySummary: string;
}

export interface SignatureDetails {
	algorithmOid: string;
	algorithmName: string;
	hashAlgorithm: string | null;
	quantumCategory: CryptoQuantumCategory;
	isMtcProof: boolean;
	mtcProof: MtcProofInfo | null;
	inferredIssuerEcdsaCurveBits: 256 | 384 | 521 | null;
	isCnsa10Compliant: boolean;
}

export interface ParsedCertificate {
	index: number;
	role: CertificateRole;
	source: CertificateSource;
	subject: string;
	issuer: string;
	commonName: string | null;
	issuerCommonName: string | null;
	serialNumberHex: string | null;
	notBefore: string | null;
	notAfter: string | null;
	validityDaysTotal: number | null;
	daysUntilExpiry: number | null;
	isExpired: boolean;
	isNotYetValid: boolean;
	isSelfSigned: boolean;
	isCa: boolean | null;
	subjectKeyIdentifier: string | null;
	authorityKeyIdentifier: string | null;
	sanDnsNames: string[];
	sanIpAddresses: string[];
	aiaCaIssuersUrls: string[];
	sctCount: number;
	sha256Fingerprint: string | null;
	publicKey: PublicKeyDetails;
	signature: SignatureDetails;
	certPqcStatus: ReadinessStatus;
	certPqcSummary: string;
}

/** Backward-compatible compact certificate entry kept on top-level `certs`. */
export interface LegacyCertInfo {
	issuer: string;
	subject: string;
	publicKey: string;
	oidName: string;
}

export interface LeafPqcAssessment {
	status: ReadinessStatus;
	isPqcReady: boolean;
	publicKeyPqc: boolean;
	signatureOrMtcPqc: boolean;
	isMerkleTreeCert: boolean;
	algorithmSummary: string;
	signatureSummary: string;
	hostnameMatchesSan: boolean;
	validityDaysTotal: number | null;
	daysUntilExpiry: number | null;
	shortLivedAcmeReady: boolean;
	explanation: string;
}

export interface ChainPqcAssessment {
	status: ReadinessStatus;
	isAllPqcReady: boolean;
	totalCertificates: number;
	pqcReadyCertificates: number;
	hasCompleteRoot: boolean;
	aiaFetchedCount: number;
	explanation: string;
}

export interface ImpactedCaDetail {
	index: number;
	role: CertificateRole;
	source: CertificateSource;
	commonName: string;
	subject: string;
	reason: string;
}

export interface ChromeP256PolicyAssessment {
	/** Effective date of Chrome's ECDSA P-256 CA distrust policy */
	effectiveDate: "2027-03-15";
	referenceUrl: "https://blog.google/security/keeping-https-connections-safe-in-chrome/";
	/** True when any Intermediate or Root CA key in the chain uses ECDSA P-256 (secp256r1) */
	affected: boolean;
	verdict: "affected" | "not-affected" | "unknown";
	/** True if affected AND current leaf notAfter >= 2027-03-15T00:00:00Z */
	currentCertLivesPastDeadline: boolean;
	impactedCaCertificates: ImpactedCaDetail[];
	/** Secondary advisories from the same Dec 3, 2026 Chrome Security post */
	leafUsesP256Key: boolean;
	caChainIsCnsa10Compliant: boolean;
	supportsHybridMlKem: boolean;
	headline: string;
	explanation: string;
	actionRequired: string;
}

export interface TlsHandshakeTelemetry {
	inspectedLiveSocket: boolean;
	protocolVersion: "TLS 1.3" | "TLS 1.2" | "TLS 1.1" | "TLS 1.0" | "Unknown";
	protocolVersionCode: number | null;
	cipherSuiteCode: number | null;
	cipherSuiteName: string | null;
	cipherIs256BitGroverResistant: boolean;
	keyExchangeGroupCode: number | null;
	keyExchangeGroupName: string | null;
	keyExchangeQuantumCategory: CryptoQuantumCategory;
	isKeyExchangePqcReady: boolean;
	usesObsoleteDraftKyber: boolean;
	helloRetryRequestUsed: boolean;
	pqClientHelloIntoleranceDetected: boolean;
	handshakeSignatureSchemeCode: number | null;
	handshakeSignatureSchemeName: string | null;
	handshakeSignatureIsPqc: boolean;
	alpnProtocol: string | null;
	ocspStapled: boolean;
	sctExtensionPresent: boolean;
	serverAdvertisedTrustAnchorIds: string[];
	supportsTlsTrustAnchors: boolean;
}

export interface DnsSecurityTelemetry {
	resolvedIpv4: string[];
	resolvedIpv6: string[];
	isCloudflareEdge: boolean;
	httpsRecordPresent: boolean;
	advertisesHttp3: boolean;
	advertisesEch: boolean;
}

export interface RecommendationItem {
	priority: "critical" | "high" | "medium" | "info";
	title: string;
	detail: string;
}

export interface CheckResponse {
	hostname: string;
	port: number;
	inspectedAt: string;
	durationMs: number;
	cached: boolean;
	inspectionMode: InspectionMode;
	inspectionNote: string | null;

	// Overall PQC Readiness Tier
	overallTier: OverallReadinessTier;
	overallLabel: string;
	overallSummary: string;

	// Requirement 1: Leaf Certificate PQC Readiness
	leafPqc: LeafPqcAssessment;

	// Requirement 2: Full Certificate Chain PQC Readiness
	chainPqc: ChainPqcAssessment;

	// Requirement 3: Chrome March 15, 2027 P-256 CA Distrust Impact
	chromeP256Policy: ChromeP256PolicyAssessment;

	// Requirement 4: Additional TLS 1.3 Key Exchange, Protocol & DNS Signals
	tls: TlsHandshakeTelemetry;
	dns: DnsSecurityTelemetry;
	certificates: ParsedCertificate[];
	recommendations: RecommendationItem[];

	// Backward-compatible fields preserved from original API
	p256CaWarning: boolean;
	output: string;
	certs: LegacyCertInfo[];
}
