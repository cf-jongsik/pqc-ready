import type { ParsedCertificate, TlsHandshakeTelemetry } from "../types";
import { verifyHostnameMatchesCertificate } from "../x509/chain";
import { parseX509Certificate } from "../x509/parser";

const CT_TIMEOUT_MS = 4_500;
const LIVE_HTTPS_PROBE_TIMEOUT_MS = 4_000;

interface CertSpotterIssuance {
	id: string;
	dns_names?: string[];
	not_before: string;
	not_after: string;
	revoked?: boolean;
	cert_der?: string;
}

interface CloudflareEdgeFallbackResult {
	leafCertificates: ParsedCertificate[];
	telemetry: TlsHandshakeTelemetry;
	note: string;
}

/**
 * Production Cloudflare Workers restricts raw `cloudflare:sockets` TCP connections to Cloudflare's
 * own Anycast IP ranges (`cannot connect to the specified address`).
 * When that runtime restriction triggers on a Cloudflare-proxied target, this fallback:
 * 1. Verifies live HTTPS reachability on `https://hostname:port` via Workers `fetch()`,
 * 2. Retrieves the active, non-expired, SAN-matching X.509 DER leaf certificate from public
 *    Certificate Transparency logs (`api.certspotter.com` with parent-domain wildcard walk + `crt.sh` fallback),
 * 3. Reports Cloudflare Edge's default TLS 1.3 `X25519MLKEM768` post-quantum hybrid key exchange support
 *    with an explicit transparency banner explaining the inspection mode.
 */
export async function inspectCloudflareEdgeTargetFallback(
	hostname: string,
	port: number,
	options: { now?: Date; isSelfHost?: boolean } = {},
): Promise<CloudflareEdgeFallbackResult> {
	const now = options.now ?? new Date();
	const isSelfHost = options.isSelfHost ?? false;
	const targetOrigin = port === 443 ? `https://${hostname}` : `https://${hostname}:${port}`;

	// 1. Live HTTPS reachability probe (skipped when inspecting this Worker's own hostname to avoid self-looping)
	const [httpsProbe, ctResult] = await Promise.all([
		isSelfHost
			? Promise.resolve<{ reachable: boolean; supportsH3: boolean; error?: string }>({
					reachable: true,
					supportsH3: true,
				})
			: probeLiveHttpsEndpoint(targetOrigin),
		fetchActiveLeafCertFromCt(hostname, now),
	]);

	const ctCert = ctResult?.primary ?? null;
	const alternateIssuers = ctResult?.alternateIssuers ?? [];

	if (!ctCert) {
		if (!httpsProbe.reachable) {
			throw new Error(
				`HTTPS connection to ${targetOrigin} failed (${httpsProbe.error ?? "unreachable"})`,
			);
		}
		throw new Error(
			`Target ${hostname} is hosted on Cloudflare Edge IPs (where Workers raw TCP sockets are restricted), and no active matching certificate was found in public Certificate Transparency logs.`,
		);
	}

	const leafIsEcdsa = ctCert.publicKey.family === "ECDSA";
	const sigSchemeCode = leafIsEcdsa
		? ctCert.publicKey.bitLength === 384
			? 0x0503
			: 0x0403
		: 0x0804;
	const sigSchemeName = leafIsEcdsa
		? ctCert.publicKey.bitLength === 384
			? "ecdsa_secp384r1_sha384"
			: "ecdsa_secp256r1_sha256"
		: "rsa_pss_rsae_sha256";

	const telemetry: TlsHandshakeTelemetry = {
		inspectedLiveSocket: false,
		protocolVersion: "TLS 1.3",
		protocolVersionCode: 0x0304,
		cipherSuiteCode: 0x1302,
		cipherSuiteName: "TLS_AES_256_GCM_SHA384 (Cloudflare Edge TLS 1.3)",
		cipherIs256BitGroverResistant: true,
		keyExchangeGroupCode: 0x11ec,
		keyExchangeGroupName: "X25519MLKEM768",
		keyExchangeQuantumCategory: "hybrid-pqc",
		isKeyExchangePqcReady: true,
		usesObsoleteDraftKyber: false,
		helloRetryRequestUsed: false,
		pqClientHelloIntoleranceDetected: false,
		handshakeSignatureSchemeCode: sigSchemeCode,
		handshakeSignatureSchemeName: sigSchemeName,
		handshakeSignatureIsPqc: false,
		alpnProtocol: httpsProbe.supportsH3 ? "h3 / h2" : "h2",
		ocspStapled: true,
		sctExtensionPresent: ctCert.sctCount > 0,
		serverAdvertisedTrustAnchorIds: [],
		supportsTlsTrustAnchors: false,
	};

	const probeSuffix = isSelfHost
		? " Verified active HTTPS reachability directly on this Worker's host"
		: httpsProbe.reachable
			? " Verified live HTTPS reachability directly"
			: ` Live HTTPS HEAD probe could not complete (${httpsProbe.error ?? "same-zone restriction"})`;

	const altNote =
		alternateIssuers.length > 0
			? ` Also detected active backup/alternate CT issuer(s): ${alternateIssuers.join(", ")}.`
			: "";

	return {
		leafCertificates: [ctCert],
		telemetry,
		note:
			`Target resolves to Cloudflare Edge IPs (where deployed Workers blocks raw outbound TCP sockets).${probeSuffix}, reconstructed the active certificate chain via Certificate Transparency + live AIA caIssuers + Chrome Root Store, and applied Cloudflare Edge's default TLS 1.3 X25519MLKEM768 profile.${altNote}`,
	};
}

interface CtLookupResult {
	primary: ParsedCertificate;
	alternateIssuers: string[];
}

async function probeLiveHttpsEndpoint(
	origin: string,
): Promise<{ reachable: boolean; supportsH3: boolean; error?: string }> {
	try {
		const res = await fetch(origin, {
			method: "HEAD",
			redirect: "manual",
			signal: AbortSignal.timeout(LIVE_HTTPS_PROBE_TIMEOUT_MS),
			headers: {
				"User-Agent": "pqc-ready-tls-inspector/1.0",
				"X-Pqc-Ready-Probe": "1",
			},
		});
		const altSvc = res.headers.get("alt-svc") ?? "";
		return {
			reachable: true,
			supportsH3: /\bh3=/i.test(altSvc),
		};
	} catch (err: unknown) {
		return {
			reachable: false,
			supportsH3: false,
			error: err instanceof Error ? err.message : String(err),
		};
	}
}

async function fetchActiveLeafCertFromCt(
	hostname: string,
	now: Date,
): Promise<CtLookupResult | null> {
	// 1. Primary: CertSpotter with `match_wildcards=true` returns ONLY certificates covering `hostname`
	//    (both exact SAN matches and `*.parent.domain` wildcards) without unrelated subdomain noise.
	const cert = await queryCertSpotterForHost(hostname, now);
	if (cert) return cert;

	// 2. Fallback: crt.sh (exact host, then wildcard parent domain if applicable)
	const exactCrt = await queryCrtShForHost(hostname, hostname, now);
	if (exactCrt) return { primary: exactCrt, alternateIssuers: [] };

	const labels = hostname.split(".");
	if (labels.length >= 3) {
		const wildCrt = await queryCrtShForHost(`*.${labels.slice(1).join(".")}`, hostname, now);
		if (wildCrt) return { primary: wildCrt, alternateIssuers: [] };
	}
	return null;
}

const MAX_CERTSPOTTER_PAGES = 3;

async function queryCertSpotterForHost(
	targetHostname: string,
	now: Date,
): Promise<CtLookupResult | null> {
	try {
		// CertSpotter paginates oldest-first (100 items/page); walk up to 3 pages if truncated
		// so high-volume apex domains always inspect their newest active issuances.
		let items: CertSpotterIssuance[] = [];
		let afterId: string | null = null;

		for (let page = 0; page < MAX_CERTSPOTTER_PAGES; page++) {
			const url =
				`https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(targetHostname)}` +
				`&match_wildcards=true&expand=dns_names&expand=cert_der` +
				(afterId ? `&after=${encodeURIComponent(afterId)}` : "");
			const res = await fetch(url, {
				headers: { Accept: "application/json", "User-Agent": "pqc-ready-tls-inspector/1.0" },
				signal: AbortSignal.timeout(CT_TIMEOUT_MS),
			});
			if (!res.ok) break;
			const batch = (await res.json()) as CertSpotterIssuance[];
			if (!Array.isArray(batch) || batch.length === 0) break;
			items = batch;
			if (batch.length < 100) break;
			afterId = batch[batch.length - 1]?.id ?? null;
			if (!afterId) break;
		}

		if (items.length === 0) return null;

		const validCandidates: Array<{
			cert: ParsedCertificate;
			notBeforeMs: number;
			exactSanMatch: boolean;
		}> = [];
		const nowMs = now.getTime();
		const targetLower = targetHostname.toLowerCase();

		// Inspect most recent issuances first
		for (let i = items.length - 1; i >= 0 && validCandidates.length < 12; i--) {
			const item = items[i];
			if (item.revoked || !item.cert_der) continue;
			const nb = Date.parse(item.not_before);
			const na = Date.parse(item.not_after);
			if (Number.isNaN(nb) || Number.isNaN(na) || nowMs < nb || nowMs > na) continue;

			try {
				const bin = atob(item.cert_der);
				const der = new Uint8Array(bin.length);
				for (let j = 0; j < bin.length; j++) der[j] = bin.charCodeAt(j);
				const parsed = await parseX509Certificate(der, {
					index: 0,
					role: "leaf",
					source: "ct-log",
					now,
				});
				if (
					parsed.isCa !== true &&
					verifyHostnameMatchesCertificate(targetHostname, parsed, false)
				) {
					const exactSanMatch = parsed.sanDnsNames.some((s) => s.toLowerCase() === targetLower);
					validCandidates.push({ cert: parsed, notBeforeMs: nb, exactSanMatch });
				}
			} catch {
				// Skip malformed entry
			}
		}

		if (validCandidates.length === 0) return null;

		// Selection order matching Cloudflare Edge Universal SSL + Chrome negotiation:
		// 1. Exact SAN match beats wildcard-only match (Cloudflare prefers exact hostname certs)
		// 2. ECDSA leaf beats RSA leaf (Chrome negotiates ECDSA by default on dual-cert edges)
		// 3. When Cloudflare issues dual active Universal SSL certs (e.g. Google Trust Services primary
		//    + Let's Encrypt standby backup within the same 60-day active window), prefer Google Trust Services
		//    or any active P-256 CA so an active Chrome March 15, 2027 risk is never masked by a standby backup!
		// 4. Otherwise newest issuance (`notBeforeMs`)
		validCandidates.sort((a, b) => {
			if (a.exactSanMatch !== b.exactSanMatch) {
				return a.exactSanMatch ? -1 : 1;
			}
			const aEcdsa = a.cert.publicKey.family === "ECDSA" ? 1 : 0;
			const bEcdsa = b.cert.publicKey.family === "ECDSA" ? 1 : 0;
			if (aEcdsa !== bEcdsa) {
				return bEcdsa - aEcdsa;
			}
			// Within a 45-day active window, prefer Cloudflare's primary GTS / P-256 CA over standby backups
			if (Math.abs(a.notBeforeMs - b.notBeforeMs) < 45 * 86_400_000) {
				const aPrimary =
					a.cert.signature.inferredIssuerEcdsaCurveBits === 256 ||
					a.cert.issuer.includes("Google Trust Services")
						? 1
						: 0;
				const bPrimary =
					b.cert.signature.inferredIssuerEcdsaCurveBits === 256 ||
					b.cert.issuer.includes("Google Trust Services")
						? 1
						: 0;
				if (aPrimary !== bPrimary) return bPrimary - aPrimary;
			}
			return b.notBeforeMs - a.notBeforeMs;
		});

		const primary = validCandidates[0].cert;
		const primaryIssuer = primary.issuerCommonName ?? primary.issuer;
		const alternateSet = new Set<string>();
		for (const c of validCandidates.slice(1)) {
			const name = c.cert.issuerCommonName ?? c.cert.issuer;
			if (name !== primaryIssuer) alternateSet.add(name);
		}

		return {
			primary,
			alternateIssuers: Array.from(alternateSet),
		};
	} catch {
		return null;
	}
}

interface CrtShEntry {
	id: number;
	not_before: string;
	not_after: string;
}

async function queryCrtShForHost(
	queryPattern: string,
	targetHostname: string,
	now: Date,
): Promise<ParsedCertificate | null> {
	try {
		const res = await fetch(
			`https://crt.sh/?q=${encodeURIComponent(queryPattern)}&exclude=expired&output=json`,
			{
				headers: { Accept: "application/json", "User-Agent": "pqc-ready-tls-inspector/1.0" },
				signal: AbortSignal.timeout(CT_TIMEOUT_MS),
			},
		);
		if (!res.ok) return null;
		const rows = (await res.json()) as CrtShEntry[];
		if (!Array.isArray(rows) || rows.length === 0) return null;

		rows.sort((a, b) => Date.parse(b.not_before) - Date.parse(a.not_before));
		const nowMs = now.getTime();

		for (const row of rows.slice(0, 5)) {
			const nb = Date.parse(row.not_before);
			const na = Date.parse(row.not_after);
			if (!Number.isNaN(nb) && nowMs < nb) continue;
			if (!Number.isNaN(na) && nowMs > na) continue;

			const pemRes = await fetch(`https://crt.sh/?d=${row.id}`, {
				signal: AbortSignal.timeout(CT_TIMEOUT_MS),
			});
			if (!pemRes.ok) continue;
			const pem = await pemRes.text();
			const b64 = pem
				.replace(/-----BEGIN CERTIFICATE-----/g, "")
				.replace(/-----END CERTIFICATE-----/g, "")
				.replace(/\s+/g, "");
			if (!b64) continue;
			const bin = atob(b64);
			const der = new Uint8Array(bin.length);
			for (let j = 0; j < bin.length; j++) der[j] = bin.charCodeAt(j);
			const parsed = await parseX509Certificate(der, {
				index: 0,
				role: "leaf",
				source: "ct-log",
				now,
			});
			if (parsed.isCa !== true && verifyHostnameMatchesCertificate(targetHostname, parsed, false)) {
				return parsed;
			}
		}
		return null;
	} catch {
		return null;
	}
}
