import { buildPqcReadinessReport } from "./analyzer/pqc-report";
import { TlsRelayContainer } from "./container/tls-relay";
import {
	InputValidationError,
	normalizeTargetInput,
	resolveAndValidateTargetDns,
} from "./security/validation";
import { inspectCloudflareEdgeTargetFallback } from "./tls/cf-edge-fallback";
import { CloudflareSocketRestrictedError, inspectLiveTlsServer } from "./tls/handshake";
import type { CheckResponse, InspectionMode, ParsedCertificate, TlsHandshakeTelemetry } from "./types";
import { renderHtmlPage } from "./ui/page";
import { buildCompleteCertificateChain } from "./x509/chain";

export { TlsRelayContainer };

const REPORT_CACHE_TTL_SECONDS = 60;
const RELAY_SINGLETON_NAME = "tls-relay-v1";

const BASE_SECURITY_HEADERS: Readonly<Record<string, string>> = {
	"X-Content-Type-Options": "nosniff",
	"X-Frame-Options": "DENY",
	"Referrer-Policy": "no-referrer",
	"Permissions-Policy": "geolocation=(), microphone=(), camera=()",
};

export default {
	async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
		const url = new URL(request.url);

		if (request.method !== "GET" && request.method !== "HEAD") {
			return jsonResponse({ error: "Method Not Allowed. Use GET." }, 405);
		}

		if (url.pathname === "/api/health") {
			return jsonResponse({ ok: true });
		}

		if (url.pathname === "/api/check") {
			return handleApiCheck(url, env, ctx);
		}

		if (url.pathname === "/" || url.pathname === "/index.html") {
			if (request.method === "HEAD") {
				return new Response(null, { status: 204, headers: BASE_SECURITY_HEADERS });
			}
			const nonceBytes = crypto.getRandomValues(new Uint8Array(16));
			const cspNonce = btoa(String.fromCharCode(...nonceBytes));
			return new Response(renderHtmlPage(cspNonce), {
				status: 200,
				headers: {
					...BASE_SECURITY_HEADERS,
					"Content-Type": "text/html; charset=utf-8",
					"Content-Security-Policy": `default-src 'none'; script-src 'nonce-${cspNonce}'; style-src 'nonce-${cspNonce}'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`,
				},
			});
		}

		return jsonResponse({ error: "Not Found" }, 404);
	},
} satisfies ExportedHandler<Env>;

async function handleApiCheck(url: URL, env: Env, ctx: ExecutionContext): Promise<Response> {
	const startedAt = Date.now();
	const rawHost = url.searchParams.get("host") ?? "";
	const rawPort = url.searchParams.get("port");
	const bypassCache = url.searchParams.get("refresh") === "1";

	let target: ReturnType<typeof normalizeTargetInput>;
	try {
		target = normalizeTargetInput(rawHost, rawPort);
	} catch (err: unknown) {
		if (err instanceof InputValidationError) {
			return jsonResponse({ error: err.message }, err.statusCode);
		}
		return jsonResponse({ error: "Please enter a valid hostname." }, 400);
	}

	const cache = typeof caches !== "undefined" ? caches.default : null;
	const cacheKey = new Request(
		`https://pqc-ready-cache.internal/v2/check?host=${encodeURIComponent(target.hostname)}&port=${target.port}`,
	);

	if (cache && !bypassCache) {
		const cachedRes = await cache.match(cacheKey);
		if (cachedRes) {
			const cachedPayload = (await cachedRes.json()) as CheckResponse;
			cachedPayload.cached = true;
			cachedPayload.durationMs = Date.now() - startedAt;
			return jsonResponse(cachedPayload, 200, {
				"Cache-Control": `public, max-age=${REPORT_CACHE_TTL_SECONDS}`,
			});
		}
	}

	try {
		// 1. Parallel DoH A / AAAA / HTTPS resolution + SSRF verification
		const dns = await resolveAndValidateTargetDns(target);
		const now = new Date();

		// 2. Live TLS 1.3 (+ 1.2 fallback) inspection:
		//    Tier 1: Direct `cloudflare:sockets` TCP (fast path for all non-Cloudflare targets)
		//    Tier 2: Ultra-minimal `lite` Cloudflare Container static TCP relay (true live wire TLS 1.3
		//            handshake for Cloudflare-proxied targets where Workers blocks direct raw TCP)
		//    Tier 3: Emergency Certificate Transparency + AIA fallback if the container is unavailable
		let wireCerts: ParsedCertificate[];
		let tls: TlsHandshakeTelemetry;
		let inspectionMode: InspectionMode = "direct-tls";
		let inspectionNote: string | null = null;

		try {
			const live = await inspectLiveTlsServer(
				target.hostname,
				target.port,
				target.isIpLiteral,
				now,
				dns.isCloudflareEdge,
			);
			wireCerts = live.wireCertificates;
			tls = live.telemetry;
		} catch (err: unknown) {
			if (!(err instanceof CloudflareSocketRestrictedError)) {
				throw err;
			}

			const targetIps = [...dns.resolvedIpv4, ...dns.resolvedIpv6];
			let relayed: Awaited<ReturnType<TlsRelayContainer["inspectTls"]>> | null = null;

			if (env.TLS_RELAY && targetIps.length > 0) {
				try {
					const stub = env.TLS_RELAY.getByName(RELAY_SINGLETON_NAME);
					relayed = await stub.inspectTls({
						hostname: target.hostname,
						targetIps,
						port: target.port,
						isIpLiteral: target.isIpLiteral,
						nowIso: now.toISOString(),
					});
				} catch {
					// Fall through to CT emergency fallback if container is still provisioning or unavailable
				}
			}

			if (relayed) {
				wireCerts = relayed.wireCertificates;
				tls = relayed.telemetry;
				inspectionMode = "container-tls-relay";
				inspectionNote = null;
			} else {
				const fallback = await inspectCloudflareEdgeTargetFallback(
					target.hostname,
					target.port,
					{
						now,
						isSelfHost: target.hostname === url.hostname.toLowerCase(),
					},
				);
				wireCerts = fallback.leafCertificates;
				tls = fallback.telemetry;
				inspectionMode = "cloudflare-edge-ct-fallback";
				inspectionNote = fallback.note;
			}
		}

		// 3. Complete omitted Intermediate/Root CAs via AIA caIssuers + Chrome Root Store + signature deduction
		const completeChain = await buildCompleteCertificateChain(wireCerts, {
			enableAiaFetch: true,
			now,
		});

		// 4. Deterministic PQC & Chrome March 15, 2027 policy report
		const report = buildPqcReadinessReport({
			hostname: target.hostname,
			port: target.port,
			isIpLiteral: target.isIpLiteral,
			inspectionMode,
			inspectionNote,
			certificates: completeChain,
			tls,
			dns,
			durationMs: Date.now() - startedAt,
			now,
		});

		if (cache) {
			ctx.waitUntil(
				cache.put(
					cacheKey,
					new Response(JSON.stringify(report), {
						headers: {
							"Content-Type": "application/json; charset=utf-8",
							"Cache-Control": `public, max-age=${REPORT_CACHE_TTL_SECONDS}`,
						},
					}),
				),
			);
		}

		return jsonResponse(report, 200, {
			"Cache-Control": bypassCache
				? "no-store"
				: `public, max-age=${REPORT_CACHE_TTL_SECONDS}`,
		});
	} catch (err: unknown) {
		if (err instanceof InputValidationError) {
			return jsonResponse({ error: err.message }, err.statusCode);
		}
		const message = err instanceof Error ? err.message : String(err);
		return jsonResponse(
			{ error: `Failed to inspect ${target.hostname}:${target.port}: ${message}` },
			502,
		);
	}
}

function jsonResponse(
	payload: unknown,
	status = 200,
	extraHeaders: Record<string, string> = {},
): Response {
	return new Response(JSON.stringify(payload), {
		status,
		headers: {
			...BASE_SECURITY_HEADERS,
			"Content-Type": "application/json; charset=utf-8",
			...extraHeaders,
		},
	});
}
