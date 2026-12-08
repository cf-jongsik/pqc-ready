import type { DnsSecurityTelemetry } from "../types";

const ALLOWED_TLS_PORTS = new Set<number>([443, 8443, 2053, 2083, 2087, 2096]);

const BLOCKED_HOST_SUFFIXES = [
	".localhost",
	".local",
	".internal",
	".home.arpa",
	".lan",
	".corp",
	".intranet",
	".onion",
	".invalid",
	".example",
	".test",
];

interface NormalizedTarget {
	hostname: string;
	port: number;
	isIpLiteral: boolean;
}

export class InputValidationError extends Error {
	readonly statusCode: number;
	constructor(message: string, statusCode = 400) {
		super(message);
		this.name = "InputValidationError";
		this.statusCode = statusCode;
	}
}

/**
 * Normalize and validate a user-supplied hostname or URL (with or without `https://` / `http://`).
 */
export function normalizeTargetInput(
	rawInput: string,
	explicitPortParam?: string | null,
): NormalizedTarget {
	const trimmed = rawInput.trim();
	if (!trimmed) {
		throw new InputValidationError("Please enter a valid hostname or HTTPS URL.");
	}
	if (trimmed.length > 1024) {
		throw new InputValidationError("Input hostname exceeds maximum allowed length.");
	}

	// Reject non-HTTP(S) schemes early
	if (/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) && !/^https?:\/\//i.test(trimmed)) {
		throw new InputValidationError("Only http:// or https:// URLs (or bare hostnames) are supported.");
	}

	const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
	let parsed: URL;
	try {
		parsed = new URL(withScheme);
	} catch {
		throw new InputValidationError("Please enter a valid hostname or HTTPS URL.");
	}

	if (parsed.username || parsed.password) {
		throw new InputValidationError("Credentials in URLs are not permitted.");
	}

	let port = 443;
	const portSource = explicitPortParam?.trim() || parsed.port;
	if (portSource) {
		const parsedPort = Number(portSource);
		if (!Number.isInteger(parsedPort) || !ALLOWED_TLS_PORTS.has(parsedPort)) {
			throw new InputValidationError(
				`Unsupported port ${portSource}. Allowed HTTPS/TLS ports: ${Array.from(ALLOWED_TLS_PORTS).join(", ")}.`,
			);
		}
		port = parsedPort;
	}

	// Strip brackets from IPv6 literal hostnames produced by `new URL("https://[2606:4700:4700::1111]")`
	const rawHost = parsed.hostname.toLowerCase();
	const unbracketed =
		rawHost.startsWith("[") && rawHost.endsWith("]") ? rawHost.slice(1, -1) : rawHost;
	// Strip trailing dot on FQDN (`example.com.`)
	const hostname = unbracketed.endsWith(".") ? unbracketed.slice(0, -1) : unbracketed;

	if (!hostname) {
		throw new InputValidationError("Please enter a valid hostname.");
	}

	const ipv4 = parseIpv4ToUint32(hostname);
	const ipv6 = ipv4 === null ? parseIpv6ToBigInt(hostname) : null;
	if (ipv4 !== null || ipv6 !== null) {
		if (isPrivateOrReservedIp(hostname)) {
			throw new InputValidationError(
				"Private, loopback, link-local, and reserved IP addresses are not permitted.",
				403,
			);
		}
		return { hostname, port, isIpLiteral: true };
	}

	// Validate DNS hostname syntax (RFC 1035 / RFC 1123 / Punycode ASCII)
	if (hostname.length > 253) {
		throw new InputValidationError("Hostname exceeds 253 characters.");
	}
	if (hostname === "localhost" || BLOCKED_HOST_SUFFIXES.some((s) => hostname.endsWith(s))) {
		throw new InputValidationError(
			"Local, internal, and reserved hostnames cannot be inspected.",
			403,
		);
	}

	const labels = hostname.split(".");
	if (labels.length < 2) {
		throw new InputValidationError("Please enter a fully-qualified public domain name (e.g. example.com).");
	}
	for (const label of labels) {
		if (label.length < 1 || label.length > 63) {
			throw new InputValidationError("Invalid DNS label length in hostname.");
		}
		if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) {
			throw new InputValidationError(`Invalid characters in hostname label "${label}".`);
		}
	}
	const tld = labels[labels.length - 1];
	if (/^\d+$/.test(tld) || tld.length < 2) {
		throw new InputValidationError("Hostname does not have a valid public top-level domain.");
	}

	return { hostname, port, isIpLiteral: false };
}

// --- IPv4 / IPv6 Parsing, SSRF Blocklist & Cloudflare Anycast CIDRs ---

function parseIpv4ToUint32(ip: string): number | null {
	const parts = ip.split(".");
	if (parts.length !== 4) return null;
	let acc = 0;
	for (const part of parts) {
		if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return null;
		const n = Number(part);
		if (n < 0 || n > 255) return null;
		acc = (acc * 256 + n) >>> 0;
	}
	return acc >>> 0;
}

function parseIpv6ToBigInt(ip: string): bigint | null {
	if (!ip.includes(":")) return null;
	// Handle embedded IPv4 suffix (e.g. ::ffff:127.0.0.1)
	let normalized = ip.toLowerCase();
	const lastColon = normalized.lastIndexOf(":");
	if (lastColon !== -1 && normalized.slice(lastColon + 1).includes(".")) {
		const v4 = parseIpv4ToUint32(normalized.slice(lastColon + 1));
		if (v4 === null) return null;
		const hi = ((v4 >>> 16) & 0xffff).toString(16);
		const lo = (v4 & 0xffff).toString(16);
		normalized = `${normalized.slice(0, lastColon)}:${hi}:${lo}`;
	}

	const doubleColonParts = normalized.split("::");
	if (doubleColonParts.length > 2) return null;

	const left = doubleColonParts[0] ? doubleColonParts[0].split(":") : [];
	const right =
		doubleColonParts.length === 2 && doubleColonParts[1] ? doubleColonParts[1].split(":") : [];

	if (doubleColonParts.length === 1 && left.length !== 8) return null;
	if (doubleColonParts.length === 2 && left.length + right.length >= 8) return null;

	const missing = 8 - (left.length + right.length);
	const groups = [...left, ...Array<string>(doubleColonParts.length === 2 ? missing : 0).fill("0"), ...right];
	if (groups.length !== 8) return null;

	let acc = 0n;
	for (const g of groups) {
		if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
		acc = (acc << 16n) | BigInt(parseInt(g, 16));
	}
	return acc;
}

interface Ipv4Cidr {
	network: number;
	mask: number;
}

interface Ipv6Cidr {
	network: bigint;
	mask: bigint;
}

function compileIpv4Cidr(cidr: string): Ipv4Cidr {
	const [ipStr, prefixStr] = cidr.split("/");
	const ip = parseIpv4ToUint32(ipStr);
	const prefix = Number(prefixStr);
	if (ip === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
		throw new Error(`Invalid IPv4 CIDR: ${cidr}`);
	}
	const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
	return { network: (ip & mask) >>> 0, mask };
}

function compileIpv6Cidr(cidr: string): Ipv6Cidr {
	const [ipStr, prefixStr] = cidr.split("/");
	const ip = parseIpv6ToBigInt(ipStr);
	const prefix = Number(prefixStr);
	if (ip === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 128) {
		throw new Error(`Invalid IPv6 CIDR: ${cidr}`);
	}
	const allOnes = (1n << 128n) - 1n;
	const mask = prefix === 0 ? 0n : (allOnes << BigInt(128 - prefix)) & allOnes;
	return { network: ip & mask, mask };
}

const RESERVED_IPV4_CIDRS: readonly Ipv4Cidr[] = [
	"0.0.0.0/8", // Unspecified / "this" network
	"10.0.0.0/8", // RFC 1918 Private
	"100.64.0.0/10", // RFC 6598 CGNAT
	"127.0.0.0/8", // Loopback
	"169.254.0.0/16", // Link-local & Cloud Instance Metadata (169.254.169.254)
	"172.16.0.0/12", // RFC 1918 Private
	"192.0.0.0/24", // IETF Protocol Assignments
	"192.0.2.0/24", // TEST-NET-1
	"192.88.99.0/24", // 6to4 Relay Anycast (deprecated)
	"192.168.0.0/16", // RFC 1918 Private
	"198.18.0.0/15", // Benchmarking
	"198.51.100.0/24", // TEST-NET-2
	"203.0.113.0/24", // TEST-NET-3
	"224.0.0.0/4", // Multicast
	"240.0.0.0/4", // Reserved for future use + Broadcast
].map(compileIpv4Cidr);

const RESERVED_IPV6_CIDRS: readonly Ipv6Cidr[] = [
	"::/128", // Unspecified
	"::1/128", // Loopback
	"64:ff9b::/96", // NAT64 well-known prefix
	"64:ff9b:1::/48", // NAT64 local-use
	"100::/64", // Discard-only
	"2001:db8::/32", // Documentation
	"2002::/16", // 6to4 (can wrap private IPv4)
	"fc00::/7", // Unique Local Address (ULA)
	"fe80::/10", // Link-Local
	"ff00::/8", // Multicast
].map(compileIpv6Cidr);

/** Official Cloudflare Edge Anycast CIDRs (https://www.cloudflare.com/ips-v4 & /ips-v6) */
const CLOUDFLARE_IPV4_CIDRS: readonly Ipv4Cidr[] = [
	"173.245.48.0/20",
	"103.21.244.0/22",
	"103.22.200.0/22",
	"103.31.4.0/22",
	"141.101.64.0/18",
	"108.162.192.0/18",
	"190.93.240.0/20",
	"188.114.96.0/20",
	"197.234.240.0/22",
	"198.41.128.0/17",
	"162.158.0.0/15",
	"104.16.0.0/13",
	"104.24.0.0/14",
	"172.64.0.0/13",
	"131.0.72.0/22",
].map(compileIpv4Cidr);

const CLOUDFLARE_IPV6_CIDRS: readonly Ipv6Cidr[] = [
	"2400:cb00::/32",
	"2606:4700::/32",
	"2803:f800::/32",
	"2405:b500::/32",
	"2405:8100::/32",
	"2a06:98c0::/29",
	"2c0f:f248::/32",
].map(compileIpv6Cidr);

function isIpv4InList(ip: number, list: readonly Ipv4Cidr[]): boolean {
	for (const c of list) {
		if (((ip & c.mask) >>> 0) === c.network) return true;
	}
	return false;
}

function isIpv6InList(ip: bigint, list: readonly Ipv6Cidr[]): boolean {
	for (const c of list) {
		if ((ip & c.mask) === c.network) return true;
	}
	return false;
}

export function isPrivateOrReservedIp(ip: string): boolean {
	const v4 = parseIpv4ToUint32(ip);
	if (v4 !== null) {
		return isIpv4InList(v4, RESERVED_IPV4_CIDRS);
	}
	const v6 = parseIpv6ToBigInt(ip);
	if (v6 !== null) {
		// Check IPv4-mapped IPv6 (::ffff:0:0/96) and deprecated IPv4-compatible IPv6 (::/96)
		if ((v6 >> 32n) === 0xffffn || ((v6 >> 32n) === 0n && v6 > 1n)) {
			const embeddedV4 = Number(v6 & 0xffffffffn) >>> 0;
			return isIpv4InList(embeddedV4, RESERVED_IPV4_CIDRS);
		}
		return isIpv6InList(v6, RESERVED_IPV6_CIDRS);
	}
	return true; // Unparseable IP is treated as unsafe
}

export function isCloudflareEdgeIp(ip: string): boolean {
	const v4 = parseIpv4ToUint32(ip);
	if (v4 !== null) {
		// Note: 1.1.1.1 / 1.0.0.1 DNS resolvers are not in web proxy Anycast CIDRs, check proxy CIDRs
		return isIpv4InList(v4, CLOUDFLARE_IPV4_CIDRS);
	}
	const v6 = parseIpv6ToBigInt(ip);
	if (v6 !== null) {
		if ((v6 >> 32n) === 0xffffn || ((v6 >> 32n) === 0n && v6 > 1n)) {
			const embeddedV4 = Number(v6 & 0xffffffffn) >>> 0;
			return isIpv4InList(embeddedV4, CLOUDFLARE_IPV4_CIDRS);
		}
		return isIpv6InList(v6, CLOUDFLARE_IPV6_CIDRS);
	}
	return false;
}

// --- Parallel DNS-over-HTTPS Resolution & SSRF Rebinding Guard ---

interface DohJsonAnswer {
	name: string;
	type: number;
	TTL: number;
	data: string;
}

interface DohJsonResponse {
	Status: number;
	Answer?: DohJsonAnswer[];
}

const DOH_ENDPOINT = "https://cloudflare-dns.com/dns-query";
const DOH_TIMEOUT_MS = 3_500;

async function queryDohRecord(name: string, type: "A" | "AAAA" | "HTTPS"): Promise<DohJsonAnswer[]> {
	const url = `${DOH_ENDPOINT}?name=${encodeURIComponent(name)}&type=${type}`;
	const res = await fetch(url, {
		headers: { Accept: "application/dns-json" },
		signal: AbortSignal.timeout(DOH_TIMEOUT_MS),
	});
	if (!res.ok) return [];
	const body = (await res.json()) as DohJsonResponse;
	if (body.Status !== 0 || !Array.isArray(body.Answer)) return [];
	return body.Answer;
}

/**
 * Resolve A, AAAA, and HTTPS (SVCB Type 65) records in parallel, enforcing SSRF protections
 * against private/reserved DNS records before any outbound socket or HTTP probe is opened.
 */
export async function resolveAndValidateTargetDns(target: NormalizedTarget): Promise<DnsSecurityTelemetry> {
	if (target.isIpLiteral) {
		if (isPrivateOrReservedIp(target.hostname)) {
			throw new InputValidationError(
				"Target IP address resolves to a private or reserved network range.",
				403,
			);
		}
		const isV4 = parseIpv4ToUint32(target.hostname) !== null;
		return {
			resolvedIpv4: isV4 ? [target.hostname] : [],
			resolvedIpv6: isV4 ? [] : [target.hostname],
			isCloudflareEdge: isCloudflareEdgeIp(target.hostname),
			httpsRecordPresent: false,
			advertisesHttp3: false,
			advertisesEch: false,
		};
	}

	const [aRes, aaaaRes, httpsRes] = await Promise.allSettled([
		queryDohRecord(target.hostname, "A"),
		queryDohRecord(target.hostname, "AAAA"),
		queryDohRecord(target.hostname, "HTTPS"),
	]);

	const aAnswers = aRes.status === "fulfilled" ? aRes.value : [];
	const aaaaAnswers = aaaaRes.status === "fulfilled" ? aaaaRes.value : [];
	const httpsAnswers = httpsRes.status === "fulfilled" ? httpsRes.value : [];

	const resolvedIpv4 = aAnswers
		.filter((r) => r.type === 1)
		.map((r) => r.data.trim())
		.filter((ip) => parseIpv4ToUint32(ip) !== null);

	const resolvedIpv6 = aaaaAnswers
		.filter((r) => r.type === 28)
		.map((r) => r.data.trim().toLowerCase())
		.filter((ip) => parseIpv6ToBigInt(ip) !== null);

	const allIps = [...resolvedIpv4, ...resolvedIpv6];
	if (allIps.length === 0) {
		throw new InputValidationError(
			`Domain "${target.hostname}" could not be resolved (no A or AAAA DNS records found).`,
			404,
		);
	}

	for (const ip of allIps) {
		if (isPrivateOrReservedIp(ip)) {
			throw new InputValidationError(
				`Domain "${target.hostname}" resolves to a private or reserved IP address (${ip}) and cannot be inspected.`,
				403,
			);
		}
	}

	const isCloudflareEdge = allIps.some((ip) => isCloudflareEdgeIp(ip));

	const httpsRecords = httpsAnswers.filter((r) => r.type === 65).map((r) => r.data);
	const httpsRecordPresent = httpsRecords.length > 0;
	const joinedHttps = httpsRecords.join(" ");
	// HTTPS RR text format (e.g. `1 . alpn="h3,h2" ipv4hint=... ech="..."`)
	// or RFC 3597 wire hex encoding of SvcParamKey 1 (alpn) containing length-prefixed "h3" (`026833`)
	const advertisesHttp3 =
		/\balpn="[^"]*\bh3\b/i.test(joinedHttps) ||
		/^\\#\s+\d+\s+[0-9a-f\s]*0001[0-9a-f]{4}[0-9a-f]*026833/i.test(joinedHttps.replace(/\s+/g, " "));
	const advertisesEch = /\bech=/i.test(joinedHttps);

	return {
		resolvedIpv4,
		resolvedIpv6,
		isCloudflareEdge,
		httpsRecordPresent,
		advertisesHttp3,
		advertisesEch,
	};
}

/** Validate an outbound HTTP(S) URL (such as X.509 AIA `caIssuers`) against SSRF before fetching. */
export async function validateSafeHttpUrl(rawUrl: string): Promise<URL | null> {
	let parsed: URL;
	try {
		parsed = new URL(rawUrl);
	} catch {
		return null;
	}
	if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
	if (parsed.username || parsed.password) return null;
	if (parsed.port && parsed.port !== "80" && parsed.port !== "443") return null;

	try {
		const target = normalizeTargetInput(parsed.hostname, "443");
		if (target.isIpLiteral) {
			return isPrivateOrReservedIp(target.hostname) ? null : parsed;
		}
		const [aRes, aaaaRes] = await Promise.allSettled([
			queryDohRecord(target.hostname, "A"),
			queryDohRecord(target.hostname, "AAAA"),
		]);
		const ips = [
			...(aRes.status === "fulfilled"
				? aRes.value.filter((r) => r.type === 1).map((r) => r.data.trim())
				: []),
			...(aaaaRes.status === "fulfilled"
				? aaaaRes.value.filter((r) => r.type === 28).map((r) => r.data.trim().toLowerCase())
				: []),
		];
		if (ips.length === 0 || ips.some((ip) => isPrivateOrReservedIp(ip))) {
			return null;
		}
		return parsed;
	} catch {
		return null;
	}
}
