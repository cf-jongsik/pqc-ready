import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { createExecutionContext, env, SELF, waitOnExecutionContext } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { buildPqcReadinessReport } from "../src/analyzer/pqc-report";
import { decodeOid, decodeRelativeOid, readAsn1 } from "../src/asn1/der";
import { performRelayConnectHandshake } from "../src/container/tls-relay";
import worker from "../src/index";
import {
	InputValidationError,
	isCloudflareEdgeIp,
	isPrivateOrReservedIp,
	normalizeTargetInput,
} from "../src/security/validation";
import { GrowableByteBuffer } from "../src/tls/handshake";
import {
	computeTls13SharedSecret,
	generateInitialClientKeyShares,
	hkdfExpandLabel,
	Tls13ServerRecordDecryptor,
} from "../src/tls/key-schedule";
import type { DnsSecurityTelemetry, TlsHandshakeTelemetry } from "../src/types";
import {
	buildCompleteCertificateChain,
	verifyHostnameMatchesCertificate,
} from "../src/x509/chain";
import { parseX509Certificate } from "../src/x509/parser";

const IncomingRequest = Request<unknown, IncomingRequestCfProperties>;

// --- Real X.509 & MTC DER Test Fixtures ---

// Real Google Trust Services WE1 (ECDSA P-256 Intermediate CA) -> Leaf (ECDSA P-256) for cloudflare.com
const REAL_WE1_ISSUED_LEAF_B64 =
	"MIICkjCCAjigAwIBAgIRAPejXciB/OqJDsnGrmHcdOMwCgYIKoZIzj0EAwIwOzELMAkGA1UEBhMCVVMxHjAcBgNVBAoTFUdvb2dsZSBUcnVzdCBTZXJ2aWNlczEMMAoGA1UEAxMDV0UxMB4XDTI2MTExNjE1NDYyMFoXDTI3MDIxNDE2NDYwM1owGTEXMBUGA1UEAxMOY2xvdWRmbGFyZS5jb20wWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAS0Nxw4kmp0TBbfMXrYaqiH09rW7mXfvZ6ms8dJHh6/IvtYLEZ9V6k50O/xvy+MLt3XTFLXk2lbixDoA2kdDG5Qo4IBPTCCATkwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMAwGA1UdEwEB/wQCMAAwHQYDVR0OBBYEFDSL2/EFr75ySje6oa4z3pGnZx5cMB8GA1UdIwQYMBaAFJB3kjVnxP+ozKnme9mAeXvMk/k4MDUGCCsGAQUFBwEBBCkwJzAlBggrBgEFBQcwAoYZaHR0cDovL2kucGtpLmdvb2cvd2UxLmNydDArBgNVHREEJDAigg5jbG91ZGZsYXJlLmNvbYIQKi5jbG91ZGZsYXJlLmNvbTATBgNVHSAEDDAKMAgGBmeBDAECATA2BgNVHR8ELzAtMCugKaAnhiVodHRwOi8vYy5wa2kuZ29vZy93ZTEvWnVyZzQ0TGJsTTAuY3JsMBMGCisGAQQB1nkCBAMBAf8EAgUAMAoGCCqGSM49BAMCA0gAMEUCIGcWZThGKP4+dZjKhI9T+UJ/DoMpIWrzcP4EKxFJA0GQAiEA7XFstrqiaZhVnetYsYo8tSkG79EqlghzM+Pgh6m1WO4=";

// Real Let's Encrypt YE2 (ECDSA P-384 Intermediate CA) -> Leaf (ECDSA P-256) for cloudflare.com
const REAL_YE2_P384_ISSUED_LEAF_B64 =
	"MIIDnDCCAyOgAwIBAgISBjARV14DvZtaS/sNiPkA6ztlMAoGCCqGSM49BAMDMDMxCzAJBgNVBAYTAlVTMRYwFAYDVQQKEw1MZXQncyBFbmNyeXB0MQwwCgYDVQQDEwNZRTIwHhcNMjYxMDExMjMwMzMwWhcNMjcwMTA5MjMwMzI5WjAZMRcwFQYDVQQDEw5jbG91ZGZsYXJlLmNvbTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABMaE7oKpBG0VYSuyAt7GbIab6YBAqS8kZqo5GggsrDrkixprnhSCXYIAs5wMyv5yl2b6VLJfSoAG/ARk5M9qn7SjggIvMIICKzAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEwDAYDVR0TAQH/BAIwADAdBgNVHQ4EFgQU4JyJIkoggGMkZG/Fqvw38NenGJ0wHwYDVR0jBBgwFoAUuVnyjs8i8IbTN0j/dhQYuoLYVYcwMwYIKwYBBQUHAQEEJzAlMCMGCCsGAQUFBzAChhdodHRwOi8veWUyLmkubGVuY3Iub3JnLzArBgNVHREEJDAighAqLmNsb3VkZmxhcmUuY29tgg5jbG91ZGZsYXJlLmNvbTATBgNVHSAEDDAKMAgGBmeBDAECATAvBgNVHR8EKDAmMCSgIqAghh5odHRwOi8veWUyLmMubGVuY3Iub3JnLzEwMi5jcmwwggEMBgorBgEEAdZ5AgQCBIH9BIH6APgAfgBZbmwzhpSyWXKiVsig6N2QSnboCD3ahzsBCDgoFDzuWQAAAaEtapFBAAgAAAUAC2GFCAQDAEcwRQIhAI8B+yLWg4Ee2qiuyV9Fk+146JBoFLcSPX4lqGJ4qS7rAiBcsX5ZqdT+UlohIZgrDHj/+FBw9dSnUeM4RA2GEVRiDAB2AGBMmq96f3dfAdQG/JINyJnrCxx9+MlSG/r6F3c7l4vJAAABoS1qkfgAAAQDAEcwRQIgPhEgXxzYnitX6pNNYDGEijmJIJA/bMKO04K1WeRUe50CIQC3/WP+aR8Ar0/blm34Ck4CQK2q25q9KgfHwHKmoRnF5TAKBggqhkjOPQQDAwNnADBkAjAjhzi+we/epogxlNXMUtcCC5Wy83HG2w3jyTwZ7grXmh0LTk6m10cq6qybyRXONUACMGOYzMSE3ejdJZgnxO0J16aPPIVupbcMBZQBrSwVSBZlQtN5NNIlXh7E/mS1jb4XUg==";

// Real Cloudflare Experimental Phase 1 Bootstrap Merkle Tree Certificate (from blog.cloudflare.com/bootstrap-mtc)
const REAL_CF_BOOTSTRAP_MTC_B64 =
	"MIICSzCCAUGgAwIBAgICAhMwDAYKKwYBBAGC2ksvADAcMRowGAYKKwYBBAGC2ksvAQwKNDQzNjMuNDguMzAeFw0yNTEwMjExNTMzMjZaFw0yNTEwMjgxNTMzMjZaMCExHzAdBgNVBAMTFmNsb3VkZmxhcmVyZXNlYXJjaC5jb20wWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARw7eGWh7Qi7/vcqc2cXO8enqsbbdcRdHt2yDyhX5Q3RZnYgONcJE8oRrW/hGDY/OuCWsROM5DHszZRDJJtv4gno2wwajAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEwQwYDVR0RBDwwOoIWY2xvdWRmbGFyZXJlc2VhcmNoLmNvbYIgc3RhdGljLWN0LmNsb3VkZmxhcmVyZXNlYXJjaC5jb20wDAYKKwYBBAGC2ksvAAOB9QAAAAAAAAACAAAAAAAAAAJYAOBEvgOlvWq38p45d0wWTPgG5eFVwJMhxnmDPN1b5leJwHWzTOx1igtToMocBwwakt3HfKIjXYMO5CNDOK9DIKhmRDSVh+or8A8WUrvqZ2ceiTZPkNQFVYlG8be2aITTVzGuK8N5MYaFnSTtzyWkXP2P9nYUVd1nLt/WjCUNUkjI4/75fOalMFKltcc6iaXB9ktble9wuJH8YQ9tFt456aBZSSs0cXwqFtrHr973AZQQxGLR9QCHveii9N87NXknDvzMQ+dgWt/fBujTfuuzv3slQw80mibA021dDCi8h1hYFQAA";

function b64ToBytes(b64: string): Uint8Array {
	const bin = atob(b64);
	const out = new Uint8Array(bin.length);
	for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
	return out;
}

// --- Minimal DER Builder Helpers for Deterministic Synthetic PQC / MTC / Chain Tests ---

function derWrap(tag: number, content: Uint8Array): Uint8Array {
	let lenBytes: number[];
	if (content.length < 0x80) {
		lenBytes = [content.length];
	} else if (content.length <= 0xff) {
		lenBytes = [0x81, content.length];
	} else {
		lenBytes = [0x82, (content.length >> 8) & 0xff, content.length & 0xff];
	}
	const out = new Uint8Array(1 + lenBytes.length + content.length);
	out[0] = tag;
	out.set(lenBytes, 1);
	out.set(content, 1 + lenBytes.length);
	return out;
}

function derSeq(...items: Uint8Array[]): Uint8Array {
	let total = 0;
	for (const i of items) total += i.length;
	const buf = new Uint8Array(total);
	let off = 0;
	for (const i of items) {
		buf.set(i, off);
		off += i.length;
	}
	return derWrap(0x30, buf);
}

function derOid(oid: string): Uint8Array {
	const parts = oid.split(".").map((x) => BigInt(x));
	const first = parts[0] * 40n + parts[1];
	const subIds = [first, ...parts.slice(2)];
	const encoded: number[] = [];
	for (const sub of subIds) {
		if (sub === 0n) {
			encoded.push(0);
			continue;
		}
		const bytes: number[] = [];
		let v = sub;
		while (v > 0n) {
			bytes.unshift(Number(v & 0x7fn));
			v >>= 7n;
		}
		for (let i = 0; i < bytes.length - 1; i++) bytes[i] |= 0x80;
		encoded.push(...bytes);
	}
	return derWrap(0x06, new Uint8Array(encoded));
}

function derRelativeOidBytes(relOid: string): Uint8Array {
	const parts = relOid.split(".").map((x) => BigInt(x));
	const encoded: number[] = [];
	for (const sub of parts) {
		if (sub === 0n) {
			encoded.push(0);
			continue;
		}
		const bytes: number[] = [];
		let v = sub;
		while (v > 0n) {
			bytes.unshift(Number(v & 0x7fn));
			v >>= 7n;
		}
		for (let i = 0; i < bytes.length - 1; i++) bytes[i] |= 0x80;
		encoded.push(...bytes);
	}
	return new Uint8Array(encoded);
}

function derUtf8(text: string): Uint8Array {
	return derWrap(0x0c, new TextEncoder().encode(text));
}

function derGeneralizedTime(yyyymmddhhmmssZ: string): Uint8Array {
	return derWrap(0x18, new TextEncoder().encode(yyyymmddhhmmssZ));
}

function derBitString(rawBytes: Uint8Array): Uint8Array {
	const body = new Uint8Array(1 + rawBytes.length);
	body[0] = 0x00;
	body.set(rawBytes, 1);
	return derWrap(0x03, body);
}

function buildDn(attrs: Array<[string, string]>): Uint8Array {
	return derSeq(
		...attrs.map(([oid, val]) =>
			derWrap(0x31, derSeq(derOid(oid), derUtf8(val))),
		),
	);
}

function buildSyntheticCertDer(opts: {
	issuer: Uint8Array;
	subject: Uint8Array;
	notBefore?: string;
	notAfter?: string;
	spkiAlg: Uint8Array;
	spkiKeyBytes: Uint8Array;
	sigAlg: Uint8Array;
	sigBytes: Uint8Array;
	isCa?: boolean;
	sanDns?: string[];
}): Uint8Array {
	const version = derWrap(0xa0, derWrap(0x02, new Uint8Array([0x02]))); // v3
	const serial = derWrap(0x02, new Uint8Array([0x01, 0x23, 0x45]));
	const validity = derSeq(
		derGeneralizedTime(opts.notBefore ?? "20261101000000Z"),
		derGeneralizedTime(opts.notAfter ?? "20270501000000Z"),
	);
	const spki = derSeq(opts.spkiAlg, derBitString(opts.spkiKeyBytes));

	const exts: Uint8Array[] = [];
	if (opts.isCa !== undefined) {
		const bcVal = opts.isCa
			? derSeq(derWrap(0x01, new Uint8Array([0xff])))
			: derSeq();
		exts.push(derSeq(derOid("2.5.29.19"), derWrap(0x04, bcVal)));
	}
	if (opts.sanDns && opts.sanDns.length > 0) {
		const gns = opts.sanDns.map((d) => derWrap(0x82, new TextEncoder().encode(d)));
		exts.push(derSeq(derOid("2.5.29.17"), derWrap(0x04, derSeq(...gns))));
	}

	const tbsItems = [
		version,
		serial,
		opts.sigAlg,
		opts.issuer,
		validity,
		opts.subject,
		spki,
	];
	if (exts.length > 0) {
		tbsItems.push(derWrap(0xa3, derSeq(...exts)));
	}
	const tbs = derSeq(...tbsItems);
	return derSeq(tbs, opts.sigAlg, derBitString(opts.sigBytes));
}

function makeMockTlsTelemetry(overrides: Partial<TlsHandshakeTelemetry> = {}): TlsHandshakeTelemetry {
	return {
		inspectedLiveSocket: true,
		protocolVersion: "TLS 1.3",
		protocolVersionCode: 0x0304,
		cipherSuiteCode: 0x1302,
		cipherSuiteName: "TLS_AES_256_GCM_SHA384",
		cipherIs256BitGroverResistant: true,
		keyExchangeGroupCode: 0x11ec,
		keyExchangeGroupName: "X25519MLKEM768",
		keyExchangeQuantumCategory: "hybrid-pqc",
		isKeyExchangePqcReady: true,
		usesObsoleteDraftKyber: false,
		helloRetryRequestUsed: false,
		pqClientHelloIntoleranceDetected: false,
		handshakeSignatureSchemeCode: 0x0403,
		handshakeSignatureSchemeName: "ecdsa_secp256r1_sha256",
		handshakeSignatureIsPqc: false,
		alpnProtocol: "h2",
		ocspStapled: true,
		sctExtensionPresent: true,
		serverAdvertisedTrustAnchorIds: [],
		supportsTlsTrustAnchors: false,
		...overrides,
	};
}

const MOCK_DNS: DnsSecurityTelemetry = {
	resolvedIpv4: ["93.184.215.14"],
	resolvedIpv6: [],
	isCloudflareEdge: false,
	httpsRecordPresent: true,
	advertisesHttp3: true,
	advertisesEch: false,
};

// --- Test Suites ---

describe("1. Input Normalization & SSRF Protection", () => {
	it("normalizes bare hostnames, https:// URLs, http:// URLs, paths, IDNs, and allowed TLS ports", () => {
		expect(normalizeTargetInput("example.org")).toEqual({
			hostname: "example.org",
			port: 443,
			isIpLiteral: false,
		});
		expect(normalizeTargetInput("  HTTPS://Sub.Example.COM/some/path?q=1#hash ")).toEqual({
			hostname: "sub.example.com",
			port: 443,
			isIpLiteral: false,
		});
		expect(normalizeTargetInput("http://example.org")).toEqual({
			hostname: "example.org",
			port: 443,
			isIpLiteral: false,
		});
		expect(normalizeTargetInput("https://example.org:8443/api")).toEqual({
			hostname: "example.org",
			port: 8443,
			isIpLiteral: false,
		});
		expect(normalizeTargetInput("münchen.de").hostname).toBe("xn--mnchen-3ya.de");
		expect(normalizeTargetInput("https://1.1.1.1")).toEqual({
			hostname: "1.1.1.1",
			port: 443,
			isIpLiteral: true,
		});
	});

	it("blocks SSRF private/loopback/metadata IPs, internal domains, credentials, and non-TLS ports", () => {
		const blockedTargets = [
			"localhost",
			"https://localhost:443",
			"api.internal",
			"printer.local",
			"127.0.0.1",
			"https://10.0.0.5",
			"https://172.16.10.1",
			"https://192.168.1.1",
			"https://169.254.169.254/latest/meta-data/",
			"https://100.64.1.1",
			"https://[::1]",
			"https://[fe80::1]",
			"https://[fc00::1234]",
			"https://[::ffff:127.0.0.1]",
			"https://[::ffff:169.254.169.254]",
			"https://[::127.0.0.1]",
			"https://[::169.254.169.254]",
			"ftp://example.com",
			"https://admin:secret@example.com",
			"https://example.com:22",
			"https://example.com:25",
			"https://example.com:3306",
		];

		for (const bad of blockedTargets) {
			expect(() => normalizeTargetInput(bad), `Expected "${bad}" to be rejected`).toThrow(
				InputValidationError,
			);
		}

		expect(isPrivateOrReservedIp("8.8.8.8")).toBe(false);
		expect(isPrivateOrReservedIp("2606:4700:4700::1111")).toBe(false);
		expect(isCloudflareEdgeIp("104.18.26.7")).toBe(true);
		expect(isCloudflareEdgeIp("2606:4700::6810:1")).toBe(true);
		expect(isCloudflareEdgeIp("8.8.8.8")).toBe(false);
	});
});

describe("2. ASN.1 DER, BigInt OIDs, X.509v3, ML-DSA, SLH-DSA & Merkle Tree Certificates", () => {
	it("decodes large enterprise PEN OIDs, 2.<arc>=48 OIDs, and MTC RELATIVE-OIDs without 32-bit overflow", () => {
		const digicertOidNode = readAsn1(derOid("1.3.6.1.4.1.52580.200109.2.1"));
		expect(decodeOid(digicertOidNode.value)).toBe("1.3.6.1.4.1.52580.200109.2.1");

		const largeArc2 = readAsn1(derOid("2.999.123456789012"));
		expect(decodeOid(largeArc2.value)).toBe("2.999.123456789012");

		const relBytes = derRelativeOidBytes("52580.200109.2.1");
		expect(decodeRelativeOid(relBytes)).toBe("52580.200109.2.1");
	});

	it("parses real Google Trust Services WE1 and Let's Encrypt YE2 certificates and deduces issuer ECDSA curve size", async () => {
		const we1Leaf = await parseX509Certificate(b64ToBytes(REAL_WE1_ISSUED_LEAF_B64), {
			now: new Date("2026-12-08T00:00:00Z"),
		});
		expect(we1Leaf.commonName).toBe("cloudflare.com");
		expect(we1Leaf.issuerCommonName).toBe("WE1");
		expect(we1Leaf.publicKey.isP256).toBe(true);
		// WE1 is an ECDSA P-256 intermediate CA, so its signature on the leaf has 256-bit (r, s)!
		expect(we1Leaf.signature.inferredIssuerEcdsaCurveBits).toBe(256);
		expect(verifyHostnameMatchesCertificate("cloudflare.com", we1Leaf)).toBe(true);
		expect(verifyHostnameMatchesCertificate("dash.cloudflare.com", we1Leaf)).toBe(true);
		expect(verifyHostnameMatchesCertificate("a.b.cloudflare.com", we1Leaf)).toBe(false);

		const ye2Leaf = await parseX509Certificate(b64ToBytes(REAL_YE2_P384_ISSUED_LEAF_B64), {
			now: new Date("2026-12-08T00:00:00Z"),
		});
		expect(ye2Leaf.issuerCommonName).toBe("YE2");
		expect(ye2Leaf.publicKey.isP256).toBe(true); // Leaf key is P-256
		// YE2 is an ECDSA P-384 intermediate CA, so its signature on the leaf has 384-bit (r, s)!
		expect(ye2Leaf.signature.inferredIssuerEcdsaCurveBits).toBe(384);
		expect(ye2Leaf.sctCount).toBe(2);
	});

	it("parses real Cloudflare Phase 1 Bootstrap MTC and IETF draft-09 Standalone ML-DSA-44 MTC", async () => {
		const bootstrapMtc = await parseX509Certificate(b64ToBytes(REAL_CF_BOOTSTRAP_MTC_B64), {
			now: new Date("2025-10-25T00:00:00Z"),
		});
		expect(bootstrapMtc.signature.isMtcProof).toBe(true);
		expect(bootstrapMtc.signature.mtcProof?.isExperimentalBootstrap).toBe(true);
		expect(bootstrapMtc.publicKey.isP256).toBe(true);
		// Transitional: MTC attestation + classical P-256 leaf key -> partial PQC
		expect(bootstrapMtc.certPqcStatus).toBe("partial");

		// Build a full IETF PLANTS draft-09 Standalone MTC with ML-DSA-44 Subject Key + 2 CQRS Cosigners
		const cosigner1Id = derRelativeOidBytes("52580.200109.2.1"); // DigiCert Issuer
		const cosigner2Id = derRelativeOidBytes("44494.3.2.1"); // TrustAsia Mirror
		const fakeMlDsa44Sig = new Uint8Array(2420).fill(0xab);

		const buildCosig = (id: Uint8Array, sig: Uint8Array) => {
			const b = new Uint8Array(1 + id.length + 2 + sig.length);
			b[0] = id.length;
			b.set(id, 1);
			b[1 + id.length] = (sig.length >> 8) & 0xff;
			b[2 + id.length] = sig.length & 0xff;
			b.set(sig, 3 + id.length);
			return b;
		};
		const cosigsBytes = new Uint8Array([
			...buildCosig(cosigner2Id, fakeMlDsa44Sig),
			...buildCosig(cosigner1Id, fakeMlDsa44Sig),
		]);
		const inclusionProof = new Uint8Array(32 * 5).fill(0x42); // 5 Merkle hashes
		const mtcProofWire = new Uint8Array(2 + 6 + 6 + 2 + inclusionProof.length + 3 + cosigsBytes.length);
		let off = 0;
		mtcProofWire[off++] = 0x00;
		mtcProofWire[off++] = 0x00; // extensions len = 0
		// start = 1024, end = 2048
		mtcProofWire.set([0, 0, 0, 0, 0x04, 0x00], off);
		off += 6;
		mtcProofWire.set([0, 0, 0, 0, 0x08, 0x00], off);
		off += 6;
		mtcProofWire[off++] = (inclusionProof.length >> 8) & 0xff;
		mtcProofWire[off++] = inclusionProof.length & 0xff;
		mtcProofWire.set(inclusionProof, off);
		off += inclusionProof.length;
		mtcProofWire[off++] = (cosigsBytes.length >> 16) & 0xff;
		mtcProofWire[off++] = (cosigsBytes.length >> 8) & 0xff;
		mtcProofWire[off++] = cosigsBytes.length & 0xff;
		mtcProofWire.set(cosigsBytes, off);

		const issuerTaiDn = derSeq(
			derWrap(
				0x31,
				derSeq(derOid("1.3.6.1.5.5.7.25.3"), derWrap(0x0d, cosigner1Id)),
			),
		);
		const mtcDer = buildSyntheticCertDer({
			issuer: issuerTaiDn,
			subject: buildDn([]),
			spkiAlg: derSeq(derOid("2.16.840.1.101.3.4.3.17")), // id-ml-dsa-44 (RFC 9881)
			spkiKeyBytes: new Uint8Array(1312).fill(0x55),
			sigAlg: derSeq(derOid("1.3.6.1.5.5.7.6.67")), // id-alg-mtcProof
			sigBytes: mtcProofWire,
			isCa: false,
			sanDns: ["pqc.example.com"],
		});

		const parsedMtc = await parseX509Certificate(mtcDer, {
			now: new Date("2026-12-08T00:00:00Z"),
		});
		expect(parsedMtc.publicKey.algorithmName).toBe("ML-DSA-44");
		expect(parsedMtc.publicKey.quantumCategory).toBe("pqc");
		expect(parsedMtc.signature.isMtcProof).toBe(true);
		expect(parsedMtc.signature.mtcProof?.mode).toBe("standalone");
		expect(parsedMtc.signature.mtcProof?.inclusionProofHashes).toBe(5);
		expect(parsedMtc.signature.mtcProof?.cosigners.map((c) => c.operatorName)).toEqual([
			"TrustAsia",
			"DigiCert, Inc.",
		]);
		expect(parsedMtc.certPqcStatus).toBe("ready");
	});
});

describe("3. TLS 1.3 Hybrid X25519MLKEM768 Key Schedule & Multi-Record Buffer", () => {
	it("completes RFC 10024 X25519MLKEM768 shared secret derivation and RFC 8446 AES-256-GCM record decryption", async () => {
		const clientKeys = await generateInitialClientKeyShares(true);
		expect(clientKeys.x25519Mlkem768OfferBytes.length).toBe(1216);

		// Simulate TLS 1.3 server encapsulating to client's X25519MLKEM768 share
		const clientEk = clientKeys.x25519Mlkem768OfferBytes.subarray(0, 1184);
		const clientX25519 = clientKeys.x25519Mlkem768OfferBytes.subarray(1184, 1216);
		const mlkemEnc = ml_kem768.encapsulate(clientEk);

		const serverX25519Kp = (await crypto.subtle.generateKey({ name: "X25519" }, true, [
			"deriveBits",
		])) as CryptoKeyPair;
		const serverX25519Pub = new Uint8Array(
			(await crypto.subtle.exportKey("raw", serverX25519Kp.publicKey)) as ArrayBuffer,
		);
		const importedClientX = await crypto.subtle.importKey("raw", clientX25519, { name: "X25519" }, false, []);
		const serverX25519Ss = new Uint8Array(
			await crypto.subtle.deriveBits(
				{ name: "X25519", public: importedClientX } as unknown as SubtleCryptoDeriveKeyAlgorithm,
				serverX25519Kp.privateKey,
				256,
			),
		);

		const serverShare = new Uint8Array(1120);
		serverShare.set(mlkemEnc.cipherText, 0);
		serverShare.set(serverX25519Pub, 1088);

		const clientDerivedSs = await computeTls13SharedSecret(0x11ec, serverShare, clientKeys);
		const expectedServerSs = new Uint8Array(64);
		expectedServerSs.set(mlkemEnc.sharedSecret, 0);
		expectedServerSs.set(serverX25519Ss, 32);
		expect(clientDerivedSs).toEqual(expectedServerSs);

		// Encrypt a simulated TLS 1.3 Handshake record with trailing padding on the server side
		const transcript = [new Uint8Array([1, 2, 3, 4]), new Uint8Array([2, 3, 4, 5])];
		const decryptor = await Tls13ServerRecordDecryptor.create({
			hashName: "SHA-384",
			keyBytesLen: 32,
			sharedSecret: clientDerivedSs,
			transcriptMessages: transcript,
		});

		// Re-derive the exact same key/iv to encrypt record #0
		const zeros = new Uint8Array(48);
		const hmacImport = (raw: Uint8Array) =>
			crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-384" }, false, ["sign"]);
		const early = new Uint8Array(await crypto.subtle.sign("HMAC", await hmacImport(zeros), zeros));
		const emptyHash = new Uint8Array(await crypto.subtle.digest("SHA-384", new Uint8Array(0)));
		const derived = await hkdfExpandLabel("SHA-384", early, "derived", emptyHash, 48);
		const hsSecret = new Uint8Array(
			await crypto.subtle.sign("HMAC", await hmacImport(derived), expectedServerSs),
		);
		const trHash = new Uint8Array(
			await crypto.subtle.digest("SHA-384", new Uint8Array([1, 2, 3, 4, 2, 3, 4, 5])),
		);
		const sHs = await hkdfExpandLabel("SHA-384", hsSecret, "s hs traffic", trHash, 48);
		const rawKey = await hkdfExpandLabel("SHA-384", sHs, "key", new Uint8Array(0), 32);
		const iv = await hkdfExpandLabel("SHA-384", sHs, "iv", new Uint8Array(0), 12);
		const encKey = await crypto.subtle.importKey("raw", rawKey, { name: "AES-GCM" }, false, [
			"encrypt",
		]);

		// Inner plaintext: [0x08, 0x00, 0x00, 0x02, 0x00, 0x00] + innerContentType(0x16) + 3 bytes 0x00 padding
		const innerPlain = new Uint8Array([0x08, 0x00, 0x00, 0x02, 0x00, 0x00, 0x16, 0x00, 0x00, 0x00]);
		const ctLen = innerPlain.length + 16;
		const hdr = new Uint8Array([0x17, 0x03, 0x03, (ctLen >> 8) & 0xff, ctLen & 0xff]);
		const ct = new Uint8Array(
			await crypto.subtle.encrypt(
				{ name: "AES-GCM", iv, additionalData: hdr, tagLength: 128 },
				encKey,
				innerPlain,
			),
		);

		const dec = await decryptor.decryptRecord(hdr, ct);
		expect(dec.innerContentType).toBe(0x16);
		expect(Array.from(dec.content)).toEqual([0x08, 0x00, 0x00, 0x02, 0x00, 0x00]);
	});

	it("handles multi-chunk appends and enforces max-byte DoS ceiling in GrowableByteBuffer", () => {
		const buf = new GrowableByteBuffer(16, 64);
		buf.append(new Uint8Array(12).fill(1));
		expect(buf.consumeCopy(8).length).toBe(8);
		buf.append(new Uint8Array(30).fill(2));
		expect(buf.available).toBe(34);
		expect(() => buf.append(new Uint8Array(30))).toThrow(/exceeded maximum allowed size/);
	});
});

describe("4. All 4 Report Requirements & Chrome March 15, 2027 Policy Edge Cases", () => {
	const ecP256SpkiAlg = derSeq(derOid("1.2.840.10045.2.1"), derOid("1.2.840.10045.3.1.7"));
	const ecP384SpkiAlg = derSeq(derOid("1.2.840.10045.2.1"), derOid("1.3.132.0.34"));
	const ecdsaSha256Alg = derSeq(derOid("1.2.840.10045.4.3.2"));
	const ecdsaSha384Alg = derSeq(derOid("1.2.840.10045.4.3.3"));

	// 256-bit (r, s) ECDSA signature vs 384-bit (r, s) ECDSA signature
	const sig256 = derSeq(
		derWrap(0x02, new Uint8Array(32).fill(0x7f)),
		derWrap(0x02, new Uint8Array(32).fill(0x6a)),
	);
	const sig384 = derSeq(
		derWrap(0x02, new Uint8Array(48).fill(0x7f)),
		derWrap(0x02, new Uint8Array(48).fill(0x6a)),
	);

	it("flags sites chaining to an omitted ECDSA P-256 Root CA (Amazon Root CA 3) — fixing the omitted-root blind spot", async () => {
		const amazonRoot3Dn = buildDn([
			["2.5.4.6", "US"],
			["2.5.4.10", "Amazon"],
			["2.5.4.3", "Amazon Root CA 3"],
		]);
		const intermediateDn = buildDn([
			["2.5.4.6", "US"],
			["2.5.4.10", "Amazon"],
			["2.5.4.3", "Amazon P384 SubCA"],
		]);
		const leafDn = buildDn([["2.5.4.3", "shop.example.com"]]);

		// Even if Leaf & Intermediate use P-384, chaining to omitted Amazon Root CA 3 (P-256) MUST be flagged!
		const leafDer = buildSyntheticCertDer({
			issuer: intermediateDn,
			subject: leafDn,
			notAfter: "20270420000000Z", // Lives past March 15, 2027!
			spkiAlg: ecP384SpkiAlg,
			spkiKeyBytes: new Uint8Array(97).fill(0x04),
			sigAlg: ecdsaSha384Alg,
			sigBytes: sig384,
			isCa: false,
			sanDns: ["shop.example.com"],
		});
		const interDer = buildSyntheticCertDer({
			issuer: amazonRoot3Dn,
			subject: intermediateDn,
			spkiAlg: ecP384SpkiAlg,
			spkiKeyBytes: new Uint8Array(97).fill(0x04),
			sigAlg: ecdsaSha256Alg,
			sigBytes: sig256,
			isCa: true,
		});

		const wire = [
			await parseX509Certificate(leafDer, { index: 0 }),
			await parseX509Certificate(interDer, { index: 1 }),
		];
		const fullChain = await buildCompleteCertificateChain(wire, { enableAiaFetch: false });
		expect(fullChain.length).toBe(3);
		expect(fullChain[2].source).toBe("chrome-root-store");
		expect(fullChain[2].commonName).toBe("Amazon Root CA 3");
		expect(fullChain[2].publicKey.isP256).toBe(true);

		const report = buildPqcReadinessReport({
			hostname: "shop.example.com",
			port: 443,
			isIpLiteral: false,
			inspectionMode: "direct-tls",
			inspectionNote: null,
			certificates: fullChain,
			tls: makeMockTlsTelemetry(),
			dns: MOCK_DNS,
			durationMs: 25,
			now: new Date("2026-12-08T00:00:00Z"),
		});

		expect(report.chromeP256Policy.affected).toBe(true);
		expect(report.p256CaWarning).toBe(true);
		expect(report.chromeP256Policy.currentCertLivesPastDeadline).toBe(true);
		expect(report.chromeP256Policy.impactedCaCertificates[0].commonName).toBe("Amazon Root CA 3");
	});

	it("marks P-256 Leaf + P-384 Intermediate (YE2) + P-384 Root (ISRG Root X2) as NOT AFFECTED on March 15, 2027 while surfacing Leaf P-256 advisory", async () => {
		const isrgX2Dn = buildDn([
			["2.5.4.6", "US"],
			["2.5.4.10", "Internet Security Research Group"],
			["2.5.4.3", "ISRG Root X2"],
		]);
		const ye2Dn = buildDn([
			["2.5.4.6", "US"],
			["2.5.4.10", "Let's Encrypt"],
			["2.5.4.3", "YE2"],
		]);

		const leaf = await parseX509Certificate(b64ToBytes(REAL_YE2_P384_ISSUED_LEAF_B64), {
			now: new Date("2026-12-08T00:00:00Z"),
		});
		const ye2Inter = await parseX509Certificate(
			buildSyntheticCertDer({
				issuer: isrgX2Dn,
				subject: ye2Dn,
				spkiAlg: ecP384SpkiAlg,
				spkiKeyBytes: new Uint8Array(97).fill(0x04),
				sigAlg: ecdsaSha384Alg,
				sigBytes: sig384,
				isCa: true,
			}),
			{ index: 1, now: new Date("2026-12-08T00:00:00Z") },
		);

		const fullChain = await buildCompleteCertificateChain([leaf, ye2Inter], {
			enableAiaFetch: false,
			now: new Date("2026-12-08T00:00:00Z"),
		});
		expect(fullChain.length).toBe(3);
		expect(fullChain[2].commonName).toBe("ISRG Root X2");

		const report = buildPqcReadinessReport({
			hostname: "cloudflare.com",
			port: 443,
			isIpLiteral: false,
			inspectionMode: "direct-tls",
			inspectionNote: null,
			certificates: fullChain,
			tls: makeMockTlsTelemetry(),
			dns: MOCK_DNS,
			durationMs: 18,
			now: new Date("2026-12-08T00:00:00Z"),
		});

		expect(report.chromeP256Policy.affected).toBe(false);
		expect(report.chromeP256Policy.verdict).toBe("not-affected");
		expect(report.p256CaWarning).toBe(false);
		expect(report.chromeP256Policy.leafUsesP256Key).toBe(true);
		expect(report.chromeP256Policy.caChainIsCnsa10Compliant).toBe(true);
		expect(report.leafPqc.isPqcReady).toBe(false);
		expect(report.chainPqc.isAllPqcReady).toBe(false);
		expect(report.overallTier).toBe("tier-2-kex-pqc-only");
	});

	it("short-circuits at direct Chrome Root Store trust anchors even when sent as a cross-signed certificate", async () => {
		const isrgX2Dn = buildDn([
			["2.5.4.6", "US"],
			["2.5.4.10", "Internet Security Research Group"],
			["2.5.4.3", "ISRG Root X2"],
		]);
		const legacyCrossSignerP256Dn = buildDn([
			["2.5.4.6", "US"],
			["2.5.4.10", "Legacy Cross Signer"],
			["2.5.4.3", "Legacy P256 Root"],
		]);
		const ye2Dn = buildDn([
			["2.5.4.6", "US"],
			["2.5.4.10", "Let's Encrypt"],
			["2.5.4.3", "YE2"],
		]);

		const leaf = await parseX509Certificate(b64ToBytes(REAL_YE2_P384_ISSUED_LEAF_B64), {
			now: new Date("2026-12-08T00:00:00Z"),
		});
		const ye2Inter = await parseX509Certificate(
			buildSyntheticCertDer({
				issuer: isrgX2Dn,
				subject: ye2Dn,
				spkiAlg: ecP384SpkiAlg,
				spkiKeyBytes: new Uint8Array(97).fill(0x04),
				sigAlg: ecdsaSha384Alg,
				sigBytes: sig384,
				isCa: true,
			}),
			{ index: 1 },
		);
		// Server sends ISRG Root X2 cross-signed by a legacy P-256 CA for ancient non-Chrome clients
		const crossSignedIsrgX2 = await parseX509Certificate(
			buildSyntheticCertDer({
				issuer: legacyCrossSignerP256Dn,
				subject: isrgX2Dn,
				spkiAlg: ecP384SpkiAlg,
				spkiKeyBytes: new Uint8Array(97).fill(0x04),
				sigAlg: ecdsaSha256Alg,
				sigBytes: sig256,
				isCa: true,
			}),
			{ index: 2 },
		);

		const chain = await buildCompleteCertificateChain([leaf, ye2Inter, crossSignedIsrgX2], {
			enableAiaFetch: false,
		});
		// Must short-circuit at ISRG Root X2 (length 3, role "root") without traversing to Legacy P256 Root!
		expect(chain.length).toBe(3);
		expect(chain[2].role).toBe("root");
		expect(chain[2].commonName).toBe("ISRG Root X2");

		const report = buildPqcReadinessReport({
			hostname: "cloudflare.com",
			port: 443,
			isIpLiteral: false,
			inspectionMode: "direct-tls",
			inspectionNote: null,
			certificates: chain,
			tls: makeMockTlsTelemetry(),
			dns: MOCK_DNS,
			durationMs: 10,
			now: new Date("2026-12-08T00:00:00Z"),
		});
		expect(report.chromeP256Policy.affected).toBe(false);
		expect(report.chromeP256Policy.caChainIsCnsa10Compliant).toBe(true);
	});

	it("reports Tier 3 Full End-to-End PQC Ready when TLS 1.3 X25519MLKEM768 + full ML-DSA X.509 chain is presented", async () => {
		const mldsa65Alg = derSeq(derOid("2.16.840.1.101.3.4.3.18")); // ML-DSA-65
		const mldsa87Alg = derSeq(derOid("2.16.840.1.101.3.4.3.19")); // ML-DSA-87
		const rootDn = buildDn([["2.5.4.3", "Quantum Root G1"]]);
		const interDn = buildDn([["2.5.4.3", "Quantum Issuing CA G1"]]);
		const leafDn = buildDn([["2.5.4.3", "quantum.example.org"]]);

		const leaf = await parseX509Certificate(
			buildSyntheticCertDer({
				issuer: interDn,
				subject: leafDn,
				notBefore: "20261201000000Z",
				notAfter: "20261230000000Z",
				spkiAlg: mldsa65Alg,
				spkiKeyBytes: new Uint8Array(1952).fill(0x11),
				sigAlg: mldsa65Alg,
				sigBytes: new Uint8Array(3309).fill(0x22),
				isCa: false,
				sanDns: ["quantum.example.org"],
			}),
			{ index: 0, now: new Date("2026-12-08T00:00:00Z") },
		);
		const inter = await parseX509Certificate(
			buildSyntheticCertDer({
				issuer: rootDn,
				subject: interDn,
				spkiAlg: mldsa65Alg,
				spkiKeyBytes: new Uint8Array(1952).fill(0x33),
				sigAlg: mldsa87Alg,
				sigBytes: new Uint8Array(4627).fill(0x44),
				isCa: true,
			}),
			{ index: 1, now: new Date("2026-12-08T00:00:00Z") },
		);
		const root = await parseX509Certificate(
			buildSyntheticCertDer({
				issuer: rootDn,
				subject: rootDn,
				spkiAlg: mldsa87Alg,
				spkiKeyBytes: new Uint8Array(2592).fill(0x55),
				sigAlg: mldsa87Alg,
				sigBytes: new Uint8Array(4627).fill(0x66),
				isCa: true,
			}),
			{ index: 2, now: new Date("2026-12-08T00:00:00Z") },
		);

		const chain = await buildCompleteCertificateChain([leaf, inter, root], {
			enableAiaFetch: false,
		});
		const report = buildPqcReadinessReport({
			hostname: "quantum.example.org",
			port: 443,
			isIpLiteral: false,
			inspectionMode: "direct-tls",
			inspectionNote: null,
			certificates: chain,
			tls: makeMockTlsTelemetry({
				handshakeSignatureSchemeCode: 0x0905,
				handshakeSignatureSchemeName: "mldsa65",
				handshakeSignatureIsPqc: true,
			}),
			dns: MOCK_DNS,
			durationMs: 12,
			now: new Date("2026-12-08T00:00:00Z"),
		});

		expect(report.leafPqc.isPqcReady).toBe(true);
		expect(report.chainPqc.isAllPqcReady).toBe(true);
		expect(report.chainPqc.pqcReadyCertificates).toBe(3);
		expect(report.chromeP256Policy.affected).toBe(false);
		expect(report.overallTier).toBe("tier-3-full-pqc");
	});
});

describe("5. Cloudflare Worker HTTP Routes, 5-Tab Visual UI & CSP Security", () => {
	it("serves CSP-nonce-protected 5-tab visual UI with valid inline JS and zero inline style/event violations", async () => {
		const req = new IncomingRequest("https://pqc-ready.example.workers.dev/");
		const ctx = createExecutionContext();
		const res = await worker.fetch(req, env, ctx);
		await waitOnExecutionContext(ctx);

		expect(res.status).toBe(200);
		expect(res.headers.get("X-Frame-Options")).toBe("DENY");
		expect(res.headers.get("X-Content-Type-Options")).toBe("nosniff");
		const csp = res.headers.get("Content-Security-Policy") ?? "";
		expect(csp).toContain("script-src 'nonce-");
		expect(csp).toContain("style-src 'nonce-");

		const html = await res.text();
		expect(html).toContain("keeping-https-connections-safe-in-chrome");
		expect(html).toContain('role="tablist"');
		expect(html).toContain('data-tab="overview"');
		expect(html).toContain('data-tab="visual"');
		expect(html).toContain('data-tab="technical"');
		expect(html).toContain('data-tab="chain"');
		expect(html).toContain('data-tab="raw"');
		expect(html).toContain('id="donutSvgBox"');
		expect(html).toContain('id="pieSvgBox"');
		expect(html).toContain('id="flowTrack"');
		expect(html).toContain('id="timelineSvgBox"');
		expect(html).toContain('id="complianceMatrix"');

		// Verify strict CSP compliance: no inline style="..." or onclick="..." attributes
		expect(html).not.toMatch(/\sstyle="/i);
		expect(html).not.toMatch(/\son(?:click|load|error|mouseover)="/i);

		// Verify embedded client JS has zero syntax errors and zero `.style.` CSP-breaking mutations
		const scriptMatch = /<script nonce="[^"]+">([\s\S]+?)<\/script>/.exec(html);
		expect(scriptMatch).not.toBeNull();
		const scriptBody = scriptMatch![1];
		expect(() => new Function(scriptBody)).not.toThrow();
		expect(scriptBody).not.toContain(".style.");
	});

	it("enforces HTTP methods, input validation, and SSRF guards on /api/check", async () => {
		const postRes = await SELF.fetch("https://example.com/api/check?host=google.com", {
			method: "POST",
		});
		expect(postRes.status).toBe(405);

		const emptyRes = await SELF.fetch("https://example.com/api/check?host=");
		expect(emptyRes.status).toBe(400);

		const ssrfLoopback = await SELF.fetch("https://example.com/api/check?host=https://127.0.0.1");
		expect(ssrfLoopback.status).toBe(403);

		const ssrfMetadata = await SELF.fetch(
			"https://example.com/api/check?host=http://169.254.169.254/latest",
		);
		expect(ssrfMetadata.status).toBe(403);

		const headRoot = await SELF.fetch("https://example.com/", { method: "HEAD" });
		expect(headRoot.status).toBe(204);
	});
});

describe("6. Cloudflare Container TCP Relay Protocol", () => {
	function createMockRelaySocket(serverReplies: Uint8Array[]) {
		const written: Uint8Array[] = [];
		let closed = false;
		let idx = 0;
		const readable = new ReadableStream<Uint8Array>({
			pull(controller) {
				if (idx < serverReplies.length) {
					controller.enqueue(serverReplies[idx++]);
				} else {
					controller.close();
				}
			},
		});
		const writable = new WritableStream<Uint8Array>({
			write(chunk) {
				written.push(chunk);
			},
		});
		return {
			written,
			get closedFlag() {
				return closed;
			},
			socket: {
				readable,
				writable,
				opened: Promise.resolve({}),
				closed: Promise.resolve(),
				async close() {
					closed = true;
				},
			},
		};
	}

	it("returns original socket on clean OK\\n status line", async () => {
		const mock = createMockRelaySocket([new TextEncoder().encode("OK\n")]);
		const relayed = await performRelayConnectHandshake(
			mock.socket,
			"104.18.26.7",
			443,
			Date.now() + 2000,
		);
		expect(relayed).toBe(mock.socket);
		expect(new TextDecoder().decode(mock.written[0])).toBe("CONNECT 104.18.26.7 443\n");
	});

	it("preserves trailing TLS record bytes coalesced into the same packet as OK\\n", async () => {
		const coalesced = new Uint8Array([0x4f, 0x4b, 0x0a, 0x16, 0x03, 0x03, 0x00, 0x02]);
		const tail = new Uint8Array([0xaa, 0xbb]);
		const mock = createMockRelaySocket([coalesced, tail]);

		const relayed = await performRelayConnectHandshake(
			mock.socket,
			"104.16.132.229",
			443,
			Date.now() + 2000,
		);
		const reader = relayed.readable.getReader();
		const first = await reader.read();
		const second = await reader.read();
		expect(Array.from(first.value ?? [])).toEqual([0x16, 0x03, 0x03, 0x00, 0x02]);
		expect(Array.from(second.value ?? [])).toEqual([0xaa, 0xbb]);
		reader.releaseLock();
	});

	it("rejects and closes socket when container relay returns ERR", async () => {
		const mock = createMockRelaySocket([new TextEncoder().encode("ERR blocked_address\n")]);
		await expect(
			performRelayConnectHandshake(mock.socket, "127.0.0.1", 443, Date.now() + 2000),
		).rejects.toThrow(/ERR blocked_address/);
		expect(mock.closedFlag).toBe(true);
	});
});
