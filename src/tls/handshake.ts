import { connect } from "cloudflare:sockets";
import { decodeRelativeOid } from "../asn1/der";
import type { ParsedCertificate, TlsHandshakeTelemetry } from "../types";
import { parseX509Certificate } from "../x509/parser";
import { buildTlsClientHello } from "./client-hello";
import {
	HELLO_RETRY_REQUEST_RANDOM,
	TLS_ALERT_DESCRIPTIONS,
	TLS_CIPHER_SUITES,
	TLS_EXT,
	TLS_HANDSHAKE_TYPE,
	TLS_NAMED_GROUPS,
	TLS_RECORD_TYPE,
	TLS_SIGNATURE_SCHEMES,
} from "./constants";
import {
	buildHrrSyntheticMessageHash,
	computeTls13SharedSecret,
	generateHrrKeyShareForGroup,
	generateInitialClientKeyShares,
	Tls13ServerRecordDecryptor,
} from "./key-schedule";

const HANDSHAKE_TIMEOUT_MS = 6_000;
const MAX_STREAM_BYTES = 160 * 1024; // 160 KB cap for DoS protection (comfortably fits 25+ KB PQC chains)
const MAX_TLS_RECORD_LEN = 18_432; // RFC 8446 max TLSCiphertext is 16384 + 256 (generous 18 KB ceiling)

export class CloudflareSocketRestrictedError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "CloudflareSocketRestrictedError";
	}
}

export interface LiveTlsInspectionResult {
	wireCertificates: ParsedCertificate[];
	telemetry: TlsHandshakeTelemetry;
}

export interface TlsSocketLike {
	readable: ReadableStream<Uint8Array>;
	writable: WritableStream<Uint8Array>;
	opened: Promise<unknown>;
	closed: Promise<unknown>;
	close(): Promise<void>;
}

export type TlsSocketOpener = (
	hostname: string,
	port: number,
	deadlineMs: number,
) => Promise<TlsSocketLike>;

/**
 * Amortized-O(1) linear growable byte buffer avoiding O(N^2) per-chunk reallocations.
 */
export class GrowableByteBuffer {
	private buf: Uint8Array;
	private readPos = 0;
	private writePos = 0;
	private totalAppended = 0;
	private readonly maxTotalBytes: number;

	constructor(initialCapacity = 8192, maxTotalBytes = MAX_STREAM_BYTES) {
		this.buf = new Uint8Array(initialCapacity);
		this.maxTotalBytes = maxTotalBytes;
	}

	get available(): number {
		return this.writePos - this.readPos;
	}

	append(chunk: Uint8Array): void {
		if (chunk.length === 0) return;
		this.totalAppended += chunk.length;
		if (this.totalAppended > this.maxTotalBytes) {
			throw new Error(`TLS stream exceeded maximum allowed size (${this.maxTotalBytes} bytes)`);
		}

		if (this.writePos + chunk.length > this.buf.length) {
			const unread = this.available;
			if (unread + chunk.length <= this.buf.length) {
				// Compact in-place without allocating
				this.buf.copyWithin(0, this.readPos, this.writePos);
				this.readPos = 0;
				this.writePos = unread;
			} else {
				let nextCap = this.buf.length * 2;
				while (nextCap < unread + chunk.length) nextCap *= 2;
				const next = new Uint8Array(nextCap);
				next.set(this.buf.subarray(this.readPos, this.writePos), 0);
				this.buf = next;
				this.readPos = 0;
				this.writePos = unread;
			}
		}

		this.buf.set(chunk, this.writePos);
		this.writePos += chunk.length;
	}

	peek(length: number): Uint8Array {
		if (this.available < length) {
			throw new Error("Buffer underflow on peek");
		}
		return this.buf.subarray(this.readPos, this.readPos + length);
	}

	consumeCopy(length: number): Uint8Array {
		if (this.available < length) {
			throw new Error("Buffer underflow on consume");
		}
		const copy = this.buf.slice(this.readPos, this.readPos + length);
		this.readPos += length;
		if (this.readPos === this.writePos) {
			this.readPos = 0;
			this.writePos = 0;
		}
		return copy;
	}
}

/**
 * Inspect a live TLS server on `hostname:port`, attempting a full 1-RTT Post-Quantum TLS 1.3
 * handshake (`X25519MLKEM768` + `ML-DSA` + `trust_anchors`) first, and automatically diagnosing
 * PQ large-ClientHello middlebox intolerance via a compact classical retry if needed.
 */
export async function inspectLiveTlsServer(
	hostname: string,
	port: number,
	isIpLiteral: boolean,
	now = new Date(),
	isCloudflareEdge = false,
	customSocketOpener?: TlsSocketOpener,
): Promise<LiveTlsInspectionResult> {
	try {
		return await runSingleTlsHandshakeAttempt({
			hostname,
			port,
			isIpLiteral,
			includePqc: true,
			pqIntoleranceFallback: false,
			now,
			isCloudflareEdge,
			customSocketOpener,
		});
	} catch (err: unknown) {
		if (err instanceof CloudflareSocketRestrictedError) {
			throw err;
		}
		if (!customSocketOpener && isCloudflareDisallowedAddressError(err, isCloudflareEdge)) {
			const msg = err instanceof Error ? err.message : String(err);
			throw new CloudflareSocketRestrictedError(msg);
		}

		// Retry once with a compact 1-packet classical ClientHello to distinguish dead/non-TLS servers
		// from middleboxes or legacy TLS stacks intolerant of >1.2 KB Post-Quantum ClientHellos (tldr.fail).
		try {
			return await runSingleTlsHandshakeAttempt({
				hostname,
				port,
				isIpLiteral,
				includePqc: false,
				pqIntoleranceFallback: true,
				now,
				isCloudflareEdge,
				customSocketOpener,
			});
		} catch (retryErr: unknown) {
			if (retryErr instanceof CloudflareSocketRestrictedError) {
				throw retryErr;
			}
			// Surface the original primary error if both PQ and classical handshakes failed
			throw err;
		}
	}
}

function isCloudflareDisallowedAddressError(err: unknown, isCloudflareEdge = false): boolean {
	const msg = (err instanceof Error ? err.message : String(err)).toLowerCase();
	if (
		msg.includes("cannot connect to the specified address") ||
		msg.includes("proxy request failed") ||
		msg.includes("tcp loop detected") ||
		msg.includes("disallowed") ||
		msg.includes("cloudflare ip")
	) {
		return true;
	}
	// Production Workers frequently surfaces blocked Cloudflare-IP socket aborts as "Stream was cancelled."
	if (isCloudflareEdge && msg.includes("stream was cancelled")) {
		return true;
	}
	return false;
}

interface HandshakeAttemptParams {
	hostname: string;
	port: number;
	isIpLiteral: boolean;
	includePqc: boolean;
	pqIntoleranceFallback: boolean;
	now: Date;
	isCloudflareEdge: boolean;
	customSocketOpener?: TlsSocketOpener;
}

async function runSingleTlsHandshakeAttempt(
	params: HandshakeAttemptParams,
): Promise<LiveTlsInspectionResult> {
	const deadline = Date.now() + HANDSHAKE_TIMEOUT_MS;

	const awaitWithDeadline = async <T>(promise: Promise<T>, label: string): Promise<T> => {
		const remaining = deadline - Date.now();
		if (remaining <= 0) {
			throw new Error(`${label} timed out after ${HANDSHAKE_TIMEOUT_MS}ms`);
		}
		let timerId: ReturnType<typeof setTimeout> | undefined;
		try {
			return await Promise.race([
				promise,
				new Promise<never>((_, reject) => {
					timerId = setTimeout(
						() => reject(new Error(`${label} timed out after ${HANDSHAKE_TIMEOUT_MS}ms`)),
						remaining,
					);
				}),
			]);
		} finally {
			if (timerId !== undefined) clearTimeout(timerId);
		}
	};

	let socket: TlsSocketLike;
	if (params.customSocketOpener) {
		socket = await awaitWithDeadline(
			params.customSocketOpener(params.hostname, params.port, deadline),
			"Container relay connect",
		);
		socket.closed.catch(() => {});
	} else {
		const directSocket = connect(
			{ hostname: params.hostname, port: params.port },
			{ secureTransport: "off", allowHalfOpen: false },
		);
		// Prevent unhandled-rejection noise when workerd aborts restricted outbound sockets
		directSocket.closed.catch(() => {});

		// Await TCP connection establishment BEFORE acquiring streams so workerd surfaces
		// the true socket error (e.g. Cloudflare IP restriction / TCP Loop) instead of "Stream was cancelled."
		try {
			await awaitWithDeadline(directSocket.opened, "TCP connect");
		} catch (openErr: unknown) {
			try {
				await directSocket.close();
			} catch {
				// ignore
			}
			if (
				params.isCloudflareEdge ||
				isCloudflareDisallowedAddressError(openErr, params.isCloudflareEdge)
			) {
				const msg = openErr instanceof Error ? openErr.message : String(openErr);
				throw new CloudflareSocketRestrictedError(msg);
			}
			throw openErr;
		}
		socket = directSocket;
	}

	const writer = socket.writable.getWriter();
	const reader = socket.readable.getReader();

	const netBuf = new GrowableByteBuffer(8192, MAX_STREAM_BYTES);
	const hsBuf = new GrowableByteBuffer(16384, MAX_STREAM_BYTES);

	const readNextChunk = async (): Promise<Uint8Array> => {
		const result = await awaitWithDeadline(reader.read(), "TLS handshake");
		if (result.done || !result.value) {
			throw new Error("Connection closed by peer before TLS Certificate message");
		}
		return result.value;
	};

	const readNextTlsRecord = async (): Promise<{
		contentType: number;
		header: Uint8Array;
		payload: Uint8Array;
	}> => {
		while (netBuf.available < 5) {
			netBuf.append(await readNextChunk());
		}
		const hdrPreview = netBuf.peek(5);
		const contentType = hdrPreview[0];
		const recordLen = (hdrPreview[3] << 8) | hdrPreview[4];

		if (
			contentType !== TLS_RECORD_TYPE.CHANGE_CIPHER_SPEC &&
			contentType !== TLS_RECORD_TYPE.ALERT &&
			contentType !== TLS_RECORD_TYPE.HANDSHAKE &&
			contentType !== TLS_RECORD_TYPE.APPLICATION_DATA
		) {
			throw new Error(`Invalid TLS record content type (0x${contentType.toString(16)})`);
		}
		if (recordLen > MAX_TLS_RECORD_LEN) {
			throw new Error(`Oversized TLS record (${recordLen} bytes)`);
		}

		while (netBuf.available < 5 + recordLen) {
			netBuf.append(await readNextChunk());
		}
		const header = netBuf.consumeCopy(5);
		const payload = netBuf.consumeCopy(recordLen);
		return { contentType, header, payload };
	};

	const readNextHandshakeMessage = async (
		decryptor: Tls13ServerRecordDecryptor | null,
	): Promise<{ hsType: number; body: Uint8Array; rawHandshake: Uint8Array }> => {
		while (true) {
			if (hsBuf.available >= 4) {
				const hdr = hsBuf.peek(4);
				const hsType = hdr[0];
				const hsLen = (hdr[1] << 16) | (hdr[2] << 8) | hdr[3];
				if (hsLen > MAX_STREAM_BYTES) {
					throw new Error(`Oversized TLS handshake message (${hsLen} bytes)`);
				}
				if (hsBuf.available >= 4 + hsLen) {
					const rawHandshake = hsBuf.consumeCopy(4 + hsLen);
					return {
						hsType,
						body: rawHandshake.subarray(4),
						rawHandshake,
					};
				}
			}

			const rec = await readNextTlsRecord();
			if (rec.contentType === TLS_RECORD_TYPE.CHANGE_CIPHER_SPEC) {
				// Ignore TLS 1.2 / TLS 1.3 middlebox compatibility CCS records
				continue;
			}
			if (rec.contentType === TLS_RECORD_TYPE.ALERT) {
				const desc = rec.payload[1] ?? 0;
				const name = TLS_ALERT_DESCRIPTIONS[desc] ?? `code_${desc}`;
				throw new Error(`TLS Alert received from server: ${name} (${desc})`);
			}
			if (rec.contentType === TLS_RECORD_TYPE.HANDSHAKE) {
				if (decryptor !== null) {
					throw new Error("Unexpected unencrypted Handshake record after TLS 1.3 ServerHello");
				}
				hsBuf.append(rec.payload);
				continue;
			}
			if (rec.contentType === TLS_RECORD_TYPE.APPLICATION_DATA) {
				if (!decryptor) {
					throw new Error("Unexpected TLS ApplicationData record before cipher negotiation");
				}
				const dec = await decryptor.decryptRecord(rec.header, rec.payload);
				if (dec.innerContentType === TLS_RECORD_TYPE.ALERT) {
					const desc = dec.content[1] ?? 0;
					const name = TLS_ALERT_DESCRIPTIONS[desc] ?? `code_${desc}`;
					throw new Error(`Encrypted TLS 1.3 Alert received: ${name} (${desc})`);
				}
				if (dec.innerContentType === TLS_RECORD_TYPE.HANDSHAKE) {
					hsBuf.append(dec.content);
				}
			}
		}
	};

	try {
		const sessionId = crypto.getRandomValues(new Uint8Array(32));
		const clientKeys = await generateInitialClientKeyShares(params.includePqc);
		const initialShares = params.includePqc
			? [
					{ group: 0x11ec, publicKeyBytes: clientKeys.x25519Mlkem768OfferBytes },
					{ group: 0x001d, publicKeyBytes: clientKeys.x25519PublicBytes },
				]
			: [{ group: 0x001d, publicKeyBytes: clientKeys.x25519PublicBytes }];

		const ch1 = buildTlsClientHello({
			hostname: params.hostname,
			isIpLiteral: params.isIpLiteral,
			sessionId,
			includePqcGroups: params.includePqc,
			keyShares: initialShares,
			includeTrustAnchorsProbe: params.includePqc,
		});

		await writer.write(ch1.recordBytes);

		// 1. Read ServerHello (or HelloRetryRequest)
		let shMsg = await readNextHandshakeMessage(null);
		if (shMsg.hsType !== TLS_HANDSHAKE_TYPE.SERVER_HELLO) {
			throw new Error(`Expected ServerHello (2), received handshake type ${shMsg.hsType}`);
		}
		let parsedSh = parseServerHelloBody(shMsg.body);

		let helloRetryRequestUsed = false;
		let usesObsoleteDraftKyber = false;
		const transcript: Uint8Array[] = [ch1.handshakeBytes];

		// Handle TLS 1.3 HelloRetryRequest (RFC 8446 §4.1.4)
		if (parsedSh.negotiatedVersion === 0x0304 && parsedSh.isHelloRetryRequest) {
			helloRetryRequestUsed = true;
			const hrrGroup = parsedSh.hrrSelectedGroup;
			if (hrrGroup === null) {
				throw new Error("TLS 1.3 HelloRetryRequest missing selected key_share group");
			}
			if (hrrGroup === 0x6399 || hrrGroup === 0x639a) {
				usesObsoleteDraftKyber = true;
			}

			const cipherSpec = TLS_CIPHER_SUITES[parsedSh.cipherSuite];
			if (!cipherSpec?.tls13Hash) {
				throw new Error(`Unsupported TLS 1.3 cipher suite 0x${parsedSh.cipherSuite.toString(16)}`);
			}

			// Replace CH1 in transcript with synthetic message_hash(CH1) + HRR
			const syntheticHash = await buildHrrSyntheticMessageHash(
				cipherSpec.tls13Hash,
				ch1.handshakeBytes,
			);
			transcript.length = 0;
			transcript.push(syntheticHash, shMsg.rawHandshake);

			const targetGroup = usesObsoleteDraftKyber ? 0x001d : hrrGroup;
			const hrrShareBytes = await generateHrrKeyShareForGroup(targetGroup, clientKeys);
			if (!hrrShareBytes) {
				throw new Error(
					`Server requested unsupported HelloRetryRequest group 0x${hrrGroup.toString(16)}`,
				);
			}

			const ch2 = buildTlsClientHello({
				hostname: params.hostname,
				isIpLiteral: params.isIpLiteral,
				sessionId,
				includePqcGroups: params.includePqc && !usesObsoleteDraftKyber,
				supportedGroups: usesObsoleteDraftKyber ? [0x001d, 0x0017, 0x0018] : undefined,
				keyShares: [{ group: targetGroup, publicKeyBytes: hrrShareBytes }],
				includeTrustAnchorsProbe: params.includePqc,
			});

			// Middlebox compatibility ChangeCipherSpec + ClientHello2
			const dummyCcs = new Uint8Array([0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
			const combinedWrite = new Uint8Array(dummyCcs.length + ch2.recordBytes.length);
			combinedWrite.set(dummyCcs, 0);
			combinedWrite.set(ch2.recordBytes, dummyCcs.length);
			await writer.write(combinedWrite);

			transcript.push(ch2.handshakeBytes);
			shMsg = await readNextHandshakeMessage(null);
			if (shMsg.hsType !== TLS_HANDSHAKE_TYPE.SERVER_HELLO) {
				throw new Error(`Expected ServerHello after HRR, got ${shMsg.hsType}`);
			}
			parsedSh = parseServerHelloBody(shMsg.body);
			if (parsedSh.isHelloRetryRequest) {
				throw new Error("Server sent consecutive HelloRetryRequest messages");
			}
		}

		transcript.push(shMsg.rawHandshake);

		const cipherSpec = TLS_CIPHER_SUITES[parsedSh.cipherSuite];
		const cipherSuiteName =
			cipherSpec?.name ?? `0x${parsedSh.cipherSuite.toString(16).padStart(4, "0")}`;

		// --- Branch A: TLS 1.3 Encrypted Handshake ---
		if (parsedSh.negotiatedVersion === 0x0304) {
			if (!cipherSpec?.tls13Hash || !cipherSpec.tls13KeyBytes) {
				throw new Error(`Unsupported TLS 1.3 cipher suite ${cipherSuiteName}`);
			}
			if (parsedSh.keyShareGroup === null || !parsedSh.keyShareBytes) {
				throw new Error("TLS 1.3 ServerHello missing key_share extension");
			}

			const sharedSecret = await computeTls13SharedSecret(
				parsedSh.keyShareGroup,
				parsedSh.keyShareBytes,
				clientKeys,
			);
			const decryptor = await Tls13ServerRecordDecryptor.create({
				hashName: cipherSpec.tls13Hash,
				keyBytesLen: cipherSpec.tls13KeyBytes,
				sharedSecret,
				transcriptMessages: transcript,
			});

			let alpnProtocol: string | null = parsedSh.alpn;
			let ocspStapled = parsedSh.ocspExtPresent;
			let sctExtensionPresent = parsedSh.sctExtPresent;
			let serverAdvertisedTrustAnchorIds: string[] = [];
			let supportsTlsTrustAnchors = false;
			let rawCertDers: Uint8Array[] | null = null;
			let verifySchemeCode: number | null = null;

			// Read EncryptedExtensions -> [CertificateRequest] -> Certificate -> CertificateVerify
			for (let step = 0; step < 8; step++) {
				const msg = await readNextHandshakeMessage(decryptor);
				if (msg.hsType === TLS_HANDSHAKE_TYPE.ENCRYPTED_EXTENSIONS) {
					const ee = parseEncryptedExtensions(msg.body);
					if (ee.alpn) alpnProtocol = ee.alpn;
					if (ee.trustAnchorIds.length > 0) {
						serverAdvertisedTrustAnchorIds = ee.trustAnchorIds;
						supportsTlsTrustAnchors = true;
					}
				} else if (msg.hsType === TLS_HANDSHAKE_TYPE.CERTIFICATE) {
					const certParsed = parseTls13CertificateMessage(msg.body);
					rawCertDers = certParsed.certDers;
					if (certParsed.ocspStapled) ocspStapled = true;
					if (certParsed.sctPresent) sctExtensionPresent = true;
					if (certParsed.trustAnchorsConfirmed) supportsTlsTrustAnchors = true;
				} else if (msg.hsType === TLS_HANDSHAKE_TYPE.CERTIFICATE_VERIFY) {
					if (msg.body.length >= 2) {
						verifySchemeCode = (msg.body[0] << 8) | msg.body[1];
					}
					break; // We have both Certificate and CertificateVerify; close cleanly!
				} else if (msg.hsType === TLS_HANDSHAKE_TYPE.FINISHED) {
					break;
				}
			}

			if (!rawCertDers || rawCertDers.length === 0) {
				throw new Error("TLS 1.3 handshake did not include any server certificates");
			}

			const wireCertificates: ParsedCertificate[] = [];
			for (let i = 0; i < rawCertDers.length; i++) {
				wireCertificates.push(
					await parseX509Certificate(rawCertDers[i], {
						index: i,
						source: "tls-handshake",
						now: params.now,
					}),
				);
			}

			const groupSpec = TLS_NAMED_GROUPS[parsedSh.keyShareGroup];
			const groupCategory = groupSpec?.quantumCategory ?? "unknown";
			const sigSpec = verifySchemeCode !== null ? TLS_SIGNATURE_SCHEMES[verifySchemeCode] : undefined;

			return {
				wireCertificates,
				telemetry: {
					inspectedLiveSocket: true,
					protocolVersion: "TLS 1.3",
					protocolVersionCode: 0x0304,
					cipherSuiteCode: parsedSh.cipherSuite,
					cipherSuiteName,
					cipherIs256BitGroverResistant: cipherSpec.is256Bit,
					keyExchangeGroupCode: parsedSh.keyShareGroup,
					keyExchangeGroupName:
						groupSpec?.name ?? `0x${parsedSh.keyShareGroup.toString(16).padStart(4, "0")}`,
					keyExchangeQuantumCategory: groupCategory,
					isKeyExchangePqcReady: groupCategory === "pqc" || groupCategory === "hybrid-pqc",
					usesObsoleteDraftKyber: usesObsoleteDraftKyber || Boolean(groupSpec?.isObsoleteDraft),
					helloRetryRequestUsed,
					pqClientHelloIntoleranceDetected: params.pqIntoleranceFallback,
					handshakeSignatureSchemeCode: verifySchemeCode,
					handshakeSignatureSchemeName:
						sigSpec?.name ??
						(verifySchemeCode !== null
							? `0x${verifySchemeCode.toString(16).padStart(4, "0")}`
							: null),
					handshakeSignatureIsPqc: Boolean(sigSpec?.isPqc),
					alpnProtocol,
					ocspStapled,
					sctExtensionPresent,
					serverAdvertisedTrustAnchorIds,
					supportsTlsTrustAnchors,
				},
			};
		}

		// --- Branch B: Legacy TLS 1.2 (or TLS 1.0/1.1) Unencrypted Handshake ---
		let rawCertDers: Uint8Array[] | null = null;
		let tls12GroupCode: number | null = null;
		let tls12SigSchemeCode: number | null = null;

		for (let step = 0; step < 6; step++) {
			const msg = await readNextHandshakeMessage(null);
			if (msg.hsType === TLS_HANDSHAKE_TYPE.CERTIFICATE) {
				rawCertDers = parseTls12CertificateMessage(msg.body);
				// For static RSA TLS 1.2 suites (no ServerKeyExchange), stop right after Certificate
				if (!cipherSuiteName.includes("_ECDHE_")) {
					break;
				}
			} else if (msg.hsType === TLS_HANDSHAKE_TYPE.SERVER_KEY_EXCHANGE) {
				// ECDHE ServerKeyExchange: curve_type=named_curve(3), uint16 namedcurve, opaque point<1..255>, uint16 sigScheme
				if (msg.body.length >= 4 && msg.body[0] === 0x03) {
					tls12GroupCode = (msg.body[1] << 8) | msg.body[2];
					const pointLen = msg.body[3];
					const sigOffset = 4 + pointLen;
					if (sigOffset + 2 <= msg.body.length) {
						tls12SigSchemeCode = (msg.body[sigOffset] << 8) | msg.body[sigOffset + 1];
					}
				}
				break;
			} else if (msg.hsType === TLS_HANDSHAKE_TYPE.SERVER_HELLO_DONE) {
				break;
			}
		}

		if (!rawCertDers || rawCertDers.length === 0) {
			throw new Error("TLS 1.2 handshake did not include any server certificates");
		}

		const wireCertificates: ParsedCertificate[] = [];
		for (let i = 0; i < rawCertDers.length; i++) {
			wireCertificates.push(
				await parseX509Certificate(rawCertDers[i], {
					index: i,
					source: "tls-handshake",
					now: params.now,
				}),
			);
		}

		const protoLabel =
			parsedSh.negotiatedVersion === 0x0303
				? "TLS 1.2"
				: parsedSh.negotiatedVersion === 0x0302
					? "TLS 1.1"
					: parsedSh.negotiatedVersion === 0x0301
						? "TLS 1.0"
						: "Unknown";
		const groupSpec = tls12GroupCode !== null ? TLS_NAMED_GROUPS[tls12GroupCode] : undefined;
		const sigSpec = tls12SigSchemeCode !== null ? TLS_SIGNATURE_SCHEMES[tls12SigSchemeCode] : undefined;

		return {
			wireCertificates,
			telemetry: {
				inspectedLiveSocket: true,
				protocolVersion: protoLabel,
				protocolVersionCode: parsedSh.negotiatedVersion,
				cipherSuiteCode: parsedSh.cipherSuite,
				cipherSuiteName,
				cipherIs256BitGroverResistant: Boolean(cipherSpec?.is256Bit),
				keyExchangeGroupCode: tls12GroupCode,
				keyExchangeGroupName:
					groupSpec?.name ??
					(tls12GroupCode !== null
						? `0x${tls12GroupCode.toString(16).padStart(4, "0")}`
						: cipherSuiteName.includes("TLS_RSA_")
							? "RSA-Static (No Forward Secrecy)"
							: null),
				keyExchangeQuantumCategory: "classical",
				isKeyExchangePqcReady: false,
				usesObsoleteDraftKyber: false,
				helloRetryRequestUsed: false,
				pqClientHelloIntoleranceDetected: params.pqIntoleranceFallback,
				handshakeSignatureSchemeCode: tls12SigSchemeCode,
				handshakeSignatureSchemeName:
					sigSpec?.name ??
					(tls12SigSchemeCode !== null
						? `0x${tls12SigSchemeCode.toString(16).padStart(4, "0")}`
						: null),
				handshakeSignatureIsPqc: false,
				alpnProtocol: parsedSh.alpn,
				ocspStapled: parsedSh.ocspExtPresent,
				sctExtensionPresent: parsedSh.sctExtPresent,
				serverAdvertisedTrustAnchorIds: [],
				supportsTlsTrustAnchors: false,
			},
		};
	} finally {
		try {
			reader.releaseLock();
		} catch {
			// ignore
		}
		try {
			writer.releaseLock();
		} catch {
			// ignore
		}
		try {
			await socket.close();
		} catch {
			// ignore
		}
	}
}

// --- Handshake Structure Parsers ---

interface ParsedServerHello {
	negotiatedVersion: number;
	isHelloRetryRequest: boolean;
	cipherSuite: number;
	keyShareGroup: number | null;
	keyShareBytes: Uint8Array | null;
	hrrSelectedGroup: number | null;
	alpn: string | null;
	ocspExtPresent: boolean;
	sctExtPresent: boolean;
}

function parseServerHelloBody(body: Uint8Array): ParsedServerHello {
	if (body.length < 38) {
		throw new Error("Malformed ServerHello: too short");
	}
	const legacyVersion = (body[0] << 8) | body[1];
	const random = body.subarray(2, 34);
	let isHrr = true;
	for (let i = 0; i < 32; i++) {
		if (random[i] !== HELLO_RETRY_REQUEST_RANDOM[i]) {
			isHrr = false;
			break;
		}
	}

	let offset = 34;
	const sessionIdLen = body[offset++];
	if (offset + sessionIdLen + 3 > body.length) {
		throw new Error("Malformed ServerHello session_id");
	}
	offset += sessionIdLen;

	const cipherSuite = (body[offset] << 8) | body[offset + 1];
	offset += 2;
	offset += 1; // compression_method

	let negotiatedVersion = legacyVersion;
	let keyShareGroup: number | null = null;
	let keyShareBytes: Uint8Array | null = null;
	let hrrSelectedGroup: number | null = null;
	let alpn: string | null = null;
	let ocspExtPresent = false;
	let sctExtPresent = false;

	if (offset + 2 <= body.length) {
		const extTotalLen = (body[offset] << 8) | body[offset + 1];
		offset += 2;
		const extEnd = Math.min(body.length, offset + extTotalLen);

		while (offset + 4 <= extEnd) {
			const extType = (body[offset] << 8) | body[offset + 1];
			const extLen = (body[offset + 2] << 8) | body[offset + 3];
			offset += 4;
			if (offset + extLen > extEnd) break;
			const extData = body.subarray(offset, offset + extLen);
			offset += extLen;

			if (extType === TLS_EXT.SUPPORTED_VERSIONS && extData.length === 2) {
				negotiatedVersion = (extData[0] << 8) | extData[1];
			} else if (extType === TLS_EXT.KEY_SHARE) {
				if (isHrr && extData.length === 2) {
					hrrSelectedGroup = (extData[0] << 8) | extData[1];
				} else if (extData.length >= 4) {
					keyShareGroup = (extData[0] << 8) | extData[1];
					const ksLen = (extData[2] << 8) | extData[3];
					if (4 + ksLen <= extData.length) {
						keyShareBytes = extData.subarray(4, 4 + ksLen);
					}
				}
			} else if (extType === TLS_EXT.ALPN) {
				alpn = parseAlpnExtension(extData);
			} else if (extType === TLS_EXT.STATUS_REQUEST) {
				ocspExtPresent = true;
			} else if (extType === TLS_EXT.SIGNED_CERTIFICATE_TIMESTAMP) {
				sctExtPresent = extData.length > 0;
			}
		}
	}

	return {
		negotiatedVersion,
		isHelloRetryRequest: isHrr,
		cipherSuite,
		keyShareGroup,
		keyShareBytes,
		hrrSelectedGroup,
		alpn,
		ocspExtPresent,
		sctExtPresent,
	};
}

function parseEncryptedExtensions(body: Uint8Array): {
	alpn: string | null;
	trustAnchorIds: string[];
} {
	let alpn: string | null = null;
	const trustAnchorIds: string[] = [];
	if (body.length < 2) return { alpn, trustAnchorIds };

	const totalLen = (body[0] << 8) | body[1];
	let offset = 2;
	const end = Math.min(body.length, 2 + totalLen);

	while (offset + 4 <= end) {
		const extType = (body[offset] << 8) | body[offset + 1];
		const extLen = (body[offset + 2] << 8) | body[offset + 3];
		offset += 4;
		if (offset + extLen > end) break;
		const extData = body.subarray(offset, offset + extLen);
		offset += extLen;

		if (extType === TLS_EXT.ALPN) {
			alpn = parseAlpnExtension(extData);
		} else if (extType === TLS_EXT.TRUST_ANCHORS && extData.length >= 2) {
			// AvailableTrustAnchorList<1..2^16-1> of opaque TrustAnchorID<1..32>
			const listLen = (extData[0] << 8) | extData[1];
			let p = 2;
			const listEnd = Math.min(extData.length, 2 + listLen);
			while (p < listEnd) {
				const idLen = extData[p++];
				if (idLen === 0 || p + idLen > listEnd) break;
				try {
					trustAnchorIds.push(decodeRelativeOid(extData.subarray(p, p + idLen)));
				} catch {
					// ignore malformed TrustAnchorID
				}
				p += idLen;
			}
		}
	}

	return { alpn, trustAnchorIds };
}

function parseAlpnExtension(extData: Uint8Array): string | null {
	if (extData.length < 3) return null;
	const protoLen = extData[2];
	if (3 + protoLen > extData.length) return null;
	return new TextDecoder().decode(extData.subarray(3, 3 + protoLen));
}

/**
 * RFC 8446 §4.4.2 TLS 1.3 `Certificate` message parser:
 * struct {
 *   opaque certificate_request_context<0..2^8-1>;
 *   CertificateEntry certificate_list<0..2^24-1>;
 * } Certificate;
 * where CertificateEntry = { opaque cert_data<1..2^24-1>; Extension extensions<0..2^16-1>; }
 */
function parseTls13CertificateMessage(body: Uint8Array): {
	certDers: Uint8Array[];
	ocspStapled: boolean;
	sctPresent: boolean;
	trustAnchorsConfirmed: boolean;
} {
	if (body.length < 4) {
		throw new Error("Malformed TLS 1.3 Certificate message");
	}
	const ctxLen = body[0];
	let offset = 1 + ctxLen;
	if (offset + 3 > body.length) {
		throw new Error("Malformed TLS 1.3 Certificate list header");
	}

	const listLen = (body[offset] << 16) | (body[offset + 1] << 8) | body[offset + 2];
	offset += 3;
	const end = Math.min(body.length, offset + listLen);

	const certDers: Uint8Array[] = [];
	let ocspStapled = false;
	let sctPresent = false;
	let trustAnchorsConfirmed = false;

	while (offset + 3 <= end) {
		const certLen = (body[offset] << 16) | (body[offset + 1] << 8) | body[offset + 2];
		offset += 3;
		if (certLen <= 0 || offset + certLen + 2 > end) {
			throw new Error("Truncated TLS 1.3 CertificateEntry");
		}
		certDers.push(body.slice(offset, offset + certLen));
		offset += certLen;

		const extLen = (body[offset] << 8) | body[offset + 1];
		offset += 2;
		if (offset + extLen > end) {
			throw new Error("Truncated TLS 1.3 CertificateEntry extensions");
		}
		const extEnd = offset + extLen;
		while (offset + 4 <= extEnd) {
			const eType = (body[offset] << 8) | body[offset + 1];
			const eLen = (body[offset + 2] << 8) | body[offset + 3];
			offset += 4;
			if (offset + eLen > extEnd) break;
			if (eType === TLS_EXT.STATUS_REQUEST && eLen > 0) ocspStapled = true;
			if (eType === TLS_EXT.SIGNED_CERTIFICATE_TIMESTAMP && eLen > 0) sctPresent = true;
			if (eType === TLS_EXT.TRUST_ANCHORS) trustAnchorsConfirmed = true;
			offset += eLen;
		}
		offset = extEnd;
	}

	return { certDers, ocspStapled, sctPresent, trustAnchorsConfirmed };
}

/**
 * RFC 5246 §7.4.2 TLS 1.2 `Certificate` message parser:
 * struct { ASN.1Cert certificate_list<0..2^24-1>; } Certificate;
 */
function parseTls12CertificateMessage(body: Uint8Array): Uint8Array[] {
	if (body.length < 3) {
		throw new Error("Malformed TLS 1.2 Certificate message");
	}
	const listLen = (body[0] << 16) | (body[1] << 8) | body[2];
	let offset = 3;
	const end = Math.min(body.length, 3 + listLen);
	const certDers: Uint8Array[] = [];

	while (offset + 3 <= end) {
		const certLen = (body[offset] << 16) | (body[offset + 1] << 8) | body[offset + 2];
		offset += 3;
		if (certLen <= 0 || offset + certLen > end) {
			throw new Error("Truncated TLS 1.2 ASN.1Cert entry");
		}
		certDers.push(body.slice(offset, offset + certLen));
		offset += certLen;
	}
	return certDers;
}
