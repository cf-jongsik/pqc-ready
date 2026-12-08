import { DN_ATTRIBUTE_OIDS } from "./oids";

export interface Asn1Node {
	tag: number;
	tagClass: number;
	constructed: boolean;
	tagNumber: number;
	headerOffset: number;
	contentOffset: number;
	length: number;
	value: Uint8Array;
	raw: Uint8Array;
	nextOffset: number;
}

const MAX_ASN1_DEPTH = 16;
const MAX_DER_NODE_BYTES = 256 * 1024; // 256 KB safety ceiling for any single X.509/PKCS#7 structure

const utf8Decoder = new TextDecoder("utf-8");
const latin1Decoder = new TextDecoder("latin1");

/**
 * Bounds-checked, zero-copy (`subarray`) ASN.1 DER element reader.
 * Rejects indefinite-length BER (`0x80`), truncated headers/contents, and integer overflows.
 */
export function readAsn1(bytes: Uint8Array, offset = 0, depth = 0): Asn1Node {
	if (depth > MAX_ASN1_DEPTH) {
		throw new Error("ASN.1 nesting depth limit exceeded");
	}
	if (offset < 0 || offset + 2 > bytes.length) {
		throw new Error(`ASN.1 header truncated at offset ${offset}`);
	}

	const headerOffset = offset;
	const firstTagByte = bytes[offset++];
	const tagClass = (firstTagByte >> 6) & 0x03;
	const constructed = (firstTagByte & 0x20) !== 0;
	let tagNumber = firstTagByte & 0x1f;

	// High-tag-number form (X.690 §8.1.2.4)
	if (tagNumber === 0x1f) {
		tagNumber = 0;
		let count = 0;
		while (true) {
			if (offset >= bytes.length) {
				throw new Error("ASN.1 high-tag-number truncated");
			}
			const b = bytes[offset++];
			count++;
			if (count > 4) {
				throw new Error("ASN.1 tag number too large");
			}
			tagNumber = (tagNumber << 7) | (b & 0x7f);
			if ((b & 0x80) === 0) break;
		}
	}

	if (offset >= bytes.length) {
		throw new Error("ASN.1 length byte missing");
	}

	const firstLenByte = bytes[offset++];
	let length = 0;

	if ((firstLenByte & 0x80) === 0) {
		length = firstLenByte;
	} else {
		const numBytes = firstLenByte & 0x7f;
		if (numBytes === 0) {
			throw new Error("ASN.1 indefinite-length encoding is not allowed in DER");
		}
		if (numBytes > 4) {
			throw new Error(`ASN.1 length field too wide (${numBytes} bytes)`);
		}
		if (offset + numBytes > bytes.length) {
			throw new Error("ASN.1 multi-byte length truncated");
		}
		for (let i = 0; i < numBytes; i++) {
			length = length * 256 + bytes[offset++];
		}
	}

	if (length > MAX_DER_NODE_BYTES) {
		throw new Error(`ASN.1 node exceeds maximum permitted size (${length} bytes)`);
	}

	const contentOffset = offset;
	const nextOffset = contentOffset + length;
	if (nextOffset > bytes.length) {
		throw new Error(
			`ASN.1 value out of bounds (offset=${contentOffset}, len=${length}, total=${bytes.length})`,
		);
	}

	return {
		tag: firstTagByte,
		tagClass,
		constructed,
		tagNumber,
		headerOffset,
		contentOffset,
		length,
		value: bytes.subarray(contentOffset, nextOffset),
		raw: bytes.subarray(headerOffset, nextOffset),
		nextOffset,
	};
}

export function parseChildren(bytes: Uint8Array, depth = 0): Asn1Node[] {
	if (depth > MAX_ASN1_DEPTH) {
		throw new Error("ASN.1 nesting depth limit exceeded");
	}
	const items: Asn1Node[] = [];
	let offset = 0;
	while (offset < bytes.length) {
		const node = readAsn1(bytes, offset, depth + 1);
		if (node.nextOffset <= offset) {
			throw new Error("ASN.1 parser failed to advance cursor");
		}
		items.push(node);
		offset = node.nextOffset;
	}
	return items;
}

/**
 * ITU-T X.690 §8.19 Object Identifier decoder using BigInt so large enterprise PENs
 * (e.g. DigiCert 200109, Microsoft/UUID OIDs >= 2^28) and `2.<arc>=48` never overflow.
 */
export function decodeOid(bytes: Uint8Array): string {
	if (bytes.length === 0) {
		throw new Error("Empty ASN.1 OBJECT IDENTIFIER");
	}
	const subIds = decodeBase128SubIdentifiers(bytes);
	const first = subIds[0];
	let arc0: bigint;
	let arc1: bigint;
	if (first < 40n) {
		arc0 = 0n;
		arc1 = first;
	} else if (first < 80n) {
		arc0 = 1n;
		arc1 = first - 40n;
	} else {
		arc0 = 2n;
		arc1 = first - 80n;
	}

	const parts: string[] = [arc0.toString(), arc1.toString()];
	for (let i = 1; i < subIds.length; i++) {
		parts.push(subIds[i].toString());
	}
	return parts.join(".");
}

/**
 * ITU-T X.690 §8.20 RELATIVE-OID decoder (also used by TLS Trust Anchor IDs
 * in draft-ietf-tls-trust-anchor-ids-08 §4 and MTC Cosigner IDs).
 */
export function decodeRelativeOid(bytes: Uint8Array): string {
	if (bytes.length === 0) return "";
	return decodeBase128SubIdentifiers(bytes)
		.map((v) => v.toString())
		.join(".");
}

function decodeBase128SubIdentifiers(bytes: Uint8Array): bigint[] {
	const result: bigint[] = [];
	let acc = 0n;
	let inLimb = false;

	for (let i = 0; i < bytes.length; i++) {
		const b = bytes[i];
		if (!inLimb && b === 0x80) {
			throw new Error("Non-minimal base-128 OID subidentifier leading 0x80");
		}
		inLimb = true;
		acc = (acc << 7n) | BigInt(b & 0x7f);
		if ((b & 0x80) === 0) {
			result.push(acc);
			acc = 0n;
			inLimb = false;
		}
	}

	if (inLimb) {
		throw new Error("Truncated base-128 OID subidentifier");
	}
	return result;
}

/** Decode ASN.1 string / RDN attribute value across UTF8, Printable, IA5, BMP (UTF-16BE), Latin1, and RELATIVE-OID. */
function decodeAsn1String(node: Asn1Node): string {
	switch (node.tag) {
		case 0x0c: // UTF8String
		case 0x13: // PrintableString
		case 0x16: // IA5String
		case 0x1a: // VisibleString
		case 0x12: // NumericString
			return utf8Decoder.decode(node.value);
		case 0x14: // TeletexString / T61String (ISO-8859-1 in practice)
			return latin1Decoder.decode(node.value);
		case 0x1e: {
			// BMPString (big-endian UTF-16)
			if (node.value.length % 2 !== 0) {
				return utf8Decoder.decode(node.value);
			}
			const codeUnits = new Uint16Array(node.value.length / 2);
			for (let i = 0; i < codeUnits.length; i++) {
				codeUnits[i] = (node.value[i * 2] << 8) | node.value[i * 2 + 1];
			}
			return String.fromCharCode(...codeUnits);
		}
		case 0x0d: // RELATIVE-OID (used in MTC TrustAnchorID RDNs!)
			return decodeRelativeOid(node.value);
		case 0x06: // OBJECT IDENTIFIER
			return decodeOid(node.value);
		default:
			return "#" + bytesToHex(node.value);
	}
}

interface ParsedDistinguishedName {
	formatted: string;
	commonName: string | null;
	attributes: Array<{ oid: string; shortName: string; value: string }>;
}

export function parseDistinguishedName(seqBytes: Uint8Array, depth = 0): ParsedDistinguishedName {
	if (seqBytes.length === 0) {
		return { formatted: "(empty)", commonName: null, attributes: [] };
	}
	const rdns = parseChildren(seqBytes, depth + 1);
	const parts: string[] = [];
	const attributes: Array<{ oid: string; shortName: string; value: string }> = [];
	let commonName: string | null = null;

	for (const rdn of rdns) {
		const atvs = parseChildren(rdn.value, depth + 2);
		for (const atv of atvs) {
			const children = parseChildren(atv.value, depth + 3);
			if (children.length < 2) continue;
			const oid = decodeOid(children[0].value);
			const shortName = DN_ATTRIBUTE_OIDS[oid] ?? oid;
			const value = decodeAsn1String(children[1]);
			attributes.push({ oid, shortName, value });
			parts.push(`${shortName}=${value}`);
			if (oid === "2.5.4.3" && commonName === null) {
				commonName = value;
			}
		}
	}

	// For MTC certificates where Subject or Issuer uses trustAnchorID without CN
	if (commonName === null) {
		const tai = attributes.find(
			(a) => a.shortName === "trustAnchorID" || a.shortName === "mtcBootstrapCA",
		);
		if (tai) {
			commonName = `${tai.shortName}:${tai.value}`;
		}
	}

	return {
		formatted: parts.length > 0 ? parts.join(", ") : "(empty)",
		commonName,
		attributes,
	};
}

/**
 * RFC 5280 §4.1.2.5.1 UTCTime (YYMMDDHHMMSSZ) & §4.1.2.5.2 GeneralizedTime (YYYYMMDDHHMMSSZ)
 */
export function decodeAsn1Time(node: Asn1Node): Date | null {
	const raw = utf8Decoder.decode(node.value).trim();
	if (node.tag === 0x17) {
		// UTCTime: YYMMDDHHMM[SS]Z
		const m = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z$/.exec(raw);
		if (!m) return null;
		const yy = Number(m[1]);
		const year = yy >= 50 ? 1900 + yy : 2000 + yy;
		const iso = `${year}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6] ?? "00"}Z`;
		const d = new Date(iso);
		return Number.isNaN(d.getTime()) ? null : d;
	}
	if (node.tag === 0x18) {
		// GeneralizedTime: YYYYMMDDHHMM[SS][.fff]Z
		const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(?:\.\d+)?Z$/.exec(raw);
		if (!m) return null;
		const iso = `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6] ?? "00"}Z`;
		const d = new Date(iso);
		return Number.isNaN(d.getTime()) ? null : d;
	}
	return null;
}

/** Exact bit length of a positive ASN.1 DER INTEGER (ignoring leading 0x00 sign pad). */
export function positiveIntegerBitLength(intBytes: Uint8Array): number {
	let start = 0;
	while (start < intBytes.length && intBytes[start] === 0x00) {
		start++;
	}
	if (start >= intBytes.length) return 0;
	const firstNonZero = intBytes[start];
	const topBits = 32 - Math.clz32(firstNonZero);
	return topBits + (intBytes.length - start - 1) * 8;
}

export function bytesToHex(bytes: Uint8Array): string {
	let out = "";
	for (let i = 0; i < bytes.length; i++) {
		out += bytes[i].toString(16).padStart(2, "0");
	}
	return out;
}
