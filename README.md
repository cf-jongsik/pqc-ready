# pqc-ready

A high-fidelity Cloudflare Workers web application and JSON API designed to inspect whether a hostname or HTTPS URL is **Post-Quantum Cryptography (PQC) ready** and to assess the impact of Chrome's **March 15, 2027, ECDSA P-256 CA distrust policy**.

`pqc-ready` provides engineering-grade telemetry on TLS 1.3 key exchange, X.509 certificate chain quantum resistance, and upcoming browser security transitions.

## Key Capabilities

### 🛡️ Leaf Certificate PQC Readiness
Analyzes the server's presented certificate for quantum-resistant primitives:
- **Algorithms:** Supports detection of **ML-DSA** (RFC 9881), **SLH-DSA** (RFC 9909), **IETF LAMPS Composite PQC**, and **IETF PLANTS Merkle Tree Certificates** (`id-alg-mtcProof`).
- **Hybrid Support:** Identifies transitional states where a classical public key is authenticated via a PQC Merkle Tree inclusion proof.
- **Classical Baseline:** Detects standard ECDSA, RSA, and EdDSA.

### ⛓️ Full Certificate Chain Analysis
Goes beyond the leaf to validate the entire trust path:
- **AIA Resolution:** Automatically fetches omitted Intermediate CAs via X.509v3 `caIssuers` extensions.
- **Chrome Root Store Lookup:** Directly matches discovered Root CAs against a 100-entry local Chrome Root Store to short-circuit trust-anchor verification.
- **Signature Deduction:** Uses mathematical curve-width deduction (e.g., identifying 256-bit ECDSA signatures) to identify P-256 signing CAs even when intermediates are missing.

### 🚨 Chrome March 15, 2027 Policy Assessment
Evaluates impact under Google Chrome's [March 15, 2027 ECDSA P-256 CA distrust announcement](https://blog.google/security/keeping-https-connections-safe-in-chrome/):
- **Hard Interstitial Risk:** Flags if any Intermediate or Root CA in the chain uses ECDSA P-256 (`secp256r1`) and whether the currently deployed leaf certificate's `notAfter` extends past `2027-03-15`.
- **Secondary Advisories:** Reports NSA CNSA 1.0 CA baseline compliance and surfaces Chrome's recommendation to migrate server leaf keys off P-256.
- **MTC Exemption:** Correctly identifies that Merkle Tree Certificates (MTCs) are not subject to classical X.509 ECDSA P-256 CA distrust.

### ⚡ Live TLS 1.3 Post-Quantum Probe
Performs an active 1-RTT TLS 1.3 handshake to detect real-world post-quantum support:
- **Key Exchange Groups:** Detects `X25519MLKEM768` (RFC 10024), `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM768/1024`, and flags obsolete draft Kyber (`0x6399`).
- **Middlebox Intolerance Detection:** Automatically retries with a compact classical `ClientHello` to diagnose servers or firewalls/IDS that drop large >1.2 KB post-quantum `ClientHello` packets (`tldr.fail`).
- **Modern Signals:** Inspects live `CertificateVerify` `SignatureScheme` (`mldsa44/65/87`, etc.), TLS Trust Anchor IDs (`0xca34`), and parallel DoH `HTTPS` (Type 65 SVCB) records for HTTP/3 (`h3`) and Encrypted ClientHello (`ech`).

### 🖥️ Beginner-Friendly + Engineering Web UI
A responsive, zero-dependency web dashboard with a clean landing page and five progressive-disclosure tabs:
- **Summary:** Plain-English readiness verdict with interactive SVG donut (overall readiness) and pie (certificate chain health) charts.
- **Timeline & Map:** Visualizes the `Browser → Tunnel → Website → Issuing Authority → Root Vault` connection map and plots certificate expiry against Chrome's March 15, 2027 cutoff and 2027–2029 PQC milestones.
- **Technical Details:** Standards compliance matrix (RFC 10024, CNSA 1.0, Chrome 2027, SC-081, CQRP), TLS handshake hex telemetry, DNS/SVCB signals, and engineering recommendations.
- **Certificates:** Detailed X.509v3 and `MTCProof` breakdown for every hop in the chain (OIDs, bit lengths, SKI/AKI, AIA, SANs, SHA-256 copy).
- **Raw & JSON:** Copyable `curl` command, `OpenSSL`-style chain summary, and full JSON API payload.

### ⚙️ Hybrid Worker + Ultra-Minimal Cloudflare Container Architecture
- **Fast Path (`direct-tls`):** All non-Cloudflare targets run directly inside the Worker via `cloudflare:sockets` (~15–60 ms, zero container wakeups).
- **Cloudflare Container TLS Relay (`container-tls-relay`):** When production Workers blocks direct `cloudflare:sockets` TCP connections to Cloudflare Edge IPs, the Worker routes the check through a **`lite` (`1/16 vCPU, 256 MiB`) Cloudflare Container** (`durable_object` scheduling policy, auto-sleeps after 2 minutes idle) running a **13 KB `FROM scratch` static musl C TCP relay** (`container/tls-relay.c`). The Durable Object runs the exact same live 1-RTT TLS 1.3 `X25519MLKEM768` + `ML-DSA` + `MTC` handshake over the container's socket—yielding 100% genuine wire-level inspection on Cloudflare-proxied zones too.
- **Emergency CT Fallback (`cloudflare-edge-ct-fallback`):** If the container is unavailable or still provisioning on initial deploy, transparently degrades to an `HTTPS HEAD` + Certificate Transparency + live AIA fallback.
- **Built-in Security:** Hardened against SSRF and DNS-rebinding in both the Worker and the C relay binary via strict IPv4/IPv6 blocklists (including `::ffff:0:0/96` and `::/96`), TLS port allowlisting, handshake timeouts, byte caps, and a strict nonce-only CSP.

## Architecture

```mermaid
graph TD
    User["Client (Browser/API)"] -->|GET /api/check| Worker["Cloudflare Worker"]
    subgraph "Worker Processing"
        Worker --> DNS["Parallel DoH & SSRF Validation"]
        DNS -->|Public IP| Direct["Tier 1: Direct TLS 1.3 (cloudflare:sockets)"]
        Direct -->|Cloudflare IP Restricted| ContainerDO["Tier 2: TlsRelayContainer DO + 13 KB scratch lite Container"]
        ContainerDO -->|Unavailable| Fallback["Tier 3: Emergency CT + AIA Fallback"]
        Direct -->|Live Chain| Chain["Chain Builder (AIA + Chrome Root Store)"]
        ContainerDO -->|Live Chain| Chain
        Fallback --> Chain
        Chain --> Report["PQC & Chrome Policy Analyzer"]
    end
    Report -->|JSON / 5-Tab UI| User
```

## HTTP API Reference

### `GET /api/check`
Inspects a target hostname or HTTPS URL and returns the full readiness report.

| Parameter | Type | Required | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `host` | `string` | **Yes** | — | Hostname, public IP, or full `https://` / `http://` URL (e.g. `google.com`, `https://github.com`). |
| `port` | `number` | No | `443` | Allowed HTTPS/TLS port (`443`, `8443`, `2053`, `2083`, `2087`, `2096`). |
| `refresh` | `string` | No | `0` | Set to `1` to bypass the 60-second edge cache. |

**HTTP Status Codes:** `200` (report returned), `400` (invalid input or disallowed port), `403` (SSRF-blocked private/reserved IP or internal hostname), `404` (domain does not resolve), `405` (non-GET/HEAD method), `502` (upstream TLS/network error).

**Example Response (abbreviated):**
```json
{
  "hostname": "example.com",
  "port": 443,
  "inspectionMode": "direct-tls",
  "overallTier": "tier-2-kex-pqc-only",
  "leafPqc": {
    "status": "not-ready",
    "isPqcReady": false,
    "publicKeyPqc": false,
    "signatureOrMtcPqc": false
  },
  "chainPqc": {
    "status": "not-ready",
    "isAllPqcReady": false,
    "totalCertificates": 3,
    "pqcReadyCertificates": 0,
    "hasCompleteRoot": true
  },
  "chromeP256Policy": {
    "effectiveDate": "2027-03-15",
    "affected": false,
    "verdict": "not-affected",
    "currentCertLivesPastDeadline": false,
    "caChainIsCnsa10Compliant": true
  },
  "tls": {
    "protocolVersion": "TLS 1.3",
    "cipherSuiteName": "TLS_AES_256_GCM_SHA384",
    "keyExchangeGroupName": "X25519MLKEM768",
    "isKeyExchangePqcReady": true
  }
}
```

### `GET /api/health`
Returns the current health status of the worker.
- **Status:** `200 OK`
- **Body:** `{"ok": true}`

## Quickstart

### Prerequisites
- [Bun](https://bun.sh) or [Node.js](https://nodejs.org)
- [Wrangler CLI](https://developers.cloudflare.com/workers/wrangler/)
- Docker (or Colima / OrbStack) running locally when building or deploying the `lite` Cloudflare Container image
- Cloudflare Workers Paid plan (for Cloudflare Containers)

### Installation
```bash
git clone https://github.com/your-username/pqc-ready.git
cd pqc-ready
bun install
```

### Local Development
```bash
bun run dev
```
The app will be available at `http://localhost:8787`.

### Testing & Typechecking
```bash
# Run Vitest suite once
bun run test -- --run

# Run TypeScript typechecker
bun run typecheck
```

### Deployment
Deploy directly to Cloudflare Workers:
```bash
bun run deploy
```

## Project Structure
```text
pqc-ready/
├── container/
│   ├── Dockerfile     # Multi-stage alpine -> FROM scratch (~13 KB static binary)
│   └── tls-relay.c    # Zero-dependency musl C raw TCP relay with SSRF/port guards
├── src/
│   ├── analyzer/      # PQC & Chrome March 2027 policy report engine
│   ├── asn1/          # Bounds-checked DER parser & RFC 9881/9909/MTC OIDs
│   ├── container/     # TlsRelayContainer Durable Object (lite, durable_object policy)
│   ├── security/      # Input normalization, DoH resolver & SSRF guards
│   ├── tls/           # TLS 1.3/1.2 ML-KEM handshake & emergency CT fallback
│   ├── ui/            # Zero-dependency HTML/CSS/SVG/JS 5-tab dashboard
│   ├── x509/          # X.509v3 + MTC parser, AIA fetcher & Chrome Root Store
│   ├── index.ts       # Worker HTTP router, Edge Cache & CSP headers
│   └── types.ts       # Shared TypeScript interfaces
├── test/              # Vitest + @cloudflare/vitest-plugin test suite
├── wrangler.jsonc     # Cloudflare Workers + Containers configuration
└── package.json       # Dependencies & scripts
```

## License
MIT
