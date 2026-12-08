import { DurableObject } from "cloudflare:workers";
import {
	inspectLiveTlsServer,
	type LiveTlsInspectionResult,
	type TlsSocketLike,
} from "../tls/handshake";

const RELAY_PORT = 8080;
const RELAY_LOOPBACK_ADDR = `10.0.0.1:${RELAY_PORT}`;
const INACTIVITY_TIMEOUT_MS = 2 * 60 * 1000; // Auto-sleep after 2 min idle (scales to zero)
const READY_TIMEOUT_MS = 10_000;
const MAX_RELAY_STATUS_LINE = 256;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export interface ContainerTlsInspectParams {
	hostname: string;
	targetIps: string[];
	port: number;
	isIpLiteral: boolean;
	nowIso: string;
}

/**
 * Durable Object managing the ultra-minimal `lite` (`1/16 vCPU, 256 MiB`) `FROM scratch`
 * static C TCP relay (`~13 KB` image). Invoked only when production Workers' `cloudflare:sockets`
 * blocks direct outbound TCP to Cloudflare Edge IPs, enabling 100% genuine wire-level TLS 1.3
 * `X25519MLKEM768` + `ML-DSA` + `MTC` inspection on Cloudflare-proxied zones.
 */
export class TlsRelayContainer extends DurableObject<Env> {
	private starting: Promise<void> | undefined;
	private monitoring: Promise<void> | undefined;
	private isWarm = false;

	constructor(ctx: DurableObjectState, env: Env) {
		super(ctx, env);
		const container = ctx.container;
		if (container?.running) {
			void ctx.blockConcurrencyWhile(() =>
				container.setInactivityTimeout(INACTIVITY_TIMEOUT_MS),
			);
			this.observeExit();
		}
	}

	async inspectTls(params: ContainerTlsInspectParams): Promise<LiveTlsInspectionResult> {
		if (!params.targetIps || params.targetIps.length === 0) {
			throw new Error("Container TLS relay requires at least one resolved target IP");
		}

		// Try once assuming warm state; if the container slept/restarted mid-flight, re-warm once
		for (let bootAttempt = 0; bootAttempt < 2; bootAttempt++) {
			await this.ensureReady();
			const container = this.ctx.container!;
			const portFetcher = container.getTcpPort(RELAY_PORT);
			const now = new Date(params.nowIso);

			// Try up to 2 resolved IPs (IPv4 preferred first, then IPv6)
			const ipsToTry = params.targetIps.slice(0, 2);
			let lastErr: unknown = null;

			for (const targetIp of ipsToTry) {
				try {
					return await inspectLiveTlsServer(
						params.hostname,
						params.port,
						params.isIpLiteral,
						now,
						false,
						async (_hostname, port, deadlineMs) => {
							const conn = portFetcher.connect(RELAY_LOOPBACK_ADDR, {
								secureTransport: "off",
								allowHalfOpen: false,
							});
							return performRelayConnectHandshake(conn, targetIp, port, deadlineMs);
						},
					);
				} catch (err: unknown) {
					lastErr = err;
				}
			}

			// If the container stopped while we believed it was warm, reset and reboot once
			if (bootAttempt === 0 && (!container.running || !this.isWarm)) {
				this.isWarm = false;
				continue;
			}

			throw lastErr instanceof Error ? lastErr : new Error(String(lastErr));
		}

		throw new Error("Container TLS relay failed after reboot retry");
	}

	private async ensureReady(): Promise<void> {
		const container = this.ctx.container;
		if (!container) {
			throw new Error("Container binding is not configured on TlsRelayContainer");
		}

		// Fast path: container already booted & verified warm on the current image
		if (this.isWarm && container.running) {
			return;
		}

		// Deduplicate concurrent cold boots across simultaneous requests
		this.starting ??= this.startAndWaitForRelay().finally(() => {
			this.starting = undefined;
		});
		await this.starting;
	}

	private async startAndWaitForRelay(): Promise<void> {
		const container = this.ctx.container!;
		const desiredImage = container.images?.relay;
		if (!desiredImage) {
			throw new Error("Container image 'relay' is not available on ctx.container.images");
		}

		// If running an outdated image from an earlier Worker version, cycle cleanly onto the new digest
		if (container.running) {
			try {
				const info = await container.inspect();
				if (info?.image && info.image !== desiredImage) {
					this.isWarm = false;
					await container.destroy("image-update");
				}
			} catch {
				// Proceed to readiness probe below
			}
		}

		if (!container.running) {
			this.isWarm = false;
			container.start({
				image: desiredImage,
				instance: "lite",
				enableInternet: true,
			});
		}

		this.observeExit();
		await container.setInactivityTimeout(INACTIVITY_TIMEOUT_MS);

		// Tight adaptive readiness polling via raw TCP `PING\n` -> `PONG\n` (~0.2ms once listening)
		const portFetcher = container.getTcpPort(RELAY_PORT);
		const readyDeadline = Date.now() + READY_TIMEOUT_MS;
		const backoffScheduleMs = [25, 25, 35, 50, 75, 100, 125, 150];
		let attempt = 0;

		while (Date.now() < readyDeadline) {
			if (await pingRelayTcpPort(portFetcher, Math.min(500, readyDeadline - Date.now()))) {
				this.isWarm = true;
				return;
			}
			const delay = backoffScheduleMs[Math.min(attempt, backoffScheduleMs.length - 1)];
			attempt++;
			await scheduler.wait(delay);
		}

		throw new Error(`TLS relay container did not become ready on port ${RELAY_PORT}`);
	}

	private observeExit(): void {
		if (this.monitoring) return;
		const container = this.ctx.container;
		if (!container) return;

		this.monitoring = container
			.monitor()
			.catch(() => {
				// Exit or sleep handled cleanly; next request will cold-start automatically
			})
			.finally(() => {
				this.isWarm = false;
				this.monitoring = undefined;
			});
		this.ctx.waitUntil(this.monitoring);
	}
}

/**
 * Raw-TCP readiness check (`PING\n` -> `PONG\n`) avoiding HTTP overhead during cold boot.
 */
async function pingRelayTcpPort(portFetcher: Fetcher, timeoutMs: number): Promise<boolean> {
	if (timeoutMs <= 0) return false;
	const conn = portFetcher.connect(RELAY_LOOPBACK_ADDR, {
		secureTransport: "off",
		allowHalfOpen: false,
	});
	conn.closed.catch(() => {});

	const deadline = Date.now() + timeoutMs;
	let writer: WritableStreamDefaultWriter<Uint8Array> | null = null;
	let reader: ReadableStreamDefaultReader<Uint8Array> | null = null;

	try {
		await raceTimeout(conn.opened, deadline, "ping connect");
		writer = conn.writable.getWriter();
		await raceTimeout(writer.write(textEncoder.encode("PING\n")), deadline, "ping write");
		reader = conn.readable.getReader();
		const res = await raceTimeout(reader.read(), deadline, "ping read");
		if (res.done || !res.value) return false;
		const reply = textDecoder.decode(res.value);
		return reply.startsWith("PONG");
	} catch {
		return false;
	} finally {
		try {
			reader?.releaseLock();
		} catch {
			// ignore
		}
		try {
			writer?.releaseLock();
		} catch {
			// ignore
		}
		try {
			await conn.close();
		} catch {
			// ignore
		}
	}
}

/**
 * Execute the 1-line `CONNECT <ip> <port>\n` -> `OK\n` handshake with the container's
 * `/tls-relay` binary and return a `TlsSocketLike` handle ready for TLS `ClientHello` writes.
 * Any bytes arriving in the same TCP segment after `OK\n` are preserved at the head of `readable`.
 */
export async function performRelayConnectHandshake(
	socket: TlsSocketLike,
	targetIp: string,
	port: number,
	deadlineMs: number,
): Promise<TlsSocketLike> {
	socket.closed.catch(() => {});

	let writer: WritableStreamDefaultWriter<Uint8Array> | null = null;
	let reader: ReadableStreamDefaultReader<Uint8Array> | null = null;

	try {
		await raceTimeout(socket.opened, deadlineMs, "Container relay open");
		writer = socket.writable.getWriter();
		await raceTimeout(
			writer.write(textEncoder.encode(`CONNECT ${targetIp} ${port}\n`)),
			deadlineMs,
			"Container relay command",
		);
		writer.releaseLock();
		writer = null;

		reader = socket.readable.getReader();
		const statusBuf = new Uint8Array(MAX_RELAY_STATUS_LINE);
		let statusLen = 0;
		let extraBytes: Uint8Array | null = null;

		while (true) {
			const { value, done } = await raceTimeout(
				reader.read(),
				deadlineMs,
				"Container relay status",
			);
			if (done || !value) {
				throw new Error("Container TLS relay closed connection before status line");
			}

			const nlIndex = value.indexOf(0x0a);
			if (nlIndex !== -1) {
				if (statusLen + nlIndex > MAX_RELAY_STATUS_LINE) {
					throw new Error("Container TLS relay status line exceeded limit");
				}
				statusBuf.set(value.subarray(0, nlIndex), statusLen);
				statusLen += nlIndex;
				if (nlIndex + 1 < value.length) {
					extraBytes = value.slice(nlIndex + 1);
				}
				break;
			}

			if (statusLen + value.length > MAX_RELAY_STATUS_LINE) {
				throw new Error("Container TLS relay status line missing newline");
			}
			statusBuf.set(value, statusLen);
			statusLen += value.length;
		}

		const statusLine = textDecoder.decode(statusBuf.subarray(0, statusLen)).trim();
		if (statusLine !== "OK") {
			throw new Error(`Container TLS relay rejected connection: ${statusLine || "unknown error"}`);
		}

		// Zero-overhead fast path when no trailing TLS bytes arrived in the same segment as `OK\n`
		if (!extraBytes || extraBytes.length === 0) {
			reader.releaseLock();
			reader = null;
			return socket;
		}

		// Preserve any trailing bytes ahead of subsequent reads from `reader`
		const activeReader = reader;
		reader = null;
		let pendingHead: Uint8Array | null = extraBytes;

		const wrappedReadable = new ReadableStream<Uint8Array>({
			async pull(controller) {
				if (pendingHead) {
					const chunk = pendingHead;
					pendingHead = null;
					controller.enqueue(chunk);
					return;
				}
				const next = await activeReader.read();
				if (next.done) {
					controller.close();
				} else if (next.value) {
					controller.enqueue(next.value);
				}
			},
			async cancel(reason) {
				try {
					await activeReader.cancel(reason);
				} catch {
					// ignore
				}
			},
		});

		return {
			readable: wrappedReadable,
			writable: socket.writable,
			opened: socket.opened,
			closed: socket.closed,
			close: () => socket.close(),
		};
	} catch (err: unknown) {
		try {
			reader?.releaseLock();
		} catch {
			// ignore
		}
		try {
			writer?.releaseLock();
		} catch {
			// ignore
		}
		try {
			await socket.close();
		} catch {
			// ignore
		}
		throw err;
	}
}

async function raceTimeout<T>(
	promise: Promise<T>,
	deadlineMs: number,
	label: string,
): Promise<T> {
	const remaining = deadlineMs - Date.now();
	if (remaining <= 0) {
		throw new Error(`${label} timed out`);
	}
	let timerId: ReturnType<typeof setTimeout> | undefined;
	try {
		return await Promise.race([
			promise,
			new Promise<never>((_, reject) => {
				timerId = setTimeout(() => reject(new Error(`${label} timed out`)), remaining);
			}),
		]);
	} finally {
		if (timerId !== undefined) clearTimeout(timerId);
	}
}
