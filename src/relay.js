import { ChunkRequestStore, RelaySnapshotStore } from "./chunk-store.js";
import { createUpstreamRouter } from "./upstream-router.js";
import { decodeAgyNativeRequest, isAgyNativeRequest, validateAgyNativeMetadata } from "./agy-native.js";
import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes } from "node:crypto";
import { join } from "node:path";
import { zstdDecompressSync } from "node:zlib";
import { errorMessage, logError, serializeError } from "./error-utils.js";

const AES_256_GCM = "aes-256-gcm";
const RESPONSE_ENCRYPTED_HEADER = "x-relay-response-encrypted";
const RESPONSE_FRAME_PROTOCOL = "aes-256-gcm-frame-v1";
const UPSTREAM_STATUS_HEADER = "x-relay-upstream-status";
const UPSTREAM_CONTENT_TYPE_HEADER = "x-relay-upstream-content-type";
const TRANSFER_ENCODING_ZSTD = "zstd";
const SNAPSHOT_ID_HEADER = "x-relay-snapshot-id";
const SNAPSHOT_BODY_SHA256_HEADER = "x-relay-snapshot-body-sha256";
const AGY_SNAPSHOT_DIR = "agy";

function relayLog(config, event, payload = {}) {
  if (!config.relayDebugLog) {
    return;
  }
  console.log(`[relay-debug] ${JSON.stringify({ ts: new Date().toISOString(), event, ...payload })}`);
}

function sendJson(response, status, payload, extraHeaders = {}) {
  response.writeHead(status, { "content-type": "application/json; charset=utf-8", ...extraHeaders });
  response.end(JSON.stringify(payload, null, 2));
}

function readJsonBody(request) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    request.on("data", (chunk) => chunks.push(chunk));
    request.on("end", () => {
      try {
        const raw = Buffer.concat(chunks).toString("utf8");
        resolve(raw ? JSON.parse(raw) : {});
      } catch (error) {
        reject(error);
      }
    });
    request.on("error", reject);
  });
}

function readRawBody(request) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    request.on("data", (chunk) => chunks.push(chunk));
    request.on("end", () => resolve(Buffer.concat(chunks)));
    request.on("error", reject);
  });
}

function isRelayAuthorized(config, request) {
  if (!config.relaySharedSecret) {
    return true;
  }
  return request.headers["x-relay-secret"] === config.relaySharedSecret;
}

function normalizeStoredHeaders(headers) {
  const normalized = {};
  for (const [key, value] of Object.entries(headers || {})) {
    if (typeof value === "string") {
      normalized[key.toLowerCase()] = value;
    }
  }
  return normalized;
}

function proxyResponseHeaders(upstream) {
  const headers = {};
  for (const [key, value] of upstream.headers.entries()) {
    // fetch() already decoded the body, and we re-frame it ourselves, so the
    // upstream's length and encoding no longer describe what the client gets.
    // Forwarding content-encoding hands the client "compressed" plaintext.
    if (key === "content-length" || key === "content-encoding") {
      continue;
    }
    headers[key] = value;
  }
  return headers;
}

function sha256Hex(buffer) {
  return createHash("sha256").update(buffer).digest("hex");
}

function getHeader(request, name) {
  const value = request.headers[name];
  return typeof value === "string" ? value : undefined;
}

function decodeBase64(value, label) {
  if (typeof value !== "string" || !value) {
    throw new Error(`${label} is required`);
  }
  const buffer = Buffer.from(value, "base64");
  if (!buffer.length) {
    throw new Error(`${label} must be valid base64`);
  }
  return buffer;
}

function getEncryptionKey(config, keyId) {
  if (typeof keyId !== "string" || !keyId) {
    throw new Error("encryption keyId is required");
  }
  const raw = config.relayEncryptionKeys?.[keyId];
  if (typeof raw !== "string" || !raw) {
    throw new Error(`unknown encryption keyId: ${keyId}`);
  }
  const key = Buffer.from(raw, "base64");
  if (key.length !== 32) {
    throw new Error(`invalid encryption key length for keyId: ${keyId}`);
  }
  return key;
}

function encryptAesGcm(key, plaintext) {
  const iv = randomBytes(12);
  const cipher = createCipheriv(AES_256_GCM, key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return { iv, ciphertext, tag: cipher.getAuthTag() };
}

function decryptAesGcm(key, ivValue, tagValue, ciphertext) {
  const iv = Buffer.isBuffer(ivValue) ? ivValue : decodeBase64(ivValue, "iv");
  const tag = Buffer.isBuffer(tagValue) ? tagValue : decodeBase64(tagValue, "tag");
  const decipher = createDecipheriv(AES_256_GCM, key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

function encodeFrame(header, payload = Buffer.alloc(0)) {
  const headerBuffer = Buffer.from(JSON.stringify({ ...header, payloadLength: payload.length }), "utf8");
  const prefix = Buffer.alloc(4);
  prefix.writeUInt32BE(headerBuffer.length, 0);
  return Buffer.concat([prefix, headerBuffer, payload]);
}

function decodeFrames(buffer) {
  const frames = [];
  let offset = 0;
  while (offset < buffer.length) {
    if (offset + 4 > buffer.length) {
      throw new Error("invalid encrypted frame prefix");
    }
    const headerLength = buffer.readUInt32BE(offset);
    offset += 4;
    if (offset + headerLength > buffer.length) {
      throw new Error("invalid encrypted frame header");
    }
    const header = JSON.parse(buffer.subarray(offset, offset + headerLength).toString("utf8"));
    offset += headerLength;
    const payloadLength =
      typeof header.payloadLength === "number" && header.payloadLength >= 0 ? header.payloadLength : 0;
    if (offset + payloadLength > buffer.length) {
      throw new Error("invalid encrypted frame payload");
    }
    frames.push({ header, payload: buffer.subarray(offset, offset + payloadLength) });
    offset += payloadLength;
  }
  return frames;
}

function encodeEncryptedFrame(type, keyId, key, plaintext, extraHeader = {}) {
  const encrypted = encryptAesGcm(key, plaintext);
  return encodeFrame(
    {
      ...extraHeader,
      type,
      alg: AES_256_GCM,
      keyId,
      iv: encrypted.iv.toString("base64"),
      tag: encrypted.tag.toString("base64")
    },
    encrypted.ciphertext
  );
}

function decodeRequestChunkFrames(key, encryptedBody) {
  const plaintextChunks = [];
  for (const frame of decodeFrames(encryptedBody)) {
    if (frame.header.type !== "requestChunk") {
      throw new Error(`unexpected request frame type: ${frame.header.type}`);
    }
    plaintextChunks.push(decryptAesGcm(key, frame.header.iv, frame.header.tag, frame.payload));
  }
  return Buffer.concat(plaintextChunks);
}

function buildEncryptedOuterHeaders() {
  return {
    "content-type": "application/octet-stream",
    [RESPONSE_ENCRYPTED_HEADER]: RESPONSE_FRAME_PROTOCOL,
    "cache-control": "no-store"
  };
}

/**
 * Seals snapshot bodies before they touch disk. Snapshots hold whole request
 * bodies - exactly the content the transport encryption protects - so this
 * keeps them out of plaintext on the volume, host backups and VM snapshots.
 * It is not protection against a compromise of the running relay, which holds
 * the key in memory either way.
 */
export function createSnapshotCipher(config) {
  const keyIds = Object.keys(config.relayEncryptionKeys || {});
  if (keyIds.length === 0) {
    return null;
  }
  const keyId =
    config.relaySnapshotKeyId && config.relayEncryptionKeys[config.relaySnapshotKeyId]
      ? config.relaySnapshotKeyId
      : keyIds[0];
  const key = getEncryptionKey(config, keyId);

  return {
    seal(plaintext) {
      const encrypted = encryptAesGcm(key, plaintext);
      return JSON.stringify({
        v: 1,
        alg: AES_256_GCM,
        keyId,
        iv: encrypted.iv.toString("base64"),
        tag: encrypted.tag.toString("base64"),
        ciphertext: encrypted.ciphertext.toString("base64")
      });
    },
    open(stored) {
      let envelope;
      try {
        envelope = JSON.parse(stored);
      } catch {
        throw new Error("snapshot payload is not a valid envelope");
      }
      if (!envelope || envelope.v !== 1 || envelope.alg !== AES_256_GCM) {
        throw new Error("unsupported snapshot envelope");
      }
      return decryptAesGcm(
        getEncryptionKey(config, envelope.keyId),
        envelope.iv,
        envelope.tag,
        Buffer.from(envelope.ciphertext, "base64")
      );
    }
  };
}

function isEncryptedInit(body) {
  const enc = body?.enc || {};
  return (
    typeof body?.requestId === "string" &&
    typeof body?.chunkCount === "number" &&
    typeof enc === "object" &&
    typeof enc.keyId === "string" &&
    enc.alg === AES_256_GCM &&
    typeof enc.iv === "string" &&
    typeof enc.tag === "string" &&
    typeof enc.ciphertext === "string"
  );
}

/** Decrypts the init envelope, which describes the request without revealing it. */
function decryptInitMetadata(config, enc) {
  const key = getEncryptionKey(config, enc.keyId);
  const plaintext = decryptAesGcm(key, enc.iv, enc.tag, Buffer.from(enc.ciphertext, "base64"));
  return { key, metadata: JSON.parse(plaintext.toString("utf8")) };
}

function validateInitMetadata(metadata) {
  if (
    typeof metadata.method !== "string" ||
    typeof metadata.path !== "string" ||
    typeof metadata.targetUrl !== "string" ||
    typeof metadata.chunkCount !== "number" ||
    metadata.relayTransferEncoding !== TRANSFER_ENCODING_ZSTD ||
    typeof metadata.compressedBodySize !== "number" ||
    typeof metadata.bodySha256 !== "string"
  ) {
    throw new Error("invalid relay v5 init metadata");
  }
  if (metadata.baseSnapshotId !== undefined && typeof metadata.baseSnapshotId !== "string") {
    throw new Error("invalid baseSnapshotId");
  }
}

/**
 * Decompresses a relay payload. When `dictionary` is supplied the client
 * compressed the whole body against a snapshot both sides hold, which is what
 * turns a megabyte of unchanged conversation history into a few hundred bytes.
 */
function decodeRelayCompressedBody(metadata, compressedBody, dictionary = null) {
  if (metadata.relayTransferEncoding !== TRANSFER_ENCODING_ZSTD) {
    throw new Error("unsupported relay content encoding");
  }
  if (metadata.compressedBodySize && compressedBody.length !== metadata.compressedBodySize) {
    throw new Error("assembled compressed body size mismatch");
  }
  if (metadata.compressedBodySha256 && sha256Hex(compressedBody) !== metadata.compressedBodySha256) {
    throw new Error("assembled compressed body checksum mismatch");
  }

  let body;
  try {
    body = dictionary
      ? zstdDecompressSync(compressedBody, { dictionary })
      : zstdDecompressSync(compressedBody);
  } catch (error) {
    throw new Error(`invalid zstd body: ${errorMessage(error)}`);
  }

  if (typeof metadata.bodySize === "number" && metadata.bodySize && body.length !== metadata.bodySize) {
    throw new Error("assembled body size mismatch");
  }
  // The integrity gate. A wrong dictionary can still decompress into
  // plausible-looking bytes, so nothing reaches upstream without matching the
  // hash the client computed over what it meant to send.
  if (sha256Hex(body) !== metadata.bodySha256) {
    throw new Error("assembled body checksum mismatch");
  }
  return body;
}

/** Best-effort conversation id; used only to decide which snapshots to keep. */
function conversationKeyOf(bodyBuffer) {
  try {
    const parsed = JSON.parse(bodyBuffer.toString("utf8"));
    if (parsed && typeof parsed === "object") {
      if (typeof parsed.prompt_cache_key === "string") {
        return parsed.prompt_cache_key;
      }
      const metadata = parsed.client_metadata;
      if (metadata && typeof metadata === "object") {
        for (const field of ["session_id", "thread_id"]) {
          if (typeof metadata[field] === "string") {
            return metadata[field];
          }
        }
      }
    }
  } catch {
    // not JSON, or not a Codex request
  }
  return "";
}

async function sendGenericUpstream(fetchImpl, router, config, metadata, assembledBody, signal, nativeRequest) {
  const resolved = nativeRequest || router.resolve(metadata, assembledBody);
  relayLog(config, "relay_upstream_route", {
    requestId: metadata.requestId || "",
    path: metadata.path || "",
    targetUrl: metadata.targetUrl || "",
    upstreamUrl: resolved.url || "",
    routed: Boolean(resolved.routed),
    reason: resolved.reason,
    ...(resolved.mappedModel ? { model: resolved.model, mappedModel: resolved.mappedModel } : {}),
    ...(resolved.strippedTools?.length ? { strippedTools: resolved.strippedTools } : {})
  });

  if (resolved.drop) {
    return new Response(null, { status: 204, headers: { "x-relay-upstream": "dropped" } });
  }

  return fetchImpl(resolved.url, {
    method: resolved.method,
    headers: resolved.headers,
    body: resolved.body,
    signal,
    ...(nativeRequest ? { redirect: "error" } : {})
  });
}

// ---------------------------------------------------------------------------
// SWG probes. A corporate web gateway cuts the relay's streamed response
// around 25s in, while a plain slow download on another host runs on. The
// probe replays the streamed response shape one dimension at a time -
// content type, relay headers, body entropy, byte rate, method, path - so a
// tester behind the gateway can find which of them trips it. Nothing here
// touches upstream; the body is generated locally.
// ---------------------------------------------------------------------------

const PROBE_MAX_SECONDS = 300;
const PROBE_MAX_RATE = 5 * 1024 * 1024;
const PROBE_DEFAULTS = { d: 40, rate: 9000, tick: 250, ct: "application/octet-stream", hdr: true, body: "frames" };

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function clampNumber(value, fallback, min, max) {
  if (value === null || value === undefined || value === "") {
    return fallback;
  }
  const parsed = Number(value);
  if (!Number.isFinite(parsed)) {
    return fallback;
  }
  return Math.min(max, Math.max(min, parsed));
}

function probeParams(url) {
  const q = url.searchParams;
  const ct = (q.get("ct") || PROBE_DEFAULTS.ct).replace(/[^\w\/.+-;= ]/g, "").slice(0, 100);
  const body = ["frames", "random", "ascii"].includes(q.get("body")) ? q.get("body") : PROBE_DEFAULTS.body;
  return {
    d: clampNumber(q.get("d"), PROBE_DEFAULTS.d, 0.1, PROBE_MAX_SECONDS),
    rate: clampNumber(q.get("rate"), PROBE_DEFAULTS.rate, 1, PROBE_MAX_RATE),
    tick: clampNumber(q.get("tick"), PROBE_DEFAULTS.tick, 20, 5000),
    ct: ct || PROBE_DEFAULTS.ct,
    hdr: q.get("hdr") === null ? PROBE_DEFAULTS.hdr : !["0", "false", "no"].includes(q.get("hdr")),
    body,
    label: (q.get("label") || "").slice(0, 60)
  };
}

/** The exact header set streamEncryptedResponse puts on the wire. */
function probeReplicaHeaders() {
  return {
    ...buildEncryptedOuterHeaders(),
    [UPSTREAM_STATUS_HEADER]: "200",
    [UPSTREAM_CONTENT_TYPE_HEADER]: "text/event-stream; charset=utf-8",
    [SNAPSHOT_ID_HEADER]: `snap_${randomBytes(16).toString("hex")}`,
    [SNAPSHOT_BODY_SHA256_HEADER]: createHash("sha256").update("probe").digest("hex")
  };
}

function probeKey(config) {
  const keyId = Object.keys(config.relayEncryptionKeys || {})[0];
  if (keyId) {
    try {
      return { keyId, key: getEncryptionKey(config, keyId) };
    } catch {
      // fall through to a throwaway key: the probe only needs realistic bytes
    }
  }
  return { keyId: "probe", key: randomBytes(32) };
}

/** One SSE-looking plaintext chunk, so the ascii variant is not just padding. */
function probeAsciiChunk(size, seq) {
  let text = "";
  while (text.length < size) {
    text += `data: {"type":"response.output_text.delta","seq":${seq},"delta":"probe text chunk ${text.length}"}\n\n`;
  }
  return Buffer.from(text.slice(0, size), "utf8");
}

function probeChunk(mode, size, seq, encryption) {
  if (mode === "ascii") {
    return probeAsciiChunk(size, seq);
  }
  if (mode === "random") {
    return randomBytes(size);
  }
  return encodeEncryptedFrame("data", encryption.keyId, encryption.key, probeAsciiChunk(size, seq), { seq });
}

async function handleProbeDrip(config, request, response, url) {
  if (!isRelayAuthorized(config, request)) {
    sendJson(response, 401, { error: { message: "relay auth failed" } });
    return true;
  }
  // Drain whatever body came with the request so keep-alive stays usable.
  request.resume();
  const params = probeParams(url);
  const encryption = probeKey(config);
  const headers = params.hdr
    ? { ...probeReplicaHeaders(), "content-type": params.ct }
    : { "content-type": params.ct };
  const chunkSize = Math.max(1, Math.round((params.rate * params.tick) / 1000));
  const startedAt = Date.now();
  let sent = 0;
  let seq = 0;
  let clientGone = false;

  const summary = (reason) => ({
    probe: "drip",
    label: params.label,
    method: request.method,
    path: url.pathname,
    params: { d: params.d, rate: params.rate, tick: params.tick, ct: params.ct, hdr: params.hdr, body: params.body },
    reason,
    elapsedMs: Date.now() - startedAt,
    bytesSent: sent,
    chunks: seq,
    clientGone
  });

  response.on("close", () => {
    if (!response.writableEnded) {
      clientGone = true;
    }
  });

  response.writeHead(200, headers);
  if (params.body === "frames" && params.hdr) {
    const meta = encodeEncryptedFrame(
      "meta",
      encryption.keyId,
      encryption.key,
      Buffer.from(JSON.stringify({ status: 200, headers: { "content-type": "text/event-stream" } }), "utf8"),
      { seq: 0 }
    );
    response.write(meta);
    sent += meta.length;
  }
  seq = 1;
  while (Date.now() - startedAt < params.d * 1000) {
    if (response.destroyed || response.writableEnded) {
      clientGone = true;
      break;
    }
    const chunk = probeChunk(params.body, chunkSize, seq, encryption);
    response.write(chunk);
    sent += chunk.length;
    seq += 1;
    await sleep(params.tick);
  }
  if (!clientGone && !response.destroyed && !response.writableEnded) {
    response.end();
  }
  // Always logged: the tester behind the gateway sees only their side of the
  // cut, and this line says whether the relay saw the socket close too.
  console.log(`[relay-probe] ${JSON.stringify(summary(clientGone ? "client_gone" : "completed"))}`);
  return true;
}

async function handleProbeDelay(config, request, response, url) {
  if (!isRelayAuthorized(config, request)) {
    sendJson(response, 401, { error: { message: "relay auth failed" } });
    return true;
  }
  request.resume();
  const ms = clampNumber(url.searchParams.get("ms"), 30000, 0, PROBE_MAX_SECONDS * 1000);
  const label = (url.searchParams.get("label") || "").slice(0, 60);
  const startedAt = Date.now();
  let clientGone = false;
  response.on("close", () => {
    if (!response.writableEnded) {
      clientGone = true;
    }
  });
  await sleep(ms);
  if (!clientGone && !response.destroyed) {
    sendJson(response, 200, { ok: true, probe: "delay", ms, elapsedMs: Date.now() - startedAt });
  }
  console.log(
    `[relay-probe] ${JSON.stringify({
      probe: "delay",
      label,
      ms,
      elapsedMs: Date.now() - startedAt,
      clientGone
    })}`
  );
  return true;
}

export function createRelayHandlers(config, dependencies) {
  const upstreamRouter = dependencies.upstreamRouter || createUpstreamRouter(config);
  const snapshotCipher = createSnapshotCipher(config);
  const store = new ChunkRequestStore(config.relayStorageDir, config.relayRequestTtlMs, [AGY_SNAPSHOT_DIR]);
  function createSnapshotStore(dir) {
    return new RelaySnapshotStore(dir, config.relaySnapshotTtlMs, snapshotCipher, {
      maxSnapshots: config.relayMaxSnapshots,
      maxBytes: config.relayMaxSnapshotBytes,
      keepPerConversation: config.relayKeepPerConversation
    });
  }
  const snapshotStore = createSnapshotStore(config.relayStorageDir);
  // AGY uses its own dictionaries. The Codex snapshot download endpoint never
  // searches them, and the OAuth prelude is excluded from both stores.
  const agySnapshots = config.relayAgyNativeEnabled
    ? createSnapshotStore(join(config.relayStorageDir, AGY_SNAPSHOT_DIR))
    : null;
  function requestSnapshotStore(metadata) {
    return isAgyNativeRequest(metadata) ? agySnapshots : snapshotStore;
  }
  const { createAbortSignal } = dependencies;
  const waitTimeoutDefaultMs = Math.max(100, config.relayWaitTimeoutMs ?? 25_000);
  const jobIdleTimeoutMs = Math.max(100, config.relayJobIdleTimeoutMs ?? 90_000);
  const streamKeepaliveDefaultMs = Math.max(0, config.relayStreamKeepaliveMs ?? 25_000);
  const activeJobs = new Map();

  async function cancelUpstreamBody(upstream) {
    try {
      await upstream?.body?.cancel?.();
    } catch {
      // Best-effort body cancellation during cleanup.
    }
  }

  function clearJobIdleTimer(job) {
    if (job.idleTimer) {
      clearTimeout(job.idleTimer);
      job.idleTimer = null;
    }
  }

  function notifyJobWaiters(job) {
    for (const wake of job.waiters) {
      wake();
    }
    job.waiters.clear();
  }

  function abortJob(job, reason) {
    if (job.state === "aborted" || job.state === "streaming") {
      return;
    }
    clearJobIdleTimer(job);
    const previousState = job.state;
    job.state = "aborted";
    activeJobs.delete(job.requestId);
    if (!job.upstreamController.signal.aborted) {
      job.upstreamController.abort();
    }
    if (job.upstream) {
      void cancelUpstreamBody(job.upstream);
      job.upstream = null;
    }
    notifyJobWaiters(job);
    relayLog(config, "relay_job_aborted", {
      requestId: job.requestId,
      path: job.path,
      previousState,
      reason,
      elapsedMs: Date.now() - job.startedAt
    });
  }

  function scheduleJobIdleCleanup(job) {
    clearJobIdleTimer(job);
    if (job.activeWaiters > 0 || job.state === "streaming" || job.state === "aborted") {
      return;
    }
    job.idleTimer = setTimeout(() => {
      job.idleTimer = null;
      if (job.activeWaiters > 0 || job.state === "streaming" || job.state === "aborted") {
        return;
      }
      abortJob(job, job.state === "ready" ? "unclaimed_timeout" : "idle_timeout");
    }, jobIdleTimeoutMs);
    job.idleTimer.unref?.();
  }

  async function maybeCreateSnapshot(requestSnapshots, upstream, { requestId, parsed, requestMetadata, requestBody, nativeRequest }) {
    // Only snapshot what actually reached upstream, so the two sides cannot
    // end up disagreeing about the base after a failed request.
    if (upstream.status < 200 || upstream.status >= 300) {
      return null;
    }
    const snapshotBody = nativeRequest?.plaintext ?? requestBody;
    const conversationKey = nativeRequest
      ? createHmac("sha256", parsed.key)
          .update("agy-snapshot\0")
          .update(nativeRequest.headers.get("authorization"))
          .digest("hex")
      : conversationKeyOf(requestBody);
    const candidate = {
      snapshotId: `snap_${randomBytes(16).toString("hex")}`,
      createdAt: Date.now(),
      conversationKey,
      bodySha256: nativeRequest ? sha256Hex(snapshotBody) : parsed.metadata.bodySha256,
      bodySize: snapshotBody.length,
      targetUrl: requestMetadata.targetUrl
    };
    try {
      await requestSnapshots.createSnapshot(candidate, snapshotBody);
      relayLog(config, "relay_snapshot_created", {
        requestId,
        snapshotId: candidate.snapshotId,
        conversationKey: candidate.conversationKey,
        bytes: candidate.bodySize
      });
      return candidate;
    } catch (error) {
      relayLog(config, "relay_snapshot_skipped", {
        requestId,
        reason: errorMessage(error)
      });
      return null;
    }
  }

  async function assembleUploadedRequest(response, requestId) {
    let assembled;
    let parsed;
    let responseEncryption;
    try {
      assembled = await store.assemble(requestId);
      if (assembled.metadata.version !== "v5") {
        throw new Error("request is not a v5 upload");
      }
      parsed = decryptInitMetadata(config, assembled.metadata.enc);
      validateInitMetadata(parsed.metadata);
      validateAgyNativeMetadata(parsed.metadata, config.relayAgyNativeEnabled);
      responseEncryption = {
        keyId: assembled.metadata.enc.keyId,
        key: getEncryptionKey(config, assembled.metadata.enc.keyId)
      };
    } catch (error) {
      sendJson(response, 409, { error: { message: errorMessage(error) } }, { "cache-control": "no-store" });
      return null;
    }

    const baseSnapshotId = parsed.metadata.baseSnapshotId || "";
    const requestSnapshots = requestSnapshotStore(parsed.metadata);
    let dictionary = null;
    if (baseSnapshotId) {
      try {
        dictionary = (await requestSnapshots.getSnapshot(baseSnapshotId)).body;
      } catch {
        // Evicted between init and start/complete.
        sendBaseUnavailable(response, requestId, baseSnapshotId);
        return null;
      }
    }

    let requestBody;
    let nativeRequest;
    try {
      requestBody = decodeRelayCompressedBody(
        parsed.metadata,
        decodeRequestChunkFrames(parsed.key, assembled.body),
        dictionary
      );
      if (isAgyNativeRequest(parsed.metadata)) {
        nativeRequest = decodeAgyNativeRequest(requestBody);
      }
    } catch (error) {
      const message = errorMessage(error);
      sendJson(response, message.includes("checksum") ? 409 : 400, { error: { message } }, { "cache-control": "no-store" });
      return null;
    }

    const requestMetadata = {
      requestId,
      method: parsed.metadata.method,
      path: parsed.metadata.path,
      targetUrl: parsed.metadata.targetUrl,
      headers: normalizeStoredHeaders(parsed.metadata.headers)
    };

    relayLog(config, "relay_assembled", {
      requestId,
      path: requestMetadata.path,
      chunkCount: assembled.metadata.chunkCount,
      wireBytes: parsed.metadata.compressedBodySize,
      bodyBytes: requestBody.length,
      baseSnapshotId,
      savedRatio: Number((requestBody.length / Math.max(1, parsed.metadata.compressedBodySize)).toFixed(1))
    });

    return {
      parsed,
      responseEncryption,
      requestSnapshots,
      requestBody,
      nativeRequest,
      requestMetadata
    };
  }

  /**
   * Writes the upstream response back as AES-256-GCM frames. Status, content
   * type and the snapshot id go out as clear headers so the client can start
   * streaming before the body arrives; the body itself is always ciphertext.
   */
  async function streamEncryptedResponse(response, upstream, extraHeaders, encryption, { keepaliveMs = 0 } = {}) {
    const headers = { ...proxyResponseHeaders(upstream), ...extraHeaders };

    response.writeHead(200, {
      ...buildEncryptedOuterHeaders(),
      ...extraHeaders,
      [UPSTREAM_STATUS_HEADER]: String(upstream.status),
      ...(headers["content-type"] ? { [UPSTREAM_CONTENT_TYPE_HEADER]: headers["content-type"] } : {})
    });
    response.write(
      encodeEncryptedFrame(
        "meta",
        encryption.keyId,
        encryption.key,
        Buffer.from(JSON.stringify({ status: upstream.status, headers }), "utf8"),
        { seq: 0 }
      )
    );

    let seq = 1;
    let droppedAfter = 0;
    let keepaliveFrames = 0;
    let keepaliveTimer = null;
    const armKeepalive = () => {
      if (keepaliveTimer) {
        clearTimeout(keepaliveTimer);
        keepaliveTimer = null;
      }
      if (keepaliveMs <= 0 || response.destroyed || response.writableEnded) {
        return;
      }
      keepaliveTimer = setTimeout(() => {
        keepaliveTimer = null;
        if (response.destroyed || response.writableEnded) {
          return;
        }
        response.write(
          encodeEncryptedFrame("keepalive", encryption.keyId, encryption.key, Buffer.alloc(0), { ts: Date.now() })
        );
        keepaliveFrames += 1;
        armKeepalive();
      }, keepaliveMs);
      keepaliveTimer.unref?.();
    };

    const bodyHash = createHash("sha256");
    try {
      if (upstream.body) {
        armKeepalive();
        for await (const chunk of upstream.body) {
          const buffer = Buffer.from(chunk);
          bodyHash.update(buffer);
          // write() does not throw once the peer is gone, so a dropped frame is
          // invisible unless we check the socket ourselves.
          if (response.destroyed || response.writableEnded) {
            droppedAfter += 1;
            continue;
          }
          response.write(encodeEncryptedFrame("data", encryption.keyId, encryption.key, buffer, { seq }));
          seq += 1;
          armKeepalive();
        }
      }
    } finally {
      if (keepaliveTimer) {
        clearTimeout(keepaliveTimer);
        keepaliveTimer = null;
      }
    }

    const clientGone = response.destroyed || response.writableEnded;
    if (!clientGone) {
      // A terminal frame, so the client can tell a complete response from a
      // truncated one. Without it a connection dropped mid-stream decrypts
      // into a shorter but perfectly valid-looking answer.
      response.write(
        encodeEncryptedFrame(
          "end",
          encryption.keyId,
          encryption.key,
          Buffer.from(
            JSON.stringify({ dataFrames: seq - 1, bodySha256: bodyHash.digest("hex") }),
            "utf8"
          ),
          { seq }
        )
      );
      response.end();
    }
    return { frames: seq - 1, keepaliveFrames, clientGone, droppedFrames: droppedAfter };
  }

  function handleUpstreamFailure(response, error, { requestId, path, abortSignal, elapsedMs }) {
    const message = errorMessage(error);
    relayLog(config, "relay_complete_failed", {
      requestId,
      reason: message,
      elapsedMs,
      error: serializeError(error),
      clientDisconnected: abortSignal.aborted
    });
    if (config.relayDebugLog) {
      logError("[relay-upstream-error]", { requestId, path, elapsedMs, clientDisconnected: abortSignal.aborted }, error);
    }
    if (abortSignal.aborted) {
      if (!response.destroyed) {
        response.destroy();
      }
      return true;
    }
    if (!response.headersSent && !response.writableEnded) {
      sendJson(response, 502, { error: { message } }, { "cache-control": "no-store" });
      return true;
    }
    throw error;
  }

  function sendBaseUnavailable(response, requestId, baseSnapshotId) {
    relayLog(config, "relay_base_snapshot_missing", { requestId, baseSnapshotId });
    sendJson(response, 409, {
      error: {
        code: "base_snapshot_unavailable",
        baseSnapshotId,
        message: "base snapshot unavailable"
      }
    });
    return true;
  }

  async function handleInit(request, response) {
    if (!isRelayAuthorized(config, request)) {
      sendJson(response, 401, { error: { message: "relay auth failed" } });
      return true;
    }

    let body;
    let metadata;
    try {
      body = await readJsonBody(request);
      if (!isEncryptedInit(body)) {
        sendJson(response, 400, {
          error: { message: "invalid relay v5 init payload: an encrypted envelope is required" }
        });
        return true;
      }
      metadata = decryptInitMetadata(config, body.enc).metadata;
      validateInitMetadata(metadata);
      validateAgyNativeMetadata(metadata, config.relayAgyNativeEnabled);
    } catch (error) {
      sendJson(response, 400, { error: { message: errorMessage(error) } });
      return true;
    }

    // Checked before a single chunk is uploaded. If the base is gone the client
    // has to recompress without a dictionary, and there is no reason to make it
    // pay for the upload twice.
    const baseSnapshotId = metadata.baseSnapshotId || "";
    if (baseSnapshotId && !(await requestSnapshotStore(metadata).hasSnapshot(baseSnapshotId))) {
      return sendBaseUnavailable(response, body.requestId, baseSnapshotId);
    }

    await store.createRequest({
      version: "v5",
      requestId: body.requestId,
      chunkCount: body.chunkCount,
      createdAt: Date.now(),
      enc: body.enc
    });
    relayLog(config, "relay_init_received", {
      requestId: body.requestId,
      chunkCount: body.chunkCount,
      keyId: body.enc.keyId,
      baseSnapshotId,
      compressedBodySize: metadata.compressedBodySize
    });
    sendJson(response, 202, { ok: true, requestId: body.requestId, version: "v5" });
    return true;
  }

  async function handleChunk(request, response, requestId, index) {
    if (!isRelayAuthorized(config, request)) {
      sendJson(response, 401, { error: { message: "relay auth failed" } });
      return true;
    }

    const chunk = await readRawBody(request);
    const expectedSha256 = getHeader(request, "x-chunk-sha256");
    const expectedSize = getHeader(request, "x-chunk-size");
    const iv = getHeader(request, "x-chunk-iv");
    const tag = getHeader(request, "x-chunk-tag");

    if (!iv || !tag) {
      sendJson(response, 400, { error: { message: "missing chunk encryption headers" } });
      return true;
    }
    if (expectedSize !== undefined && Number(expectedSize) !== chunk.length) {
      sendJson(response, 400, { error: { message: "chunk size mismatch" } });
      return true;
    }
    if (expectedSha256 && sha256Hex(chunk) !== expectedSha256) {
      sendJson(response, 400, { error: { message: "chunk checksum mismatch" } });
      return true;
    }

    await store.writeChunk(
      requestId,
      index,
      encodeFrame({ type: "requestChunk", alg: AES_256_GCM, iv, tag }, chunk)
    );
    relayLog(config, "relay_chunk_received", { requestId, index, ciphertextBytes: chunk.length });
    sendJson(response, 202, { ok: true, requestId, index, bytes: chunk.length, version: "v5" });
    return true;
  }

  async function handleComplete(request, response) {
    if (!isRelayAuthorized(config, request)) {
      sendJson(response, 401, { error: { message: "relay auth failed" } });
      return true;
    }

    const abortSignal = createAbortSignal(request, response);
    const body = await readJsonBody(request);
    if (typeof body.requestId !== "string") {
      sendJson(response, 400, { error: { message: "invalid relay complete payload" } });
      return true;
    }

    const decoded = await assembleUploadedRequest(response, body.requestId);
    if (!decoded) {
      return true;
    }

    const { parsed, responseEncryption, requestSnapshots, requestBody, nativeRequest, requestMetadata } = decoded;
    const startedAt = Date.now();
    try {
      const upstream = await sendGenericUpstream(
        fetch,
        upstreamRouter,
        config,
        requestMetadata,
        requestBody,
        abortSignal,
        nativeRequest
      );
      const ttfbMs = Date.now() - startedAt;

      const snapshotMetadata = await maybeCreateSnapshot(requestSnapshots, upstream, {
        requestId: body.requestId,
        parsed,
        requestMetadata,
        requestBody,
        nativeRequest
      });

      const streamed = await streamEncryptedResponse(
        response,
        upstream,
        snapshotMetadata
          ? {
              [SNAPSHOT_ID_HEADER]: snapshotMetadata.snapshotId,
              [SNAPSHOT_BODY_SHA256_HEADER]: snapshotMetadata.bodySha256
            }
          : {},
        responseEncryption
      );
      await store.remove(body.requestId);
      relayLog(config, "relay_complete_finished", {
        requestId: body.requestId,
        status: upstream.status,
        ttfbMs,
        totalMs: Date.now() - startedAt,
        frames: streamed.frames,
        clientGone: streamed.clientGone,
        droppedFrames: streamed.droppedFrames
      });
      return true;
    } catch (error) {
      return handleUpstreamFailure(response, error, {
        requestId: body.requestId,
        path: requestMetadata.path,
        abortSignal,
        elapsedMs: Date.now() - startedAt
      });
    }
  }

  async function handleStart(request, response) {
    if (!isRelayAuthorized(config, request)) {
      sendJson(response, 401, { error: { message: "relay auth failed" } }, { "cache-control": "no-store" });
      return true;
    }

    let body;
    try {
      body = await readJsonBody(request);
    } catch (error) {
      sendJson(response, 400, { error: { message: errorMessage(error) } }, { "cache-control": "no-store" });
      return true;
    }
    if (typeof body.requestId !== "string" || !body.requestId) {
      sendJson(response, 400, { error: { message: "invalid relay start payload" } }, { "cache-control": "no-store" });
      return true;
    }

    const requestId = body.requestId;
    const existing = activeJobs.get(requestId);
    if (existing) {
      existing.lastSeenAt = Date.now();
      scheduleJobIdleCleanup(existing);
      sendJson(
        response,
        202,
        { ok: true, requestId, state: existing.state, version: "v5" },
        { "cache-control": "no-store" }
      );
      return true;
    }

    const decoded = await assembleUploadedRequest(response, requestId);
    if (!decoded) {
      return true;
    }

    await store.remove(requestId);
    const { parsed, responseEncryption, requestSnapshots, requestBody, nativeRequest, requestMetadata } = decoded;
    const upstreamController = new AbortController();
    const job = {
      requestId,
      path: requestMetadata.path,
      state: "pending",
      startedAt: Date.now(),
      readyAt: null,
      ttfbMs: null,
      lastSeenAt: Date.now(),
      activeWaiters: 0,
      waiters: new Set(),
      upstreamController,
      upstream: null,
      snapshotMetadata: null,
      responseEncryption,
      error: null,
      idleTimer: null
    };
    activeJobs.set(requestId, job);
    scheduleJobIdleCleanup(job);

    relayLog(config, "relay_start_accepted", {
      requestId,
      path: requestMetadata.path
    });

    (async () => {
      try {
        const upstream = await sendGenericUpstream(
          fetch,
          upstreamRouter,
          config,
          requestMetadata,
          requestBody,
          upstreamController.signal,
          nativeRequest
        );
        const ttfbMs = Date.now() - job.startedAt;
        if (job.state === "aborted") {
          await cancelUpstreamBody(upstream);
          return;
        }
        const snapshotMetadata = await maybeCreateSnapshot(requestSnapshots, upstream, {
          requestId,
          parsed,
          requestMetadata,
          requestBody,
          nativeRequest
        });
        if (job.state === "aborted") {
          await cancelUpstreamBody(upstream);
          return;
        }
        job.upstream = upstream;
        job.snapshotMetadata = snapshotMetadata;
        job.readyAt = Date.now();
        job.ttfbMs = ttfbMs;
        job.state = "ready";
        relayLog(config, "relay_upstream_ready", {
          requestId,
          path: requestMetadata.path,
          status: upstream.status,
          ttfbMs,
          snapshotId: snapshotMetadata?.snapshotId || ""
        });
        notifyJobWaiters(job);
        scheduleJobIdleCleanup(job);
      } catch (error) {
        const elapsedMs = Date.now() - job.startedAt;
        if (job.state === "aborted") {
          return;
        }
        job.error = error;
        job.ttfbMs = elapsedMs;
        job.state = "failed";
        relayLog(config, "relay_upstream_failed", {
          requestId,
          path: requestMetadata.path,
          elapsedMs,
          reason: errorMessage(error),
          error: serializeError(error),
          aborted: upstreamController.signal.aborted
        });
        if (config.relayDebugLog) {
          logError("[relay-upstream-error]", { requestId, path: requestMetadata.path, elapsedMs }, error);
        }
        notifyJobWaiters(job);
        scheduleJobIdleCleanup(job);
      }
    })();

    sendJson(
      response,
      202,
      { ok: true, requestId, state: "pending", version: "v5" },
      { "cache-control": "no-store" }
    );
    return true;
  }

  async function handleWait(request, response, requestId, url) {
    if (!isRelayAuthorized(config, request)) {
      sendJson(response, 401, { error: { message: "relay auth failed" } }, { "cache-control": "no-store" });
      return true;
    }

    const job = activeJobs.get(requestId);
    if (!job) {
      sendJson(
        response,
        404,
        { error: { code: "request_not_found", message: "relay request not found" } },
        { "cache-control": "no-store" }
      );
      return true;
    }

    const abortSignal = createAbortSignal(request, response);
    const waitMs = clampNumber(url.searchParams.get("timeoutMs"), waitTimeoutDefaultMs, 50, waitTimeoutDefaultMs);
    job.lastSeenAt = Date.now();
    clearJobIdleTimer(job);
    job.activeWaiters += 1;

    try {
      if (job.state === "pending" && !abortSignal.aborted) {
        await new Promise((resolve) => {
          let settled = false;
          const done = () => {
            if (settled) {
              return;
            }
            settled = true;
            clearTimeout(timer);
            job.waiters.delete(done);
            abortSignal.removeEventListener("abort", done);
            resolve();
          };
          const timer = setTimeout(done, waitMs);
          timer.unref?.();
          job.waiters.add(done);
          abortSignal.addEventListener("abort", done, { once: true });
        });
      }
    } finally {
      job.activeWaiters = Math.max(0, job.activeWaiters - 1);
      job.lastSeenAt = Date.now();
      scheduleJobIdleCleanup(job);
    }

    if (abortSignal.aborted || response.destroyed || response.writableEnded) {
      return true;
    }

    if (job.state === "ready") {
      sendJson(
        response,
        200,
        {
          ok: true,
          requestId,
          state: "ready",
          status: job.upstream.status,
          ttfbMs: job.ttfbMs,
          version: "v5"
        },
        { "cache-control": "no-store" }
      );
      return true;
    }

    if (job.state === "pending") {
      sendJson(
        response,
        202,
        {
          ok: true,
          requestId,
          state: "pending",
          elapsedMs: Date.now() - job.startedAt,
          version: "v5"
        },
        { "cache-control": "no-store" }
      );
      return true;
    }

    if (job.state === "failed") {
      clearJobIdleTimer(job);
      activeJobs.delete(requestId);
      sendJson(
        response,
        200,
        {
          ok: false,
          requestId,
          state: "failed",
          error: { message: errorMessage(job.error) },
          elapsedMs: job.ttfbMs,
          version: "v5"
        },
        { "cache-control": "no-store" }
      );
      return true;
    }

    sendJson(
      response,
      409,
      { error: { code: "request_consumed", message: "relay request is no longer waitable" } },
      { "cache-control": "no-store" }
    );
    return true;
  }

  async function handleStream(request, response, requestId) {
    if (!isRelayAuthorized(config, request)) {
      sendJson(response, 401, { error: { message: "relay auth failed" } }, { "cache-control": "no-store" });
      return true;
    }

    const job = activeJobs.get(requestId);
    if (!job) {
      sendJson(
        response,
        404,
        { error: { code: "request_not_found", message: "relay request not found" } },
        { "cache-control": "no-store" }
      );
      return true;
    }
    if (job.state === "pending") {
      sendJson(
        response,
        409,
        { error: { code: "request_not_ready", message: "relay request is not ready" } },
        { "cache-control": "no-store" }
      );
      return true;
    }
    if (job.state === "failed") {
      clearJobIdleTimer(job);
      activeJobs.delete(requestId);
      sendJson(response, 502, { error: { message: errorMessage(job.error) } }, { "cache-control": "no-store" });
      return true;
    }
    if (job.state !== "ready") {
      sendJson(
        response,
        409,
        { error: { code: "request_consumed", message: "relay request already claimed" } },
        { "cache-control": "no-store" }
      );
      return true;
    }

    clearJobIdleTimer(job);
    job.state = "streaming";
    activeJobs.delete(requestId);
    notifyJobWaiters(job);

    const upstream = job.upstream;
    const snapshotMetadata = job.snapshotMetadata;
    job.upstream = null;

    const abortSignal = createAbortSignal(request, response);
    const onStreamAbort = () => {
      if (!job.upstreamController.signal.aborted) {
        job.upstreamController.abort();
      }
      void cancelUpstreamBody(upstream);
    };
    if (abortSignal.aborted) {
      onStreamAbort();
      if (!response.destroyed) {
        response.destroy();
      }
      return true;
    }
    abortSignal.addEventListener("abort", onStreamAbort, { once: true });

    const streamStartedAt = Date.now();
    try {
      const streamed = await streamEncryptedResponse(
        response,
        upstream,
        snapshotMetadata
          ? {
              [SNAPSHOT_ID_HEADER]: snapshotMetadata.snapshotId,
              [SNAPSHOT_BODY_SHA256_HEADER]: snapshotMetadata.bodySha256
            }
          : {},
        job.responseEncryption,
        { keepaliveMs: streamKeepaliveDefaultMs }
      );
      relayLog(config, "relay_stream_finished", {
        requestId,
        status: upstream.status,
        ttfbMs: job.ttfbMs,
        streamMs: Date.now() - streamStartedAt,
        totalMs: Date.now() - job.startedAt,
        frames: streamed.frames,
        keepaliveFrames: streamed.keepaliveFrames,
        clientGone: streamed.clientGone,
        droppedFrames: streamed.droppedFrames
      });
      return true;
    } catch (error) {
      return handleUpstreamFailure(response, error, {
        requestId,
        path: job.path,
        abortSignal,
        elapsedMs: Date.now() - job.startedAt
      });
    } finally {
      abortSignal.removeEventListener("abort", onStreamAbort);
    }
  }

  async function handleCancel(request, response, requestId) {
    if (!isRelayAuthorized(config, request)) {
      sendJson(response, 401, { error: { message: "relay auth failed" } }, { "cache-control": "no-store" });
      return true;
    }
    const job = activeJobs.get(requestId);
    if (job) {
      abortJob(job, "client_cancelled");
    }
    sendJson(response, 200, { ok: true, requestId, cancelled: Boolean(job) }, { "cache-control": "no-store" });
    return true;
  }

  /**
   * Hands a client back a base it lost - typically because its own mitmproxy
   * restarted while the Codex session kept running. The server still holds the
   * conversation's snapshot on disk, so returning it turns what would be one
   * big cold upload into one download plus a tiny incremental upload. The body
   * is conversation content, so it goes back encrypted; only the id and hash
   * ride in the clear.
   */
  async function handleSnapshotFetch(request, response) {
    if (!isRelayAuthorized(config, request)) {
      sendJson(response, 401, { error: { message: "relay auth failed" } });
      return true;
    }

    let body;
    let key;
    try {
      body = await readJsonBody(request);
      if (typeof body.conversationKey !== "string" || !body.conversationKey) {
        sendJson(response, 400, { error: { message: "conversationKey is required" } });
        return true;
      }
      key = getEncryptionKey(config, body.keyId);
    } catch (error) {
      sendJson(response, 400, { error: { message: errorMessage(error) } });
      return true;
    }

    let snapshotId = await snapshotStore.newestForConversation(body.conversationKey);
    // Cross-conversation fallback: a restarted client opening a brand-new
    // conversation shares its instructions and tool definitions with any prior
    // one, so an unrelated recent base still compresses the opener well.
    if (!snapshotId && body.allowCrossConversation) {
      snapshotId = await snapshotStore.newestAny();
    }
    if (!snapshotId) {
      sendJson(response, 404, {
        error: { code: "no_snapshot", message: "no snapshot available" }
      });
      return true;
    }

    let snapshot;
    try {
      snapshot = await snapshotStore.getSnapshot(snapshotId);
    } catch {
      sendJson(response, 404, {
        error: { code: "no_snapshot", message: "snapshot vanished before it could be served" }
      });
      return true;
    }

    const bodySha256 = sha256Hex(snapshot.body);
    relayLog(config, "relay_snapshot_served", {
      conversationKey: body.conversationKey,
      snapshotId,
      bytes: snapshot.body.length
    });
    response.writeHead(200, {
      ...buildEncryptedOuterHeaders(),
      [SNAPSHOT_ID_HEADER]: snapshotId,
      [SNAPSHOT_BODY_SHA256_HEADER]: bodySha256
    });
    response.write(encodeEncryptedFrame("snapshot", body.keyId, key, snapshot.body, { seq: 0 }));
    response.end();
    return true;
  }

  return {
    snapshotStats: () => snapshotStore.stats(),
    agySnapshotStats: () => agySnapshots?.stats(),
    activeJobCount: () => activeJobs.size,
    close: () => {
      for (const job of Array.from(activeJobs.values())) {
        abortJob(job, "server_shutdown");
      }
    },

    async maybeHandle(request, response, url) {
      // One wire protocol. The payload is always the whole request body,
      // zstd-compressed and AES-256-GCM chunked. Supplying a baseSnapshotId
      // means it was compressed against a snapshot both sides hold, which is
      // what makes an incremental turn cost a few hundred bytes instead of
      // re-uploading the entire conversation.
      if (request.method === "POST" && url.pathname === "/relay/v5/request/init") {
        relayLog(config, "relay_route_matched", { method: request.method, path: url.pathname });
        return handleInit(request, response);
      }

      const chunkMatch = /^\/relay\/v5\/request\/chunks\/([^/]+)\/(\d+)$/.exec(url.pathname);
      if (request.method === "PUT" && chunkMatch) {
        return handleChunk(request, response, chunkMatch[1], Number(chunkMatch[2]));
      }

      if (request.method === "POST" && url.pathname === "/relay/v5/request/start") {
        relayLog(config, "relay_route_matched", { method: request.method, path: url.pathname });
        return handleStart(request, response);
      }

      const waitMatch = /^\/relay\/v5\/request\/wait\/([^/]+)$/.exec(url.pathname);
      if ((request.method === "GET" || request.method === "POST") && waitMatch) {
        relayLog(config, "relay_route_matched", { method: request.method, path: url.pathname });
        return handleWait(request, response, waitMatch[1], url);
      }

      const streamMatch = /^\/relay\/v5\/request\/stream\/([^/]+)$/.exec(url.pathname);
      if ((request.method === "GET" || request.method === "POST") && streamMatch) {
        relayLog(config, "relay_route_matched", { method: request.method, path: url.pathname });
        return handleStream(request, response, streamMatch[1]);
      }

      const cancelMatch = /^\/relay\/v5\/request\/([^/]+)$/.exec(url.pathname);
      if (request.method === "DELETE" && cancelMatch) {
        relayLog(config, "relay_route_matched", { method: request.method, path: url.pathname });
        return handleCancel(request, response, cancelMatch[1]);
      }

      if (request.method === "POST" && url.pathname === "/relay/v5/request/complete") {
        // ?probe=drip replays the response shape on the real path, for the
        // case where the gateway keys its policy on the URL.
        if (url.searchParams.get("probe") === "drip") {
          return handleProbeDrip(config, request, response, url);
        }
        relayLog(config, "relay_route_matched", { method: request.method, path: url.pathname });
        return handleComplete(request, response);
      }

      if (url.pathname === "/relay/probe/drip" && (request.method === "POST" || request.method === "GET")) {
        return handleProbeDrip(config, request, response, url);
      }

      if (url.pathname === "/relay/probe/delay" && (request.method === "POST" || request.method === "GET")) {
        return handleProbeDelay(config, request, response, url);
      }

      if (request.method === "POST" && url.pathname === "/relay/v5/snapshot/fetch") {
        relayLog(config, "relay_route_matched", { method: request.method, path: url.pathname });
        return handleSnapshotFetch(request, response);
      }

      return false;
    }
  };
}
