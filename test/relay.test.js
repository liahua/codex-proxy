import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdir, mkdtemp, readFile, readdir, rm, utimes } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { brotliDecompressSync, constants as zlibConstants, gunzipSync, inflateSync, zstdCompressSync, zstdDecompressSync } from "node:zlib";
import { createRelayHandlers } from "../src/relay.js";

const TEST_KEY = Buffer.from("0123456789abcdef0123456789abcdef", "utf8");
const TEST_KEY_B64 = TEST_KEY.toString("base64");
const SECRET = "secret";
const TARGET_URL = "https://codex.liahuas.top/v1/responses";

// ---------------------------------------------------------------------------
// crypto + framing, mirroring what the mitm addon does on the client
// ---------------------------------------------------------------------------

function sha256Hex(content) {
  return createHash("sha256").update(content).digest("hex");
}

function encryptAesGcm(plaintext, key = TEST_KEY) {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return { iv: iv.toString("base64"), tag: cipher.getAuthTag().toString("base64"), ciphertext };
}

function decryptAesGcm(iv, tag, ciphertext, key = TEST_KEY) {
  const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(iv, "base64"));
  decipher.setAuthTag(Buffer.from(tag, "base64"));
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

function decodeFrames(buffer) {
  const frames = [];
  let offset = 0;
  while (offset < buffer.length) {
    const headerLength = buffer.readUInt32BE(offset);
    offset += 4;
    const header = JSON.parse(buffer.subarray(offset, offset + headerLength).toString("utf8"));
    offset += headerLength;
    frames.push({ header, payload: buffer.subarray(offset, offset + header.payloadLength) });
    offset += header.payloadLength;
  }
  return frames;
}

/** Decrypts the relay's response frames back into status/headers/body. */
async function decodeRelayResponse(response) {
  if (response.headers.get("x-relay-response-encrypted") !== "aes-256-gcm-frame-v1") {
    return { encrypted: false, status: response.status, headers: {}, body: await response.text() };
  }
  const raw = Buffer.from(await response.arrayBuffer());
  let status = response.status;
  let headers = {};
  let terminal = null;
  let keepaliveFrames = 0;
  const chunks = [];
  for (const frame of decodeFrames(raw)) {
    const plaintext = decryptAesGcm(frame.header.iv, frame.header.tag, frame.payload);
    if (frame.header.type === "meta") {
      const meta = JSON.parse(plaintext.toString("utf8"));
      status = meta.status;
      headers = meta.headers;
      continue;
    }
    if (frame.header.type === "keepalive") {
      keepaliveFrames += 1;
      continue;
    }
    if (frame.header.type === "end") {
      terminal = JSON.parse(plaintext.toString("utf8"));
      continue;
    }
    assert.equal(frame.header.type, "data");
    chunks.push(plaintext);
  }
  const body = Buffer.concat(chunks);
  return {
    encrypted: true,
    status,
    headers,
    body: body.toString("utf8"),
    raw,
    terminal,
    keepaliveFrames,
    dataFrames: chunks.length,
    bodySha256: createHash("sha256").update(body).digest("hex")
  };
}

// ---------------------------------------------------------------------------
// v5 client
// ---------------------------------------------------------------------------

function createRelayClient(baseUrl, { secret = SECRET, keyId = "default" } = {}) {
  const authHeaders = secret ? { "x-relay-secret": secret } : {};

  /**
   * Uploads a whole request body, optionally compressed against a base
   * snapshot as a zstd dictionary. `corruptDictionary` compresses against
   * something other than what the relay will use, to prove the relay refuses
   * to forward a body it cannot verify.
   */
  async function send(requestId, bodyBuffer, options = {}) {
    const { base = null, chunkSize = 1 << 20, headers = {}, path, targetUrl, beforeComplete, zstdParams } = options;
    const payload = base
      ? zstdCompressSync(bodyBuffer, { dictionary: base.dictionary, ...(zstdParams ? { params: zstdParams } : {}) })
      : zstdCompressSync(bodyBuffer, zstdParams ? { params: zstdParams } : undefined);

    const metadata = {
      version: "v5",
      method: "POST",
      path: path ?? "/v1/responses",
      targetUrl: targetUrl ?? TARGET_URL,
      headers: { "content-type": "application/json", ...headers },
      relayTransferEncoding: "zstd",
      bodySize: bodyBuffer.length,
      bodySha256: sha256Hex(bodyBuffer),
      compressedBodySize: payload.length,
      compressedBodySha256: sha256Hex(payload),
      chunkCount: Math.max(1, Math.ceil(payload.length / chunkSize)),
      baseSnapshotId: base ? base.snapshotId : ""
    };
    const envelope = encryptAesGcm(Buffer.from(JSON.stringify(metadata), "utf8"));

    const init = await fetch(`${baseUrl}/relay/v5/request/init`, {
      method: "POST",
      headers: { ...authHeaders, "content-type": "application/json" },
      body: JSON.stringify({
        requestId,
        chunkCount: metadata.chunkCount,
        enc: {
          alg: "aes-256-gcm",
          keyId,
          iv: envelope.iv,
          tag: envelope.tag,
          ciphertext: envelope.ciphertext.toString("base64")
        }
      })
    });
    if (init.status !== 202) {
      return { init, initBody: await init.json(), chunks: [], response: null, decoded: null };
    }

    const chunks = [];
    for (let offset = 0, index = 0; offset < payload.length; offset += chunkSize, index += 1) {
      const encrypted = encryptAesGcm(payload.subarray(offset, offset + chunkSize));
      chunks.push(
        await fetch(`${baseUrl}/relay/v5/request/chunks/${requestId}/${index}`, {
          method: "PUT",
          headers: {
            ...authHeaders,
            "content-type": "application/octet-stream",
            "x-chunk-iv": encrypted.iv,
            "x-chunk-tag": encrypted.tag,
            "x-chunk-size": String(encrypted.ciphertext.length),
            "x-chunk-sha256": sha256Hex(encrypted.ciphertext)
          },
          body: encrypted.ciphertext
        })
      );
    }

    await beforeComplete?.();
    if (options.asyncFlow) {
      const start = await fetch(`${baseUrl}/relay/v5/request/start`, {
        method: "POST",
        headers: { ...authHeaders, "content-type": "application/json" },
        body: JSON.stringify({ requestId })
      });
      const startBody = await start.json();
      if (start.status !== 202) {
        return { init, chunks, start, startBody, waits: [], response: null, decoded: null, wireBytes: payload.length };
      }
      const waits = [];
      const waitTimeoutMs = options.waitTimeoutMs ?? 200;
      while (true) {
        const wait = await fetch(`${baseUrl}/relay/v5/request/wait/${requestId}?timeoutMs=${waitTimeoutMs}`, {
          method: "GET",
          headers: authHeaders
        });
        const waitBody = await wait.json();
        waits.push({ status: wait.status, cacheControl: wait.headers.get("cache-control"), body: waitBody });
        if (waitBody.state === "ready" || waitBody.state === "failed" || wait.status >= 400) {
          break;
        }
      }
      const lastWait = waits[waits.length - 1];
      if (lastWait.body.state !== "ready") {
        return { init, chunks, start, startBody, waits, response: null, decoded: null, wireBytes: payload.length };
      }
      const response = await fetch(`${baseUrl}/relay/v5/request/stream/${requestId}`, {
        method: "GET",
        headers: authHeaders
      });
      return {
        init,
        chunks,
        start,
        startBody,
        waits,
        response,
        decoded: await decodeRelayResponse(response),
        wireBytes: payload.length
      };
    }

    const response = await fetch(`${baseUrl}/relay/v5/request/complete`, {
      method: "POST",
      headers: { ...authHeaders, "content-type": "application/json" },
      body: JSON.stringify({ requestId })
    });
    return {
      init,
      chunks,
      response,
      decoded: await decodeRelayResponse(response),
      wireBytes: payload.length
    };
  }

  async function fetchBase(conversationKey, { keyId = "default", allowCrossConversation = false } = {}) {
    const response = await fetch(`${baseUrl}/relay/v5/snapshot/fetch`, {
      method: "POST",
      headers: { ...authHeaders, "content-type": "application/json" },
      body: JSON.stringify({ conversationKey, keyId, allowCrossConversation })
    });
    if (response.status !== 200) {
      return { status: response.status };
    }
    const raw = Buffer.from(await response.arrayBuffer());
    const bodyChunks = [];
    for (const frame of decodeFrames(raw)) {
      const plaintext = decryptAesGcm(frame.header.iv, frame.header.tag, frame.payload);
      if (frame.header.type === "snapshot") {
        bodyChunks.push(plaintext);
      }
    }
    return {
      status: 200,
      snapshotId: response.headers.get("x-relay-snapshot-id"),
      bodySha256: response.headers.get("x-relay-snapshot-body-sha256"),
      body: Buffer.concat(bodyChunks)
    };
  }

  return { send, fetchBase };
}

// ---------------------------------------------------------------------------
// harness
// ---------------------------------------------------------------------------

function createRelayServer(overrides = {}) {
  return createRelayHandlers(
    {
      relayStorageDir: overrides.relayStorageDir,
      relayRequestTtlMs: overrides.relayRequestTtlMs ?? 60_000,
      relaySnapshotTtlMs: overrides.relaySnapshotTtlMs ?? 60_000,
      relayWaitTimeoutMs: overrides.relayWaitTimeoutMs ?? 25_000,
      relayJobIdleTimeoutMs: overrides.relayJobIdleTimeoutMs ?? 90_000,
      relayStreamKeepaliveMs: overrides.relayStreamKeepaliveMs ?? 25_000,
      relaySharedSecret: overrides.relaySharedSecret ?? SECRET,
      relayEncryptionKeys: overrides.relayEncryptionKeys ?? { default: TEST_KEY_B64 },
      relayMaxSnapshots: overrides.relayMaxSnapshots ?? 500,
      relayMaxSnapshotBytes: overrides.relayMaxSnapshotBytes ?? 2 * 1024 * 1024 * 1024,
      relayKeepPerConversation: overrides.relayKeepPerConversation ?? 10,
      relayDebugLog: false,
      relayUpstreamMode: overrides.relayUpstreamMode ?? "passthrough",
      relayAgyNativeEnabled: overrides.relayAgyNativeEnabled ?? false,
      cpaBaseUrl: overrides.cpaBaseUrl ?? "",
      cpaApiKey: overrides.cpaApiKey ?? "",
      cpaModelMap: overrides.cpaModelMap ?? {},
      cpaForceModel: overrides.cpaForceModel ?? "",
      cpaDropUnmatched: overrides.cpaDropUnmatched ?? false,
      cpaStripToolNames: overrides.cpaStripToolNames ?? []
    },
    {
      createAbortSignal(_request, response) {
        assert.ok(response, "response is required for abort signal creation");
        return new AbortController().signal;
      }
    }
  );
}

async function withRelay(overrides, run, upstreamFactory) {
  const storageDir = await mkdtemp(join(tmpdir(), "codex-relay-"));
  const relayHandlers = createRelayServer({ relayStorageDir: storageDir, ...overrides });
  const captured = [];

  const server = createServer(async (request, response) => {
    const url = new URL(request.url, `http://${request.headers.host}`);
    if (await relayHandlers.maybeHandle(request, response, url)) {
      return;
    }
    response.statusCode = 404;
    response.end("not found");
  });

  const address = await new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve(server.address()));
  });
  const baseUrl = `http://127.0.0.1:${address.port}`;

  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    if (String(url).startsWith(baseUrl)) {
      return originalFetch(url, init);
    }
    captured.push({
      url: String(url),
      method: init.method,
      redirect: init.redirect,
      headers: Object.fromEntries(new Headers(init.headers).entries()),
      body: init.body ? Buffer.from(init.body) : Buffer.alloc(0)
    });
    return upstreamFactory
      ? upstreamFactory(captured.length - 1, init.signal)
      : new Response("data: ok\n\n", { status: 200, headers: { "content-type": "text/event-stream" } });
  };

  try {
    await run({ baseUrl, captured, storageDir, client: createRelayClient(baseUrl), relayHandlers });
  } finally {
    relayHandlers.close();
    globalThis.fetch = originalFetch;
    await new Promise((resolve, reject) => {
      server.close((error) => (error ? reject(error) : resolve()));
    });
    await rm(storageDir, { recursive: true, force: true });
  }
}

const agyRoute = { path: "/agy", targetUrl: "https://agy.invalid/agy", chunkSize: 768 };

function agyPayload(body, path = "/v1internal:streamGenerateContent?alt=sse", bearer = "native-test-oauth", extraHeaders = {}) {
  const prelude = Buffer.from(JSON.stringify([path, {
    authorization: `Bearer ${bearer}`,
    "content-type": "application/json",
    "x-untrusted": "discard",
    ...extraHeaders
  }]));
  const length = Buffer.alloc(4);
  length.writeUInt32BE(prelude.length);
  return Buffer.concat([length, prelude, body]);
}

test("native AGY preserves its body-only dictionary through request cleanup", async () => {
  await withRelay({ relayUpstreamMode: "cpa", cpaBaseUrl: "http://cpa.local", relayAgyNativeEnabled: true },
    async ({ client, captured, storageDir }) => {
      const first = Buffer.from(JSON.stringify({ model: "gemini-4-neon-high", input: randomBytes(4096).toString("hex") }));
      const second = Buffer.concat([first.subarray(0, -1), Buffer.from(',"next":true}')]);

      const cold = await client.send("agy-cold", agyPayload(first), agyRoute);
      assert.equal(cold.decoded.body, "data: ok\n\n");
      assert.ok(cold.chunks.length > 1);
      const snapshotId = cold.response.headers.get("x-relay-snapshot-id");
      assert.equal(cold.response.headers.get("x-relay-snapshot-body-sha256"), sha256Hex(first));
      assert.deepEqual(await readdir(join(storageDir, "agy", "snapshots")), [snapshotId]);
      assert.equal((await client.fetchBase("codex", { allowCrossConversation: true })).status, 404);

      const expired = new Date(Date.now() - 120_000);
      const oldRequestDir = join(storageDir, "old-upload");
      await mkdir(oldRequestDir);
      await utimes(oldRequestDir, expired, expired);
      await utimes(join(storageDir, "agy"), expired, expired);

      const delta = await client.send("agy-delta", agyPayload(second), {
        ...agyRoute,
        base: { snapshotId, dictionary: first }
      });
      assert.equal(delta.decoded.body, "data: ok\n\n");
      assert.equal(delta.chunks.length, 1);
      assert.ok(!(await readdir(storageDir)).includes("old-upload"));
      assert.deepEqual(captured.map((request) => request.body), [first, second]);
      for (const request of captured) {
        assert.equal(request.url, "https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse");
        assert.equal(request.headers.authorization, "Bearer native-test-oauth");
        assert.equal(request.headers["x-untrusted"], undefined);
        assert.equal(request.redirect, "error");
      }

      const rejected = await client.send("agy-invalid-route", agyPayload(first, "//example.com"), agyRoute);
      assert.equal(rejected.response.status, 400);
      assert.equal(captured.length, 2);
    });
});

test("native AGY keeps a plaintext dictionary and re-encodes with the original content-encoding", async () => {
  const decoders = {
    gzip: gunzipSync,
    deflate: inflateSync,
    br: brotliDecompressSync,
    zstd: zstdDecompressSync
  };
  for (const [encoding, decode] of Object.entries(decoders)) {
    await withRelay({ relayAgyNativeEnabled: true }, async ({ client, captured, storageDir }) => {
      const first = Buffer.from(JSON.stringify({ model: "gemini-4-neon-high", input: randomBytes(4096).toString("hex") }));
      const second = Buffer.concat([first.subarray(0, -1), Buffer.from(',"next":true}')]);
      const headers = { "content-encoding": encoding };

      const cold = await client.send("agy-enc-cold", agyPayload(first, undefined, undefined, headers), agyRoute);
      const snapshotId = cold.response.headers.get("x-relay-snapshot-id");
      assert.equal(cold.response.headers.get("x-relay-snapshot-body-sha256"), sha256Hex(first));

      const delta = await client.send("agy-enc-delta", agyPayload(second, undefined, undefined, headers), {
        ...agyRoute,
        base: { snapshotId, dictionary: first }
      });
      assert.equal(delta.response.status, 200);
      assert.equal(delta.chunks.length, 1);
      assert.equal(delta.response.headers.get("x-relay-snapshot-body-sha256"), sha256Hex(second));
      assert.equal((await readdir(join(storageDir, "agy", "snapshots"))).length, 2);

      assert.equal(captured.length, 2);
      for (const [index, plain] of [first, second].entries()) {
        assert.equal(captured[index].headers["content-encoding"], encoding);
        assert.deepEqual(decode(captured[index].body), plain);
      }
    });
  }
});

test("native AGY rejects a content-encoding it cannot reproduce", async () => {
  await withRelay({ relayAgyNativeEnabled: true }, async ({ client, captured }) => {
    const body = Buffer.from(JSON.stringify({ model: "gemini-4-neon-high" }));
    const result = await client.send("agy-enc-unknown", agyPayload(body, undefined, undefined, { "content-encoding": "compress" }), agyRoute);
    assert.equal(result.response.status, 400);
    assert.equal(captured.length, 0);
  });
});

test("native AGY applies retention separately to each credential", async () => {
  await withRelay({ relayAgyNativeEnabled: true, relayKeepPerConversation: 2 },
    async ({ client, storageDir, relayHandlers }) => {
      const snapshots = [];
      for (const [index, bearer] of ["one", "two", "one", "one"].entries()) {
        const body = Buffer.from(JSON.stringify({ turn: index }));
        const result = await client.send(`agy-turn-${index}`, agyPayload(body, undefined, bearer), agyRoute);
        assert.equal(result.response.status, 200);
        snapshots.push(result.response.headers.get("x-relay-snapshot-id"));
      }
      const stored = await readdir(join(storageDir, "agy", "snapshots"));
      assert.deepEqual(stored.sort(), snapshots.slice(1).sort());
      assert.equal((await relayHandlers.agySnapshotStats()).conversations, 2);
      assert.equal((await relayHandlers.snapshotStats()).snapshots, 0);
    });
});

test("an AGY dictionary lost during upload is rejected and removed from the index", async () => {
  await withRelay({ relayAgyNativeEnabled: true }, async ({ client, storageDir, captured, relayHandlers }) => {
    const body = Buffer.from(JSON.stringify({ model: "gemini-4-neon-high" }));
    const cold = await client.send("agy-lost-cold", agyPayload(body), agyRoute);
    const snapshotId = cold.response.headers.get("x-relay-snapshot-id");
    const base = { snapshotId, dictionary: body };
    const lost = await client.send("agy-lost-delta", agyPayload(body), {
      ...agyRoute,
      base,
      beforeComplete: () => rm(join(storageDir, "agy", "snapshots", snapshotId, "body.bin"))
    });
    assert.equal(lost.init.status, 202);
    assert.equal(lost.response.status, 409);
    assert.equal(JSON.parse(lost.decoded.body).error.code, "base_snapshot_unavailable");
    assert.equal((await relayHandlers.agySnapshotStats()).snapshots, 0);

    const stale = await client.send("agy-lost-again", agyPayload(body), { ...agyRoute, base });
    assert.equal(stale.init.status, 409);
    assert.equal(stale.chunks.length, 0);
    assert.equal(captured.length, 1);
  });
});

test("native AGY is rejected at init until enabled", async () => {
  await withRelay({}, async ({ client, captured }) => {
    const result = await client.send("agy-disabled", Buffer.from("unreachable"), {
      path: "/agy", targetUrl: "https://agy.invalid/agy"
    });
    assert.equal(result.init.status, 400);
    assert.match(result.initBody.error.message, /native AGY relay is disabled/);
    assert.equal(captured.length, 0);
  });
});

/**
 * A Codex-shaped body whose turns are individually incompressible, so a
 * dictionary delta is measured against realistic plain-zstd output rather than
 * against boilerplate that any compressor would collapse anyway.
 */
function turnText(index) {
  let text = "";
  for (let i = 0; i < 40; i += 1) {
    text += createHash("sha256").update(`turn-${index}-${i}`).digest("base64");
  }
  return text;
}

function codexBody(turns, conversation = "conv-1") {
  return Buffer.from(
    JSON.stringify({
      model: "gpt-5.5",
      stream: true,
      prompt_cache_key: conversation,
      instructions: "You are a coding agent. ".repeat(200),
      input: Array.from({ length: turns }, (_, index) => ({
        type: "message",
        id: `msg_${index}`,
        role: index % 2 ? "assistant" : "user",
        content: [{ type: "input_text", text: `turn ${index}: ${turnText(index)}` }]
      }))
    }),
    "utf8"
  );
}

function baseFrom(decoded, bodyBuffer) {
  return { snapshotId: decoded.headers["x-relay-snapshot-id"], dictionary: bodyBuffer };
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

test("a cold request round-trips without a dictionary", async () => {
  await withRelay({}, async ({ captured, client }) => {
    const body = codexBody(4);
    const { init, decoded } = await client.send("req_cold", body, { headers: { "x-session-id": "s1" } });

    assert.equal(init.status, 202);
    assert.equal(decoded.status, 200);
    assert.equal(decoded.body, "data: ok\n\n");
    assert.equal(captured.length, 1);
    assert.deepEqual(captured[0].body, body, "upstream must receive the exact bytes the client sent");
    assert.equal(captured[0].headers["x-session-id"], "s1");
    assert.ok(decoded.headers["x-relay-snapshot-id"], "a snapshot must be offered for the next turn");
  });
});

test("the wire cost tracks the new content, not the length of the history", async () => {
  await withRelay({}, async ({ captured, client }) => {
    // Two conversations that differ only in how much history precedes the same
    // single new turn. If cost tracked history the second delta would be far
    // larger; the point of the dictionary is that it does not.
    const shortHistory = codexBody(4, "conv-short");
    const longHistory = codexBody(40, "conv-long");
    const shortCold = await client.send("short_1", shortHistory);
    const longCold = await client.send("long_1", longHistory);

    const shortNext = codexBody(5, "conv-short");
    const longNext = codexBody(41, "conv-long");
    const shortDelta = await client.send("short_2", shortNext, {
      base: baseFrom(shortCold.decoded, shortHistory)
    });
    const longDelta = await client.send("long_2", longNext, {
      base: baseFrom(longCold.decoded, longHistory)
    });

    assert.equal(shortDelta.decoded.status, 200);
    assert.equal(longDelta.decoded.status, 200);
    assert.deepEqual(captured[2].body, shortNext);
    assert.deepEqual(captured[3].body, longNext);

    // The long conversation's body is many times bigger...
    assert.ok(
      longNext.length > shortNext.length * 4,
      `histories should differ substantially: ${longNext.length} vs ${shortNext.length}`
    );
    // ...but its delta is not, because both added exactly one turn.
    assert.ok(
      longDelta.wireBytes < shortDelta.wireBytes * 1.5,
      `delta must not scale with history: ${longDelta.wireBytes} vs ${shortDelta.wireBytes}`
    );
    // And a delta must beat sending the same turn cold.
    assert.ok(
      longDelta.wireBytes * 5 < longCold.wireBytes,
      `delta should be far cheaper than cold: ${longDelta.wireBytes} vs ${longCold.wireBytes}`
    );
  });
});

test("a shorter history still rebuilds, which is what a rewind produces", async () => {
  await withRelay({}, async ({ captured, client }) => {
    const long = codexBody(10);
    const cold = await client.send("req_long", long);

    const rewound = codexBody(4);
    const { decoded } = await client.send("req_rewound", rewound, {
      base: baseFrom(cold.decoded, long)
    });

    assert.equal(decoded.status, 200);
    assert.deepEqual(captured[1].body, rewound);
  });
});

test("a stale base is rejected at init, before any chunk is uploaded", async () => {
  await withRelay({}, async ({ captured, client }) => {
    const body = codexBody(4);
    const { init, initBody, chunks } = await client.send("req_stale", body, {
      base: { snapshotId: "snap_does_not_exist", dictionary: body }
    });

    assert.equal(init.status, 409);
    assert.equal(initBody.error.code, "base_snapshot_unavailable");
    assert.equal(initBody.error.baseSnapshotId, "snap_does_not_exist");
    assert.equal(chunks.length, 0, "no chunk should be uploaded once the base is known to be gone");
    assert.equal(captured.length, 0);
  });
});

test("a body compressed against the wrong base never reaches upstream", async () => {
  await withRelay({}, async ({ captured, client }) => {
    const first = codexBody(4);
    const cold = await client.send("req_a", first);

    // Claim the real snapshot but compress against something else: the relay
    // decompresses into different bytes, and the hash check has to catch it.
    const second = codexBody(6);
    const { response } = await client.send("req_b", second, {
      base: { snapshotId: cold.decoded.headers["x-relay-snapshot-id"], dictionary: codexBody(9) }
    });

    assert.ok([400, 409].includes(response.status), `expected a rejection, got ${response.status}`);
    assert.equal(captured.length, 1, "only the first request may have reached upstream");
  });
});

test("responses are always encrypted frames, never plaintext", async () => {
  await withRelay(
    {},
    async ({ client }) => {
      const { response, decoded } = await client.send("req_enc", codexBody(2));

      assert.equal(response.headers.get("x-relay-response-encrypted"), "aes-256-gcm-frame-v1");
      assert.equal(response.headers.get("content-type"), "application/octet-stream");
      // status and content type ride as clear headers so the client can stream
      assert.equal(response.headers.get("x-relay-upstream-status"), "200");
      assert.equal(response.headers.get("x-relay-upstream-content-type"), "text/event-stream");
      assert.ok(
        !decoded.raw.includes(Buffer.from("top-secret-answer", "utf8")),
        "the response body must not appear in plaintext on the wire"
      );
      assert.equal(decoded.body, "data: top-secret-answer\n\n");
    },
    () =>
      new Response("data: top-secret-answer\n\n", {
        status: 200,
        headers: { "content-type": "text/event-stream" }
      })
  );
});

test("the upstream content-encoding fetch already decoded is not forwarded", async () => {
  await withRelay(
    {},
    async ({ client }) => {
      const { decoded } = await client.send("req_ce", codexBody(2));
      assert.equal(decoded.headers["content-encoding"], undefined);
      assert.equal(decoded.headers["content-length"], undefined);
      assert.equal(decoded.body, "data: ok\n\n");
    },
    () =>
      new Response("data: ok\n\n", {
        status: 200,
        headers: {
          "content-type": "text/event-stream",
          "content-encoding": "gzip",
          "content-length": "999"
        }
      })
  );
});

test("concurrent conversations keep their own base", async () => {
  await withRelay({}, async ({ captured, client }) => {
    const aFirst = codexBody(4, "conv-a");
    const bFirst = codexBody(4, "conv-b");
    const a1 = await client.send("a1", aFirst, {});
    const b1 = await client.send("b1", bFirst, {});

    // Interleaved follow-ups, each against its own conversation's snapshot.
    const aSecond = codexBody(6, "conv-a");
    const bSecond = codexBody(6, "conv-b");
    const a2 = await client.send("a2", aSecond, { base: baseFrom(a1.decoded, aFirst) });
    const b2 = await client.send("b2", bSecond, { base: baseFrom(b1.decoded, bFirst) });

    assert.equal(a2.decoded.status, 200);
    assert.equal(b2.decoded.status, 200);
    assert.deepEqual(captured[2].body, aSecond);
    assert.deepEqual(captured[3].body, bSecond);
  });
});

test("a conversation keeps spares so an in-flight client is not stranded", async () => {
  await withRelay({ relayKeepPerConversation: 10 }, async ({ client, storageDir }) => {
    const first = codexBody(4, "conv-x");
    const one = await client.send("s1", first);

    // Nine more turns, all while the client still believes in s1's snapshot -
    // which is what happens when it has not finished streaming the responses.
    let previous = one;
    let previousBody = first;
    for (const [index, turns] of [6, 8, 10, 12, 14, 16, 18, 20, 22].entries()) {
      const body = codexBody(turns, "conv-x");
      previous = await client.send(`s${index + 2}`, body, {
        base: baseFrom(previous.decoded, previousBody)
      });
      previousBody = body;
      assert.equal(previous.decoded.status, 200);
    }

    // The original base must still work: ten deep is the whole point.
    const late = codexBody(24, "conv-x");
    const { decoded } = await client.send("s_late", late, { base: baseFrom(one.decoded, first) });
    assert.equal(decoded.status, 200, "a base ten turns old must still be usable");

    const kept = await readdir(join(storageDir, "snapshots"));
    assert.ok(kept.length <= 11, `retention should stay bounded, found ${kept.length}`);
  });
});

test("snapshots beyond the per-conversation depth are dropped", async () => {
  await withRelay({ relayKeepPerConversation: 2 }, async ({ client, storageDir }) => {
    const first = codexBody(4, "conv-depth");
    const one = await client.send("d1", first);
    let previous = one;
    let previousBody = first;
    for (const [index, turns] of [6, 8, 10].entries()) {
      const body = codexBody(turns, "conv-depth");
      previous = await client.send(`d${index + 2}`, body, {
        base: baseFrom(previous.decoded, previousBody)
      });
      previousBody = body;
    }

    const kept = await readdir(join(storageDir, "snapshots"));
    assert.ok(kept.length <= 3, `depth 2 should keep at most 3, found ${kept.length}`);

    // The oldest base is gone, and the client is told so rather than guessing.
    const { init, initBody } = await client.send("d_stale", codexBody(12, "conv-depth"), {
      base: baseFrom(one.decoded, first)
    });
    assert.equal(init.status, 409);
    assert.equal(initBody.error.code, "base_snapshot_unavailable");
  });
});

test("the byte cap evicts even when the count is fine", async () => {
  // One snapshot's worth of headroom: everything older has to go.
  await withRelay({ relayMaxSnapshotBytes: 4096, relayMaxSnapshots: 500 }, async ({ client, storageDir }) => {
    for (let index = 0; index < 4; index += 1) {
      const { decoded } = await client.send(`b${index}`, codexBody(6, `conv-b${index}`));
      assert.equal(decoded.status, 200);
    }
    const kept = await readdir(join(storageDir, "snapshots"));
    assert.ok(kept.length < 4, `byte cap should have evicted something, found ${kept.length}`);
    assert.ok(kept.length >= 1, "the newest snapshot must always survive");
  });
});

test("expired snapshots are purged on the next write", async () => {
  await withRelay({ relaySnapshotTtlMs: 1 }, async ({ client, storageDir }) => {
    await client.send("e1", codexBody(4, "conv-e1"));
    await new Promise((resolve) => setTimeout(resolve, 20));
    await client.send("e2", codexBody(4, "conv-e2"));

    const kept = await readdir(join(storageDir, "snapshots"));
    assert.equal(kept.length, 1, "only the snapshot just written should survive its TTL");
  });
});


test("snapshots are encrypted at rest, not plaintext on the volume", async () => {
  const secret = "a-very-private-line-from-the-conversation";
  await withRelay({}, async ({ client, storageDir }) => {
    const body = Buffer.from(
      JSON.stringify({ model: "gpt-5.5", prompt_cache_key: "c", input: [{ text: secret }] }),
      "utf8"
    );
    const { decoded } = await client.send("req_at_rest", body);
    assert.equal(decoded.status, 200);

    const offenders = [];
    async function walk(dir) {
      let entries;
      try {
        entries = await readdir(dir, { withFileTypes: true });
      } catch {
        return;
      }
      for (const entry of entries) {
        const full = join(dir, entry.name);
        if (entry.isDirectory()) {
          await walk(full);
          continue;
        }
        try {
          if ((await readFile(full, "utf8")).includes(secret)) {
            offenders.push(full);
          }
        } catch {
          // binary or removed
        }
      }
    }
    await walk(storageDir);
    assert.deepEqual(offenders, [], `plaintext found on disk: ${offenders.join(", ")}`);

    const [snapshotId] = await readdir(join(storageDir, "snapshots"));
    const envelope = JSON.parse(
      await readFile(join(storageDir, "snapshots", snapshotId, "body.bin"), "utf8")
    );
    assert.equal(envelope.v, 1);
    assert.equal(envelope.alg, "aes-256-gcm");
    assert.ok(envelope.ciphertext);
  });
});

test("an encrypted snapshot still works as a dictionary", async () => {
  await withRelay({}, async ({ captured, client }) => {
    const first = codexBody(4);
    const cold = await client.send("sealed_1", first);
    const second = codexBody(6);
    const { decoded } = await client.send("sealed_2", second, { base: baseFrom(cold.decoded, first) });

    assert.equal(decoded.status, 200);
    assert.deepEqual(captured[1].body, second);
  });
});

test("relay rejects a chunk whose checksum does not match", async () => {
  await withRelay({}, async ({ baseUrl }) => {
    const response = await fetch(`${baseUrl}/relay/v5/request/chunks/req_bad/0`, {
      method: "PUT",
      headers: {
        "x-relay-secret": SECRET,
        "x-chunk-iv": Buffer.alloc(12).toString("base64"),
        "x-chunk-tag": Buffer.alloc(16).toString("base64"),
        "x-chunk-size": "4",
        "x-chunk-sha256": sha256Hex(Buffer.from("nope"))
      },
      body: Buffer.from("evil")
    });
    assert.equal(response.status, 400);
    assert.match((await response.json()).error.message, /checksum mismatch/);
  });
});

test("relay rejects chunks with no encryption headers", async () => {
  await withRelay({}, async ({ baseUrl }) => {
    const response = await fetch(`${baseUrl}/relay/v5/request/chunks/req_x/0`, {
      method: "PUT",
      headers: { "x-relay-secret": SECRET },
      body: Buffer.from("plaintext")
    });
    assert.equal(response.status, 400);
    assert.match((await response.json()).error.message, /missing chunk encryption headers/);
  });
});

test("relay rejects an unencrypted init payload", async () => {
  await withRelay({}, async ({ baseUrl }) => {
    const response = await fetch(`${baseUrl}/relay/v5/request/init`, {
      method: "POST",
      headers: { "x-relay-secret": SECRET, "content-type": "application/json" },
      body: JSON.stringify({ requestId: "req_plain", method: "POST", path: "/x", targetUrl: TARGET_URL })
    });
    assert.equal(response.status, 400);
    assert.match((await response.json()).error.message, /encrypted envelope is required/);
  });
});

test("relay rejects an unknown encryption key id", async () => {
  await withRelay({ relayEncryptionKeys: { other: TEST_KEY_B64 } }, async ({ baseUrl }) => {
    const envelope = encryptAesGcm(Buffer.from("{}", "utf8"));
    const response = await fetch(`${baseUrl}/relay/v5/request/init`, {
      method: "POST",
      headers: { "x-relay-secret": SECRET, "content-type": "application/json" },
      body: JSON.stringify({
        requestId: "req_key",
        chunkCount: 1,
        enc: {
          alg: "aes-256-gcm",
          keyId: "default",
          iv: envelope.iv,
          tag: envelope.tag,
          ciphertext: envelope.ciphertext.toString("base64")
        }
      })
    });
    assert.equal(response.status, 400);
    assert.match((await response.json()).error.message, /unknown encryption keyId/);
  });
});

test("relay rejects calls without the shared secret", async () => {
  await withRelay({}, async ({ baseUrl }) => {
    for (const [path, method] of [
      ["/relay/v5/request/init", "POST"],
      ["/relay/v5/request/chunks/req/0", "PUT"],
      ["/relay/v5/request/complete", "POST"]
    ]) {
      const response = await fetch(`${baseUrl}${path}`, {
        method,
        headers: { "content-type": "application/json" },
        body: method === "POST" ? "{}" : Buffer.alloc(0)
      });
      assert.equal(response.status, 401, `${method} ${path} should require the secret`);
    }
  });
});

test("legacy v1/v2/v4 routes are gone", async () => {
  await withRelay({}, async ({ baseUrl }) => {
    for (const path of [
      "/relay/v1/chunked/init",
      "/relay/v2/chunked/complete",
      "/relay/v4/full/init",
      "/relay/v4/delta/complete",
      "/relay/v4/refs/init"
    ]) {
      const response = await fetch(`${baseUrl}${path}`, {
        method: "POST",
        headers: { "x-relay-secret": SECRET, "content-type": "application/json" },
        body: "{}"
      });
      assert.equal(response.status, 404, `${path} should no longer be routed`);
    }
  });
});

test("a body split across many chunks reassembles", async () => {
  await withRelay({}, async ({ captured, client }) => {
    // incompressible, so it cannot collapse back into a single chunk
    const body = Buffer.from(
      JSON.stringify({ model: "gpt-5.5", blob: randomBytes(120_000).toString("base64") }),
      "utf8"
    );
    const { chunks, decoded } = await client.send("req_big", body, { chunkSize: 20 * 1024 });

    assert.ok(chunks.length > 1, "expected the payload to be split");
    for (const chunk of chunks) {
      assert.equal(chunk.status, 202);
    }
    assert.equal(decoded.status, 200);
    assert.deepEqual(captured[0].body, body);
  });
});

test("an upstream failure surfaces as 502 rather than hanging", async () => {
  await withRelay(
    {},
    async ({ client }) => {
      const { response, decoded } = await client.send("req_502", codexBody(2));
      assert.equal(response.status, 502);
      assert.match(JSON.parse(decoded.body).error.message, /upstream exploded/);
    },
    () => {
      throw new Error("upstream exploded");
    }
  );
});

test("cpa mode retargets the rebuilt request at CPA with its own api key", async () => {
  await withRelay(
    {
      relayUpstreamMode: "cpa",
      cpaBaseUrl: "http://cli-proxy-api:8317",
      cpaApiKey: "cpa-key",
      cpaStripToolNames: ["image_gen"]
    },
    async ({ captured, client }) => {
      const body = Buffer.from(
        JSON.stringify({
          model: "gpt-5.5",
          prompt_cache_key: "conv-cpa",
          tools: [{ type: "function", name: "exec_command" }, { type: "namespace", name: "image_gen" }]
        }),
        "utf8"
      );
      const { decoded } = await client.send("req_cpa", body, {
        headers: { authorization: "Bearer stale", "x-session-id": "sess_cpa" }
      });

      assert.equal(decoded.status, 200);
      assert.equal(captured[0].url, "http://cli-proxy-api:8317/v1/responses");
      assert.equal(captured[0].headers.authorization, "Bearer cpa-key");
      assert.equal(captured[0].headers["x-session-id"], "sess_cpa");
      assert.deepEqual(JSON.parse(captured[0].body.toString("utf8")).tools, [
        { type: "function", name: "exec_command" }
      ]);
    }
  );
});

test("cpa mode can drop non-codex telemetry instead of relaying it", async () => {
  await withRelay(
    {
      relayUpstreamMode: "cpa",
      cpaBaseUrl: "http://cli-proxy-api:8317",
      cpaApiKey: "cpa-key",
      cpaDropUnmatched: true
    },
    async ({ captured, client }) => {
      const { decoded } = await client.send("req_metrics", Buffer.from('{"metrics":[]}', "utf8"), {
        path: "/otlp/v1/metrics",
        targetUrl: "https://ab.chatgpt.com/otlp/v1/metrics"
      });

      assert.equal(decoded.status, 204);
      assert.equal(captured.length, 0, "telemetry must not reach any upstream");
    }
  );
});

test("a terminal frame makes truncation detectable", async () => {
  await withRelay(
    {},
    async ({ client }) => {
      const { decoded } = await client.send("req_terminal", codexBody(2));

      assert.ok(decoded.terminal, "every response must carry a terminal frame");
      assert.equal(decoded.terminal.dataFrames, decoded.dataFrames);
      assert.equal(decoded.terminal.bodySha256, decoded.bodySha256);

      // A client that stopped one frame early would compute a different count
      // and digest, which is exactly what lets it refuse a partial answer.
      assert.notEqual(
        decoded.terminal.bodySha256,
        createHash("sha256").update("data: partial").digest("hex")
      );
    },
    () =>
      new Response("data: one\n\ndata: two\n\ndata: three\n\n", {
        status: 200,
        headers: { "content-type": "text/event-stream" }
      })
  );
});

test("a client can fetch back a base the relay still holds", async () => {
  await withRelay({}, async ({ captured, client }) => {
    const first = codexBody(6, "conv-restart");
    const cold = await client.send("r1", first);
    const storedId = cold.decoded.headers["x-relay-snapshot-id"];

    // Simulate a client restart: it kept nothing. It asks the relay for a base.
    const fetched = await client.fetchBase("conv-restart");
    assert.equal(fetched.status, 200);
    assert.equal(fetched.snapshotId, storedId);
    assert.deepEqual(fetched.body, first, "the fetched base must be the exact bytes both sides compress against");
    assert.equal(fetched.bodySha256, createHash("sha256").update(first).digest("hex"));

    // And it works as a dictionary: the next turn is incremental again.
    const second = codexBody(8, "conv-restart");
    const delta = await client.send("r2", second, {
      base: { snapshotId: fetched.snapshotId, dictionary: fetched.body }
    });
    assert.equal(delta.decoded.status, 200);
    assert.deepEqual(captured[1].body, second);

    // Compare against sending the same turn with no base at all: the fetched
    // base must beat it clearly, which is the whole point of fetching it.
    const noBase = await client.send("r2_nobase", second);
    assert.ok(
      delta.wireBytes * 2 < noBase.wireBytes,
      `fetched base should beat no base: ${delta.wireBytes} vs ${noBase.wireBytes}`
    );
  });
});

test("fetching a base the relay never had returns 404", async () => {
  await withRelay({}, async ({ client }) => {
    const fetched = await client.fetchBase("conv-never-seen");
    assert.equal(fetched.status, 404);
  });
});

test("the snapshot fetch body is ciphertext, and needs the secret", async () => {
  const secret = "a-private-line-in-the-only-request";
  await withRelay({}, async ({ baseUrl, client }) => {
    const body = Buffer.from(
      JSON.stringify({ model: "gpt-5.5", prompt_cache_key: "conv-sec", input: [{ text: secret }] }),
      "utf8"
    );
    await client.send("sec1", body);

    // No secret -> refused.
    const noAuth = await fetch(`${baseUrl}/relay/v5/snapshot/fetch`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ conversationKey: "conv-sec", keyId: "default" })
    });
    assert.equal(noAuth.status, 401);

    // With secret -> served, but the plaintext never appears on the wire.
    const fetched = await client.fetchBase("conv-sec");
    assert.equal(fetched.status, 200);
    const raw = fetched.body; // this is already-decrypted; check the wire form instead
    const wire = await fetch(`${baseUrl}/relay/v5/snapshot/fetch`, {
      method: "POST",
      headers: { "x-relay-secret": SECRET, "content-type": "application/json" },
      body: JSON.stringify({ conversationKey: "conv-sec", keyId: "default" })
    });
    const wireBytes = Buffer.from(await wire.arrayBuffer());
    assert.ok(!wireBytes.includes(Buffer.from(secret, "utf8")), "conversation content must be encrypted on the wire");
    assert.ok(raw.includes(Buffer.from(secret, "utf8")), "the decrypted base should contain the original content");
  });
});

test("cross-conversation fallback warms a new conversation after a restart", async () => {
  await withRelay({}, async ({ client }) => {
    const prior = codexBody(6, "conv-prior");
    await client.send("p1", prior);

    // A different conversation the relay has never seen. By key: 404.
    const byKey = await client.fetchBase("conv-brand-new");
    assert.equal(byKey.status, 404);

    // With the fallback it hands back the prior conversation's base instead.
    const cross = await client.fetchBase("conv-brand-new", { allowCrossConversation: true });
    assert.equal(cross.status, 200);
    assert.deepEqual(cross.body, prior);
  });
});

// ---------------------------------------------------------------------------
// SWG probes
// ---------------------------------------------------------------------------

test("the drip probe replays the streamed response shape and needs the secret", async () => {
  await withRelay({}, async ({ baseUrl }) => {
    const denied = await fetch(`${baseUrl}/relay/probe/drip?d=0.1`, { method: "POST" });
    assert.equal(denied.status, 401);

    const response = await fetch(`${baseUrl}/relay/probe/drip?d=0.3&rate=4000&tick=50`, {
      method: "POST",
      headers: { "x-relay-secret": SECRET, "content-type": "application/json" },
      body: JSON.stringify({ requestId: "probe" })
    });
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("content-type"), "application/octet-stream");
    assert.equal(response.headers.get("x-relay-response-encrypted"), "aes-256-gcm-frame-v1");
    assert.equal(response.headers.get("x-relay-upstream-status"), "200");
    assert.ok(response.headers.get("x-relay-snapshot-id").startsWith("snap_"));
    assert.equal(response.headers.get("cache-control"), "no-store");
    assert.equal(response.headers.get("content-length"), null);

    const raw = Buffer.from(await response.arrayBuffer());
    const frames = decodeFrames(raw);
    assert.equal(frames[0].header.type, "meta");
    assert.ok(frames.length >= 4, `expected several data frames, got ${frames.length}`);
    assert.ok(frames.slice(1).every((frame) => frame.header.type === "data"));
    // real key configured, so the payload decrypts like a real response would
    const plaintext = decryptAesGcm(frames[1].header.iv, frames[1].header.tag, frames[1].payload);
    assert.ok(plaintext.toString("utf8").startsWith("data: "));
  });
});

test("the drip probe can drop the relay headers and switch body and content type", async () => {
  await withRelay({}, async ({ baseUrl }) => {
    const response = await fetch(
      `${baseUrl}/relay/probe/drip?d=0.2&rate=2000&tick=50&hdr=0&body=ascii&ct=text/event-stream`,
      { headers: { "x-relay-secret": SECRET } }
    );
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("content-type"), "text/event-stream");
    assert.equal(response.headers.get("x-relay-response-encrypted"), null);
    assert.equal(response.headers.get("x-relay-upstream-status"), null);
    const text = await response.text();
    assert.ok(text.startsWith("data: "));
    assert.ok(text.length >= 200);

    const random = await fetch(`${baseUrl}/relay/probe/drip?d=0.2&rate=2000&tick=50&body=random`, {
      headers: { "x-relay-secret": SECRET }
    });
    const bytes = Buffer.from(await random.arrayBuffer());
    assert.ok(bytes.length >= 200);
  });
});

test("the drip probe also answers on the real complete path", async () => {
  await withRelay({}, async ({ baseUrl, captured }) => {
    const response = await fetch(`${baseUrl}/relay/v5/request/complete?probe=drip&d=0.2&rate=1000&tick=50`, {
      method: "POST",
      headers: { "x-relay-secret": SECRET, "content-type": "application/json" },
      body: JSON.stringify({ requestId: "probe" })
    });
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("x-relay-response-encrypted"), "aes-256-gcm-frame-v1");
    await response.arrayBuffer();
    assert.equal(captured.length, 0, "a probe must never reach upstream");
  });
});

test("the delay probe stays silent, then answers", async () => {
  await withRelay({}, async ({ baseUrl }) => {
    const startedAt = Date.now();
    const response = await fetch(`${baseUrl}/relay/probe/delay?ms=150`, {
      headers: { "x-relay-secret": SECRET }
    });
    assert.equal(response.status, 200);
    const body = await response.json();
    assert.equal(body.ok, true);
    assert.ok(Date.now() - startedAt >= 140);
  });
});

// ---------------------------------------------------------------------------
// async start / wait / stream + keepalive + multi-MB zstd dictionary
// ---------------------------------------------------------------------------

test("async start/wait/stream splits slow upstream TTFB across short waits", async () => {
  await withRelay(
    { relayWaitTimeoutMs: 120, relayStreamKeepaliveMs: 0 },
    async ({ client, relayHandlers }) => {
      const body = codexBody(4, "conv-slow-ttfb");
      const result = await client.send("slow-ttfb", body, { asyncFlow: true, waitTimeoutMs: 80 });
      assert.equal(result.start.status, 202);
      assert.equal(result.start.headers.get("cache-control"), "no-store");
      assert.ok(result.waits.length >= 3, `expected >=3 wait polls across slow TTFB, got ${result.waits.length}`);
      for (const poll of result.waits.slice(0, -1)) {
        assert.equal(poll.status, 202);
        assert.equal(poll.body.state, "pending");
        assert.equal(poll.cacheControl, "no-store");
      }
      const ready = result.waits[result.waits.length - 1];
      assert.equal(ready.status, 200);
      assert.equal(ready.body.state, "ready");
      assert.equal(ready.body.status, 200);
      assert.ok(ready.body.ttfbMs >= 200);

      assert.equal(result.response.status, 200);
      assert.equal(result.response.headers.get("x-relay-upstream-status"), "200");
      assert.ok(result.response.headers.get("x-relay-snapshot-id").startsWith("snap_"));
      assert.equal(result.decoded.status, 200);
      assert.equal(result.decoded.body, "data: slow-ok\n\n");
      assert.equal(result.decoded.terminal.bodySha256, result.decoded.bodySha256);
      assert.equal(relayHandlers.activeJobCount(), 0);
    },
    async () => {
      await new Promise((resolve) => setTimeout(resolve, 260));
      return new Response("data: slow-ok\n\n", {
        status: 200,
        headers: { "content-type": "text/event-stream" }
      });
    }
  );
});

test("async stream emits encrypted keepalive frames during mid-stream silence", async () => {
  await withRelay(
    { relayWaitTimeoutMs: 500, relayStreamKeepaliveMs: 60 },
    async ({ client }) => {
      const result = await client.send("stream-keepalive", codexBody(2, "conv-ka"), {
        asyncFlow: true,
        waitTimeoutMs: 200
      });
      assert.equal(result.decoded.status, 200);
      assert.equal(result.decoded.body, "data: part1\n\ndata: part2\n\n");
      assert.ok(
        result.decoded.keepaliveFrames >= 2,
        `expected >=2 keepalive frames during 220ms pause, got ${result.decoded.keepaliveFrames}`
      );
      assert.equal(result.decoded.terminal.dataFrames, result.decoded.dataFrames);
      assert.equal(result.decoded.terminal.bodySha256, result.decoded.bodySha256);
    },
    async () => {
      const stream = new ReadableStream({
        async start(controller) {
          controller.enqueue(new TextEncoder().encode("data: part1\n\n"));
          await new Promise((resolve) => setTimeout(resolve, 220));
          controller.enqueue(new TextEncoder().encode("data: part2\n\n"));
          controller.close();
        }
      });
      return new Response(stream, {
        status: 200,
        headers: { "content-type": "text/event-stream" }
      });
    }
  );
});

test("async start/wait/stream preserves non-2xx upstream status and skips snapshotting", async () => {
  await withRelay(
    {},
    async ({ client, relayHandlers }) => {
      const result = await client.send("upstream-429", codexBody(2, "conv-429"), {
        asyncFlow: true,
        waitTimeoutMs: 200
      });
      assert.equal(result.waits[result.waits.length - 1].body.state, "ready");
      assert.equal(result.waits[result.waits.length - 1].body.status, 429);
      assert.equal(result.response.headers.get("x-relay-upstream-status"), "429");
      assert.equal(result.response.headers.get("x-relay-snapshot-id"), null);
      assert.equal(result.decoded.status, 429);
      assert.equal(result.decoded.body, JSON.stringify({ error: { message: "rate limited" } }));
      assert.equal((await relayHandlers.snapshotStats()).snapshots, 0);
    },
    async () =>
      new Response(JSON.stringify({ error: { message: "rate limited" } }), {
        status: 429,
        headers: { "content-type": "application/json" }
      })
  );
});

test("async wait surfaces upstream network failure as state=failed without retry storm", async () => {
  await withRelay(
    {},
    async ({ client, relayHandlers }) => {
      const result = await client.send("upstream-fail", codexBody(2, "conv-fail"), {
        asyncFlow: true,
        waitTimeoutMs: 200
      });
      const last = result.waits[result.waits.length - 1];
      assert.equal(last.status, 200);
      assert.equal(last.body.state, "failed");
      assert.match(last.body.error.message, /connect ECONNREFUSED/);
      assert.equal(relayHandlers.activeJobCount(), 0);
    },
    async () => {
      throw new Error("connect ECONNREFUSED 127.0.0.1:443");
    }
  );
});

test("async start is idempotent and does not trigger duplicate upstream calls", async () => {
  await withRelay(
    {},
    async ({ baseUrl, client, captured }) => {
      const body = codexBody(2, "conv-idem");
      const reqId = "idem-req";
      const payload = zstdCompressSync(body);
      const metadata = {
        version: "v5",
        method: "POST",
        path: "/v1/responses",
        targetUrl: TARGET_URL,
        headers: { "content-type": "application/json" },
        relayTransferEncoding: "zstd",
        bodySize: body.length,
        bodySha256: sha256Hex(body),
        compressedBodySize: payload.length,
        compressedBodySha256: sha256Hex(payload),
        chunkCount: 1,
        baseSnapshotId: ""
      };
      const envelope = encryptAesGcm(Buffer.from(JSON.stringify(metadata), "utf8"));
      const auth = { "x-relay-secret": SECRET, "content-type": "application/json" };
      assert.equal(
        (
          await fetch(`${baseUrl}/relay/v5/request/init`, {
            method: "POST",
            headers: auth,
            body: JSON.stringify({
              requestId: reqId,
              chunkCount: 1,
              enc: {
                alg: "aes-256-gcm",
                keyId: "default",
                iv: envelope.iv,
                tag: envelope.tag,
                ciphertext: envelope.ciphertext.toString("base64")
              }
            })
          })
        ).status,
        202
      );
      const encChunk = encryptAesGcm(payload);
      assert.equal(
        (
          await fetch(`${baseUrl}/relay/v5/request/chunks/${reqId}/0`, {
            method: "PUT",
            headers: {
              "x-relay-secret": SECRET,
              "content-type": "application/octet-stream",
              "x-chunk-iv": encChunk.iv,
              "x-chunk-tag": encChunk.tag,
              "x-chunk-size": String(encChunk.ciphertext.length),
              "x-chunk-sha256": sha256Hex(encChunk.ciphertext)
            },
            body: encChunk.ciphertext
          })
        ).status,
        202
      );

      const firstStart = await fetch(`${baseUrl}/relay/v5/request/start`, {
        method: "POST",
        headers: auth,
        body: JSON.stringify({ requestId: reqId })
      });
      const secondStart = await fetch(`${baseUrl}/relay/v5/request/start`, {
        method: "POST",
        headers: auth,
        body: JSON.stringify({ requestId: reqId })
      });
      assert.equal(firstStart.status, 202);
      assert.equal(secondStart.status, 202);
      assert.equal(captured.length, 1, "retrying /start must not duplicate upstream execution");

      const wait = await fetch(`${baseUrl}/relay/v5/request/wait/${reqId}?timeoutMs=500`, {
        headers: { "x-relay-secret": SECRET }
      });
      assert.equal((await wait.json()).state, "ready");
      const stream = await fetch(`${baseUrl}/relay/v5/request/stream/${reqId}`, {
        headers: { "x-relay-secret": SECRET }
      });
      assert.equal((await decodeRelayResponse(stream)).body, "data: once\n\n");
      // Second stream attempt must fail cleanly (single consumer)
      const secondStream = await fetch(`${baseUrl}/relay/v5/request/stream/${reqId}`, {
        headers: { "x-relay-secret": SECRET }
      });
      assert.equal(secondStream.status, 404);
      void client;
    },
    async () => {
      await new Promise((resolve) => setTimeout(resolve, 100));
      return new Response("data: once\n\n", { status: 200, headers: { "content-type": "text/event-stream" } });
    }
  );
});

test("async cancel and idle timeout abort upstream and release jobs", async () => {
  const seenSignals = [];
  await withRelay(
    { relayJobIdleTimeoutMs: 120 },
    async ({ baseUrl, relayHandlers }) => {
      async function uploadAndStart(reqId) {
        const body = codexBody(2, `conv-${reqId}`);
        const payload = zstdCompressSync(body);
        const metadata = {
          version: "v5",
          method: "POST",
          path: "/v1/responses",
          targetUrl: TARGET_URL,
          headers: { "content-type": "application/json" },
          relayTransferEncoding: "zstd",
          bodySize: body.length,
          bodySha256: sha256Hex(body),
          compressedBodySize: payload.length,
          compressedBodySha256: sha256Hex(payload),
          chunkCount: 1,
          baseSnapshotId: ""
        };
        const envelope = encryptAesGcm(Buffer.from(JSON.stringify(metadata), "utf8"));
        const auth = { "x-relay-secret": SECRET, "content-type": "application/json" };
        await fetch(`${baseUrl}/relay/v5/request/init`, {
          method: "POST",
          headers: auth,
          body: JSON.stringify({
            requestId: reqId,
            chunkCount: 1,
            enc: {
              alg: "aes-256-gcm",
              keyId: "default",
              iv: envelope.iv,
              tag: envelope.tag,
              ciphertext: envelope.ciphertext.toString("base64")
            }
          })
        });
        const encChunk = encryptAesGcm(payload);
        await fetch(`${baseUrl}/relay/v5/request/chunks/${reqId}/0`, {
          method: "PUT",
          headers: {
            "x-relay-secret": SECRET,
            "content-type": "application/octet-stream",
            "x-chunk-iv": encChunk.iv,
            "x-chunk-tag": encChunk.tag,
            "x-chunk-size": String(encChunk.ciphertext.length),
            "x-chunk-sha256": sha256Hex(encChunk.ciphertext)
          },
          body: encChunk.ciphertext
        });
        const start = await fetch(`${baseUrl}/relay/v5/request/start`, {
          method: "POST",
          headers: auth,
          body: JSON.stringify({ requestId: reqId })
        });
        assert.equal(start.status, 202);
      }

      // Explicit DELETE cancels upstream immediately
      await uploadAndStart("explicit-cancel");
      assert.equal(relayHandlers.activeJobCount(), 1);
      const del = await fetch(`${baseUrl}/relay/v5/request/explicit-cancel`, {
        method: "DELETE",
        headers: { "x-relay-secret": SECRET }
      });
      assert.equal(del.status, 200);
      assert.equal((await del.json()).cancelled, true);
      assert.equal(seenSignals[0].aborted, true);
      assert.equal(relayHandlers.activeJobCount(), 0);

      // Abandoned job aborts automatically after relayJobIdleTimeoutMs
      await uploadAndStart("abandoned-job");
      assert.equal(relayHandlers.activeJobCount(), 1);
      await new Promise((resolve) => setTimeout(resolve, 200));
      assert.equal(seenSignals[1].aborted, true);
      assert.equal(relayHandlers.activeJobCount(), 0);
    },
    async (_idx, signal) => {
      seenSignals.push(signal);
      return new Promise((_resolve, reject) => {
        signal.addEventListener("abort", () => reject(new Error("aborted")), { once: true });
      });
    }
  );
});

test("async start returns 409 base_snapshot_unavailable if snapshot vanished mid-upload", async () => {
  await withRelay({ relayAgyNativeEnabled: true }, async ({ client, storageDir }) => {
    const body = Buffer.from(JSON.stringify({ model: "gemini-4-neon-high", input: "hello" }));
    const cold = await client.send("start-409-cold", agyPayload(body), { ...agyRoute, asyncFlow: true });
    const snapshotId = cold.response.headers.get("x-relay-snapshot-id");
    const lost = await client.send("start-409-delta", agyPayload(body), {
      ...agyRoute,
      asyncFlow: true,
      base: { snapshotId, dictionary: body },
      beforeComplete: () => rm(join(storageDir, "agy", "snapshots", snapshotId, "body.bin"))
    });
    assert.equal(lost.init.status, 202);
    assert.equal(lost.start.status, 409);
    assert.equal(lost.startBody.error.code, "base_snapshot_unavailable");
  });
});

test("4MB large-context zstd dictionary delta with scaled windowLog round-trips in a single chunk", async () => {
  await withRelay({ relayAgyNativeEnabled: true }, async ({ client, captured }) => {
    const chunks = [];
    for (let i = 0; i < 1200; i += 1) {
      chunks.push({ role: i % 2 === 0 ? "user" : "model", text: randomBytes(1550).toString("hex") });
    }
    const turn1 = Buffer.from(JSON.stringify({ model: "gemini-4-neon-high", contents: chunks }));
    const turn2 = Buffer.from(
      JSON.stringify({ model: "gemini-4-neon-high", contents: [...chunks, { role: "user", text: "follow up" }] })
    );
    assert.ok(turn1.length > 3_500_000, "test fixture should be >3.5MB");

    const cold = await client.send("agy-4mb-1", agyPayload(turn1), {
      path: "/agy",
      targetUrl: "https://agy.invalid/agy",
      chunkSize: 20 * 1024,
      asyncFlow: true
    });
    const snapshotId = cold.response.headers.get("x-relay-snapshot-id");
    assert.equal(cold.decoded.status, 200);
    assert.ok(cold.chunks.length > 80, "cold 3.8MB upload should span many 20KiB chunks");

    const delta = await client.send("agy-4mb-2", agyPayload(turn2), {
      path: "/agy",
      targetUrl: "https://agy.invalid/agy",
      chunkSize: 20 * 1024,
      asyncFlow: true,
      base: { snapshotId, dictionary: turn1 },
      zstdParams: {
        [zlibConstants.ZSTD_c_compressionLevel]: 3,
        [zlibConstants.ZSTD_c_windowLog]: 24,
        [zlibConstants.ZSTD_c_hashLog]: 20
      }
    });
    assert.equal(delta.decoded.status, 200);
    assert.equal(delta.chunks.length, 1, `expected 1 chunk for 3.8MB delta, got ${delta.chunks.length}`);
    assert.ok(delta.wireBytes < 2048, `expected <2KiB wire delta, got ${delta.wireBytes}`);
    assert.deepEqual(captured[1].body, turn2);
  });
});
