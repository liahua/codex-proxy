import { brotliCompressSync, deflateSync, gzipSync, zstdCompressSync } from "node:zlib";

const RELAY_TARGET = "https://agy.invalid/agy";
const ORIGIN = "https://daily-cloudcode-pa.googleapis.com";
const STREAM_PATH = "/v1internal:streamGenerateContent";
const FORWARDED_HEADERS = new Set(["authorization", "content-type", "content-encoding", "user-agent", "accept"]);

export function isAgyNativeRequest(metadata) {
  return metadata.targetUrl === RELAY_TARGET;
}

export function validateAgyNativeMetadata(metadata, enabled) {
  if (!isAgyNativeRequest(metadata)) return;
  if (!enabled) throw new Error("native AGY relay is disabled");
  if (metadata.method !== "POST" || metadata.path !== "/agy") {
    throw new Error("invalid native AGY relay metadata");
  }
}

export function decodeAgyNativeRequest(payload) {
  // Keep the bearer and other native headers inside the encrypted data chunks.
  // The four-byte prelude length identifies where the untouched HTTP body begins.
  if (payload.length < 4) throw new Error("missing native AGY request prelude");
  const bodyOffset = 4 + payload.readUInt32BE(0);
  if (bodyOffset > payload.length || bodyOffset > 8192) {
    throw new Error("invalid native AGY request prelude length");
  }

  let prelude;
  try {
    prelude = JSON.parse(payload.toString("utf8", 4, bodyOffset));
  } catch {
    throw new Error("invalid native AGY request prelude");
  }
  const [path, nativeHeaders] = Array.isArray(prelude) ? prelude : [];
  if (
    typeof path !== "string" ||
    path.split("?")[0] !== STREAM_PATH ||
    !nativeHeaders ||
    typeof nativeHeaders !== "object" ||
    Array.isArray(nativeHeaders)
  ) {
    throw new Error("invalid native AGY request prelude");
  }

  const url = new URL(ORIGIN + path);
  const headers = new Headers();
  try {
    for (const [name, value] of Object.entries(nativeHeaders)) {
      if (FORWARDED_HEADERS.has(name) && typeof value === "string") headers.set(name, value);
    }
  } catch {
    throw new Error("invalid native AGY request headers");
  }
  if (!/^Bearer [^\s]+$/i.test(headers.get("authorization") || "")) {
    throw new Error("native AGY requires the client's OAuth bearer");
  }

  const plaintext = payload.subarray(bodyOffset);
  return {
    url: url.href,
    method: "POST",
    headers,
    // The client decodes the body so both sides share a plaintext dictionary.
    // When AGY had compressed it, compress it again with the same encoding.
    body: reencodeBody(headers, plaintext),
    plaintext,
    routed: true,
    reason: "agy-native"
  };
}

// Compress again with the same encoding AGY used, so Google receives the
// content-encoding it would have seen without the relay.
const ENCODERS = {
  gzip: gzipSync,
  deflate: deflateSync,
  br: brotliCompressSync,
  zstd: zstdCompressSync
};

function reencodeBody(headers, plaintext) {
  const encoding = (headers.get("content-encoding") || "").trim().toLowerCase();
  if (!encoding || encoding === "identity") return plaintext;
  const encode = ENCODERS[encoding];
  if (!encode) throw new Error(`unsupported native AGY content-encoding: ${encoding}`);
  return encode(plaintext);
}
