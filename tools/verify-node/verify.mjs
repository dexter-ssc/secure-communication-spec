// Independent check of the DSSC/1 test vectors using the Web Crypto API
// (globalThis.crypto.subtle) as available in Node.js >= 20 and browsers.
//
// This file is written from spec/PROTOCOL.md, not from the Python reference
// generator, so that ambiguities in the specification surface as failures.
//
// Usage: node tools/verify-node/verify.mjs [path/to/test-vectors/v1]

import { readFileSync } from "node:fs";
import { createECDH } from "node:crypto";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const dir = process.argv[2] ?? join(dirname(fileURLToPath(import.meta.url)), "..", "..", "test-vectors", "v1");
const load = (name) => JSON.parse(readFileSync(join(dir, name), "utf8"));

class DsscError extends Error {
  constructor(code) { super(code); this.code = code; }
}
const fail = (code) => { throw new DsscError(code); };

// ---------------------------------------------------------------- encoding
const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
function b64e(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const n = (bytes[i] << 16) | ((bytes[i + 1] ?? 0) << 8) | (bytes[i + 2] ?? 0);
    const chars = Math.min(4, Math.ceil(((bytes.length - i) * 8) / 6));
    for (let j = 0; j < chars; j++) out += B64[(n >> (18 - 6 * j)) & 63];
  }
  return out;
}
function b64d(text, expectedLen) {
  if (typeof text !== "string" || !/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) {
    throw new RangeError("invalid base64url");
  }
  const out = new Uint8Array(Math.floor((text.length * 6) / 8));
  let bits = 0, acc = 0, k = 0;
  for (const ch of text) {
    acc = ((acc << 6) | B64.indexOf(ch)) & 0xffffff;
    bits += 6;
    if (bits >= 8) { bits -= 8; out[k++] = (acc >> bits) & 0xff; }
  }
  if (b64e(out) !== text) throw new RangeError("non-canonical base64url");
  if (expectedLen !== undefined && out.length !== expectedLen) throw new RangeError("wrong length");
  return out;
}
const hex = (b) => Buffer.from(b).toString("hex");
const unhex = (h) => new Uint8Array(Buffer.from(h, "hex"));
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};
const toBytes = (x) => (typeof x === "string" ? enc.encode(x) : x);
const u16 = (n) => { const b = new Uint8Array(2); new DataView(b.buffer).setUint16(0, n); return b; };
const u32 = (n) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n); return b; };
const u64 = (n) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n)); return b; };
const lp = (x) => { const b = toBytes(x); return concat(u32(b.length), b); };

// Section 4.4: integral finite double within range.
const asInt = (v, hi = Number.MAX_SAFE_INTEGER) =>
  typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= hi ? v + 0 : undefined; // +0 normalises -0
function parseObject(text) {
  let v;
  try { v = JSON.parse(text); } catch { return null; }
  return v !== null && typeof v === "object" && !Array.isArray(v) ? v : null;
}
const sameKeys = (o, keys) => {
  const k = Object.keys(o);
  return k.length === keys.length && keys.every((x) => Object.prototype.hasOwnProperty.call(o, x));
};
function checkFields(o, spec) {
  if (!sameKeys(o, Object.keys(spec))) return null;
  const out = {};
  for (const [k, t] of Object.entries(spec)) {
    if (t === "int") { const n = asInt(o[k]); if (n === undefined) return null; out[k] = n; }
    else if (typeof o[k] !== t) return null;
    else out[k] = o[k];
  }
  return out;
}

// ---------------------------------------------------------------- crypto
async function hkdf(ikm, salt, info, length) {
  const key = await subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info }, key, length * 8));
}
const sha256 = async (data) => new Uint8Array(await subtle.digest("SHA-256", data));
function publicFromScalar(scalarHex) {
  const e = createECDH("prime256v1");
  e.setPrivateKey(Buffer.from(scalarHex, "hex"));
  return new Uint8Array(e.getPublicKey());
}
async function importPrivate(scalarHex, usage) {
  const pub = publicFromScalar(scalarHex);
  const jwk = { kty: "EC", crv: "P-256", d: b64e(unhex(scalarHex)), x: b64e(pub.slice(1, 33)), y: b64e(pub.slice(33)) };
  const alg = usage === "sign" ? { name: "ECDSA", namedCurve: "P-256" } : { name: "ECDH", namedCurve: "P-256" };
  return subtle.importKey("jwk", jwk, alg, false, usage === "sign" ? ["sign"] : ["deriveBits"]);
}
async function importPublic(raw, alg) {
  if (raw.length !== 65 || raw[0] !== 0x04) throw new RangeError("not uncompressed");
  return subtle.importKey("raw", raw, { name: alg, namedCurve: "P-256" }, false, alg === "ECDSA" ? ["verify"] : []);
}
async function ecdh(privKey, peerRaw) {
  const pub = await importPublic(peerRaw, "ECDH");
  return new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: pub }, privKey, 256));
}
async function verifyP1363(pubRaw, msg, sig) {
  if (sig.length !== 64) return false;
  return subtle.verify({ name: "ECDSA", hash: "SHA-256" }, await importPublic(pubRaw, "ECDSA"), sig, msg);
}

// ---------------------------------------------------------------- protocol
const SUITE = "P256-HKDF-SHA256-A256GCM";
const STATUS = { DSSC_MALFORMED_REQUEST: 400, DSSC_UNSUPPORTED_VERSION: 400, DSSC_UNSUPPORTED_ALGORITHM: 400,
  DSSC_UNAUTHENTICATED: 401, DSSC_SESSION_REQUIRED: 401, DSSC_SESSION_INVALID: 401, DSSC_SESSION_EXPIRED: 401,
  DSSC_INVALID_KEY_ID: 401, DSSC_UNKNOWN_CLIENT: 403, DSSC_ORIGIN_NOT_ALLOWED: 403, DSSC_STALE_REQUEST: 400,
  DSSC_REPLAY_DETECTED: 409, DSSC_DECRYPTION_FAILED: 400, DSSC_PAYLOAD_TOO_LARGE: 413, DSSC_RATE_LIMITED: 429,
  DSSC_INTERNAL_ERROR: 500 };
const ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
const subjectHash = (subject) => sha256(concat(lp("DSSC/1 subject"), lp(subject)));
function transcript(f) {
  return sha256(concat(lp("DSSC/1 handshake"), u32(f.version), lp(f.suite), lp(f.server_id), lp(f.client_id),
    lp(f.client_public_key), lp(f.client_nonce), lp(f.server_public_key), lp(f.server_nonce),
    lp(f.session_id), lp(f.subject_hash), u64(f.issued_at), u64(f.expires_at), u32(f.rotation_interval),
    lp(f.signing_key_id)));
}
const sigInput = (th) => concat(lp("DSSC/1 server signature"), th);
const deriveMaster = (z, cn, sn, th) => hkdf(z, concat(cn, sn), concat(lp("DSSC/1 master"), th), 32);
const trafficKey = (master, dir, epoch) =>
  hkdf(master, new Uint8Array(0), concat(lp("DSSC/1 traffic key"), lp(dir), u32(epoch)), 32);
const epochAt = (t, s) => (t < s.issued_at ? 0 : Math.floor((t - s.issued_at) / s.rotation_interval));
const maxEpoch = (s) => Math.floor((s.expires_at - s.issued_at - 1) / s.rotation_interval);
const ENVELOPE = { encrypted: "boolean", version: "int", algorithm: "string", session_id: "string",
  key_id: "int", request_id: "string", timestamp: "int", content_type: "string", nonce: "string",
  ciphertext: "string" };
const aad = (e, serverId, direction, method, target, status) =>
  concat(lp("DSSC/1 envelope"), u32(e.version), lp(e.algorithm), lp(serverId), lp(e.session_id), u32(e.key_id),
    lp(direction), lp(e.request_id), u64(e.timestamp), lp(method), lp(target), u16(status), lp(e.content_type));

function protocolErrorCode(obj, status) {
  const er = obj.error;
  if (sameKeys(obj, ["success", "error"]) && obj.success === false && er && typeof er === "object"
    && sameKeys(er, ["code", "message"]) && typeof er.code === "string" && typeof er.message === "string"
    && STATUS[er.code] === status) return er.code;
  return "DSSC_PROTOCOL_ERROR";
}

async function receive(input, transport, ctx) {
  const client = ctx.receiver === "client";
  const MAL = client ? "DSSC_PROTOCOL_ERROR" : "DSSC_MALFORMED_REQUEST";
  let text = input;
  if (transport === "header") {
    if (enc.encode(input).length > 2048) fail("DSSC_PAYLOAD_TOO_LARGE");
    try { text = new TextDecoder("utf-8", { fatal: true }).decode(b64d(input)); } catch { fail(MAL); }
  } else if (enc.encode(input).length > Math.ceil(((ctx.max_plaintext + 16) * 4) / 3) + 1024) {
    fail("DSSC_PAYLOAD_TOO_LARGE");
  }
  let obj = parseObject(text);
  if (!obj) fail(MAL);
  if (client && transport === "body") {
    if (sameKeys(obj, ["success", "data"]) && obj.success === true && obj.data && typeof obj.data === "object" && !Array.isArray(obj.data)) obj = obj.data;
    else if (obj.success === false) fail(protocolErrorCode(obj, ctx.status));
    else fail("DSSC_PROTOCOL_ERROR");
  }
  if (!Object.prototype.hasOwnProperty.call(obj, "version") || asInt(obj.version) === undefined) fail(MAL);
  if (asInt(obj.version) !== 1) fail(client ? MAL : "DSSC_UNSUPPORTED_VERSION");
  const env = checkFields(obj, ENVELOPE);
  if (!env || env.encrypted !== true) fail(MAL);
  if (env.algorithm !== "A256GCM") fail(client ? MAL : "DSSC_UNSUPPORTED_ALGORITHM");
  let nonce, ct;
  try {
    b64d(env.session_id, 18);
    b64d(env.request_id, 16);
    nonce = b64d(env.nonce, 12);
    ct = b64d(env.ciphertext);
    if (ct.length < 16) throw new RangeError();
    if (env.content_type.length > 255 || !/^[\x20-\x7e]*$/.test(env.content_type)) throw new RangeError();
    if (env.key_id > 0xffffffff) throw new RangeError();
  } catch { fail(MAL); }
  if (ct.length > ctx.max_plaintext + 16) fail("DSSC_PAYLOAD_TOO_LARGE");
  let session;
  if (client) {
    session = ctx.sessions[0];
    if (env.session_id !== session.session_id) fail("DSSC_RESPONSE_MISMATCH");
    if (ctx.now >= session.expires_at + ctx.replay_window) fail("DSSC_RESPONSE_STALE");
    if (env.request_id !== ctx.request_id) fail("DSSC_RESPONSE_MISMATCH");
  } else {
    session = ctx.sessions.find((s) => s.session_id === env.session_id);
    if (!session || session.revoked) fail("DSSC_SESSION_INVALID");
    if (ctx.now >= session.expires_at) fail("DSSC_SESSION_EXPIRED");
  }
  if (env.key_id > maxEpoch(session) || Math.abs(env.key_id - epochAt(ctx.now, session)) > 1) {
    fail(client ? "DSSC_RESPONSE_STALE" : "DSSC_INVALID_KEY_ID");
  }
  if (Math.abs(env.timestamp - ctx.now) > ctx.replay_window) fail(client ? "DSSC_RESPONSE_STALE" : "DSSC_STALE_REQUEST");
  const direction = client ? "s2c" : "c2s";
  const key = await subtle.importKey("raw", await trafficKey(unhex(session.master), direction, env.key_id), "AES-GCM", false, ["decrypt"]);
  let pt;
  try {
    pt = new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: nonce, tagLength: 128,
      additionalData: aad(env, ctx.server_id, direction, ctx.method, ctx.target, client ? ctx.status : 0) }, key, ct));
  } catch { fail("DSSC_DECRYPTION_FAILED"); }
  if (client) {
    if (ctx.seen_nonces.some(([k, n]) => k === env.key_id && n === env.nonce)) fail("DSSC_REPLAY_DETECTED");
  } else {
    if (ctx.seen_request_ids.some(([s, r]) => s === env.session_id && r === env.request_id)) fail("DSSC_REPLAY_DETECTED");
    if (session.message_count >= ctx.max_messages) fail("DSSC_RATE_LIMITED");
  }
  return { plaintext: pt, content_type: env.content_type };
}

// HTTP binding (section 13).
const header = (headers, name) => headers.filter(([n]) => n.toLowerCase() === name).map(([, v]) => v);
const mediaType = (ct) => (ct ?? "").split(";")[0].trim().toLowerCase();
async function serverReceiveHttp(req, ctx) {
  const envs = header(req.headers, "dssc-envelope");
  const bodyForm = mediaType(header(req.headers, "content-type")[0]) === "application/vnd.dssc.envelope+json";
  if (envs.length > 1 || (envs.length && bodyForm)) fail("DSSC_MALFORMED_REQUEST");
  if (["x-http-method-override", "x-http-method", "x-method-override"].some((h) => header(req.headers, h).length)) {
    fail("DSSC_MALFORMED_REQUEST");
  }
  const c = { ...ctx, method: req.method, target: req.target.endsWith("?") ? req.target.slice(0, -1) : req.target };
  if (bodyForm) return receive(req.body, "body", c);
  if (envs.length) {
    const cl = header(req.headers, "content-length")[0];
    if (header(req.headers, "transfer-encoding").length || (cl !== undefined && cl !== "0") || req.body.length) {
      fail("DSSC_MALFORMED_REQUEST");
    }
    return receive(envs[0], "header", c);
  }
  fail("DSSC_SESSION_REQUIRED");
}
async function clientReceiveHttp(res, ctx) {
  const envs = header(res.headers, "dssc-envelope");
  const c = { ...ctx, status: res.status };
  if (res.request_method === "HEAD" || [204, 205, 304].includes(res.status)) {
    if (envs.length !== 1) fail("DSSC_PROTOCOL_ERROR");
    return receive(envs[0], "header", c);
  }
  if (envs.length) fail("DSSC_PROTOCOL_ERROR");
  return receive(res.body, "body", c);
}
const IDEMPOTENT = new Set(["GET", "HEAD", "OPTIONS", "PUT", "DELETE"]);
const RETRYABLE = new Set(["DSSC_SESSION_EXPIRED", "DSSC_SESSION_INVALID", "DSSC_INVALID_KEY_ID", "DSSC_STALE_REQUEST", "DSSC_INTERNAL_ERROR"]);

// ---------------------------------------------------------------- runner
let pass = 0, failures = 0;
function check(name, cond, detail = "") {
  if (cond) pass++;
  else { failures++; console.error(`FAIL ${name} ${detail}`); }
}
async function outcome(fn) {
  try { return { ok: true, value: await fn() }; } catch (e) {
    if (e instanceof DsscError) return { ok: false, error: e.code };
    throw e;
  }
}
const matches = (r, exp) => (exp.ok
  ? r.ok && hex(r.value.plaintext) === exp.plaintext && r.value.content_type === exp.content_type
  : !r.ok && r.error === exp.error);

// primitives
const prim = load("primitives.json");
for (const c of prim.hkdf_sha256) {
  check(`hkdf ${c.name}`, hex(await hkdf(unhex(c.ikm), unhex(c.salt), unhex(c.info), c.length)) === c.okm);
}
for (const c of prim.aes_256_gcm) {
  const key = await subtle.importKey("raw", unhex(c.key), "AES-GCM", false, ["encrypt"]);
  const out = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv: unhex(c.nonce), additionalData: unhex(c.aad) }, key, unhex(c.plaintext)));
  check(`gcm ${c.name}`, hex(out) === c.ciphertext + c.tag);
}
for (const c of prim.ecdh_p256) {
  let r;
  try { r = { ok: true, v: hex(await ecdh(await importPrivate(c.private_key, "ecdh"), b64d(c.public_key))) }; }
  catch { r = { ok: false }; }
  check(`ecdh ${c.name}`, c.valid ? r.ok && r.v === c.shared_secret : !r.ok);
}
for (const c of prim.ecdsa_p256_sha256_p1363) {
  check(`ecdsa ${c.name}`, (await verifyP1363(b64d(c.public_key), unhex(c.message), b64d(c.signature))) === c.valid);
}
for (const c of prim.base64url) {
  let ok;
  try { ok = hex(b64d(c.input)) === c.bytes; } catch { ok = false; }
  check(`b64 ${JSON.stringify(c.input)}`, ok === c.valid);
}
for (const c of prim.length_prefix) check(`lp ${c.name}`, hex(lp(c.input_utf8)) === c.encoded);

// handshake
const hs = load("handshake.json");
{
  const i = hs.inputs;
  const sh = await subjectHash(i.subject);
  check("subject hash", hex(sh) === hs.intermediate.subject_hash
    && hex(await subjectHash("")) === hs.intermediate.anonymous_subject_hash
    && b64e(sh) === hs.handshake_response.data.subject_hash);
  const f = { version: 1, suite: SUITE, server_id: i.server_id, client_id: i.client_id,
    client_public_key: b64d(i.client_ephemeral_public_key), client_nonce: b64d(i.client_nonce),
    server_public_key: b64d(i.server_ephemeral_public_key), server_nonce: b64d(i.server_nonce),
    session_id: i.session_id, subject_hash: sh, issued_at: i.issued_at, expires_at: i.expires_at,
    rotation_interval: i.rotation_interval, signing_key_id: i.signing_key_id };
  const th = await transcript(f);
  check("handshake transcript hash", hex(th) === hs.intermediate.transcript_hash);
  check("handshake public keys", b64e(publicFromScalar(i.client_ephemeral_private_key)) === i.client_ephemeral_public_key
    && b64e(publicFromScalar(i.server_ephemeral_private_key)) === i.server_ephemeral_public_key);
  const zc = await ecdh(await importPrivate(i.client_ephemeral_private_key, "ecdh"), f.server_public_key);
  const zs = await ecdh(await importPrivate(i.server_ephemeral_private_key, "ecdh"), f.client_public_key);
  check("handshake shared secret", hex(zc) === hs.intermediate.shared_secret && hex(zs) === hex(zc));
  const master = await deriveMaster(zc, f.client_nonce, f.server_nonce, th);
  check("handshake master", hex(master) === hs.intermediate.master);
  for (const [k, v] of Object.entries(hs.traffic_keys)) {
    const [d, ep] = k.split("/");
    check(`traffic key ${k}`, hex(await trafficKey(master, d, Number(ep))) === v);
  }
  check("handshake signature", await verifyP1363(b64d(i.server_signing_public_key), sigInput(th), b64d(hs.handshake_response.data.signature)));
  const s = { issued_at: i.issued_at, expires_at: i.expires_at, rotation_interval: i.rotation_interval };
  check("max epoch", maxEpoch(s) === hs.epochs.max_epoch);
  for (const c of hs.epochs.cases) {
    const e = epochAt(c.now, s);
    const acc = [0, 1, 2, 3, 4].filter((k) => k <= maxEpoch(s) && Math.abs(k - e) <= 1);
    check(`epoch at ${c.now}`, e === c.epoch && Math.min(e, maxEpoch(s)) === c.sender_key_id
      && JSON.stringify(acc) === JSON.stringify(c.acceptable_key_ids));
  }
}

// server handshake processing
const hsv = load("handshake_server.json");
async function serverHandshake(raw, origin, subject) {
  if (enc.encode(raw).length > 8192) fail("DSSC_PAYLOAD_TOO_LARGE");
  const o = parseObject(raw);
  if (!o || !Object.prototype.hasOwnProperty.call(o, "version") || asInt(o.version) === undefined) fail("DSSC_MALFORMED_REQUEST");
  if (asInt(o.version) !== 1) fail("DSSC_UNSUPPORTED_VERSION");
  const r = checkFields(o, { version: "int", suite: "string", client_id: "string", client_public_key: "string", client_nonce: "string" });
  if (!r) fail("DSSC_MALFORMED_REQUEST");
  if (r.suite !== SUITE) fail("DSSC_UNSUPPORTED_ALGORITHM");
  let cpub, cnonce;
  try {
    if (!ID_RE.test(r.client_id)) throw new RangeError();
    cpub = b64d(r.client_public_key, 65);
    cnonce = b64d(r.client_nonce, 32);
  } catch { fail("DSSC_MALFORMED_REQUEST"); }
  const reg = hsv.registry[r.client_id];
  if (!reg || !reg.enabled) fail("DSSC_UNKNOWN_CLIENT");
  if (reg.type === "browser" ? !(origin && reg.allowed_origins.includes(origin))
    : origin && reg.allowed_origins.length && !reg.allowed_origins.includes(origin)) fail("DSSC_ORIGIN_NOT_ALLOWED");
  if (!subject && !reg.allow_unauthenticated) fail("DSSC_UNAUTHENTICATED");
  const sv = hsv.server;
  let z;
  try { z = await ecdh(await importPrivate(sv.server_ephemeral_private_key, "ecdh"), cpub); }
  catch { fail("DSSC_MALFORMED_REQUEST"); }
  const spub = publicFromScalar(sv.server_ephemeral_private_key);
  const sh = await subjectHash(subject ?? "");
  const f = { version: 1, suite: SUITE, server_id: sv.server_id, client_id: r.client_id, client_public_key: cpub,
    client_nonce: cnonce, server_public_key: spub, server_nonce: b64d(sv.server_nonce), session_id: sv.session_id,
    subject_hash: sh, issued_at: sv.now, expires_at: sv.now + sv.session_ttl, rotation_interval: sv.rotation_interval,
    signing_key_id: sv.signing_key_id };
  const th = await transcript(f);
  const sig = new Uint8Array(await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, await importPrivate(sv.server_signing_private_key, "sign"), sigInput(th)));
  return {
    response: { success: true, data: { version: 1, suite: SUITE, session_id: sv.session_id, server_public_key: b64e(spub),
      server_nonce: sv.server_nonce, subject_hash: b64e(sh), issued_at: f.issued_at, expires_at: f.expires_at,
      rotation_interval: f.rotation_interval, signing_key_id: sv.signing_key_id, signature: b64e(sig) } },
    th, master: hex(await deriveMaster(z, cnonce, f.server_nonce, th)), subject: subject ?? "",
  };
}
for (const c of hsv.cases) {
  const r = await outcome(() => serverHandshake(c.request, c.origin, c.subject));
  if (!c.expected.ok) {
    check(`server handshake: ${c.name}`, !r.ok && r.error === c.expected.error && STATUS[r.error] === c.expected.status, JSON.stringify(r));
    continue;
  }
  const exp = structuredClone(c.expected.response), got = structuredClone(r.value.response);
  const sigOk = await verifyP1363(b64d(hsv.server.server_signing_public_key), sigInput(r.value.th), b64d(got.data.signature))
    && await verifyP1363(b64d(hsv.server.server_signing_public_key), sigInput(r.value.th), b64d(exp.data.signature));
  delete exp.data.signature; delete got.data.signature;
  check(`server handshake: ${c.name}`, r.ok && sigOk && JSON.stringify(exp) === JSON.stringify(got)
    && r.value.master === c.expected.master && r.value.subject === c.expected.subject, JSON.stringify(r.ok ? "" : r));
}

// client handshake processing
const hcv = load("handshake_client.json");
async function clientHandshake(raw, status, expectedSubject) {
  const cl = hcv.client;
  const o = parseObject(raw);
  if (!o) fail("DSSC_PROTOCOL_ERROR");
  if (o.success === false) fail(protocolErrorCode(o, status));
  if (!sameKeys(o, ["success", "data"]) || o.success !== true || !o.data || typeof o.data !== "object" || status !== 200) fail("DSSC_PROTOCOL_ERROR");
  const dd = checkFields(o.data, { version: "int", suite: "string", session_id: "string", server_public_key: "string",
    server_nonce: "string", subject_hash: "string", issued_at: "int", expires_at: "int", rotation_interval: "int",
    signing_key_id: "string", signature: "string" });
  if (!dd || dd.version !== 1 || dd.suite !== SUITE) fail("DSSC_PROTOCOL_ERROR");
  let spub, snonce, sh, sig;
  try {
    b64d(dd.session_id, 18);
    spub = b64d(dd.server_public_key, 65);
    snonce = b64d(dd.server_nonce, 32);
    sh = b64d(dd.subject_hash, 32);
    sig = b64d(dd.signature);
    if (!ID_RE.test(dd.signing_key_id)) throw new RangeError();
  } catch { fail("DSSC_PROTOCOL_ERROR"); }
  if (!(dd.issued_at < dd.expires_at && dd.expires_at - dd.issued_at <= 86400 && dd.rotation_interval >= 1
    && dd.rotation_interval <= dd.expires_at - dd.issued_at)) fail("DSSC_PROTOCOL_ERROR");
  const pinned = cl.pinned_keys[dd.signing_key_id];
  if (!pinned) fail("DSSC_UNKNOWN_SIGNING_KEY");
  const th = await transcript({ ...dd, server_id: cl.server_id, client_id: cl.client_id,
    client_public_key: publicFromScalar(cl.client_ephemeral_private_key), client_nonce: b64d(cl.client_nonce),
    server_public_key: spub, server_nonce: snonce, subject_hash: sh });
  if (!(await verifyP1363(b64d(pinned), sigInput(th), sig))) fail("DSSC_SIGNATURE_INVALID");
  if (expectedSubject !== null && hex(await subjectHash(expectedSubject)) !== hex(sh)) fail("DSSC_SUBJECT_MISMATCH");
  let z;
  try { z = await ecdh(await importPrivate(cl.client_ephemeral_private_key, "ecdh"), spub); }
  catch { fail("DSSC_PROTOCOL_ERROR"); }
  return { master: hex(await deriveMaster(z, b64d(cl.client_nonce), snonce, th)), transcript_hash: hex(th), subject_hash: b64e(sh) };
}
for (const c of hcv.cases) {
  const r = await outcome(() => clientHandshake(c.response, c.status, c.expected_subject));
  check(`client handshake: ${c.name}`, c.expected.ok
    ? r.ok && r.value.master === c.expected.master && r.value.transcript_hash === c.expected.transcript_hash
      && r.value.subject_hash === c.expected.subject_hash
    : !r.ok && r.error === c.expected.error, JSON.stringify(r));
}

// envelope sealing
const ev = load("envelopes.json");
for (const c of ev.cases) {
  const kb = await trafficKey(unhex(ev.session.master), c.direction, c.key_id);
  check(`envelope key: ${c.name}`, hex(kb) === c.traffic_key);
  const a = aad({ version: 1, algorithm: "A256GCM", session_id: c.session_id, key_id: c.key_id, request_id: c.request_id,
    timestamp: c.timestamp, content_type: c.content_type }, c.server_id, c.direction, c.method, c.target, c.status);
  check(`envelope aad: ${c.name}`, hex(a) === c.aad);
  const key = await subtle.importKey("raw", kb, "AES-GCM", false, ["encrypt"]);
  const ct = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv: b64d(c.nonce), additionalData: a }, key, unhex(c.plaintext)));
  check(`envelope ciphertext: ${c.name}`, b64e(ct) === c.envelope.ciphertext);
  const serialized = c.dssc_envelope_header !== undefined
    ? JSON.parse(new TextDecoder().decode(b64d(c.dssc_envelope_header)))
    : c.direction === "s2c" ? JSON.parse(c.http_body).data : JSON.parse(c.http_body);
  check(`envelope serialization: ${c.name}`, JSON.stringify(serialized) === JSON.stringify(c.envelope));
}

// receive
for (const c of load("receive.json").cases) {
  const r = await outcome(() => receive(c.input, c.transport, c.context));
  check(`receive: ${c.name}`, matches(r, c.expected), JSON.stringify(r));
}

// http
const http = load("http.json");
for (const c of http.server) {
  const r = await outcome(() => serverReceiveHttp(c.request, c.context));
  check(`http server: ${c.name}`, matches(r, c.expected), JSON.stringify(r));
}
for (const c of http.client) {
  const r = await outcome(() => clientReceiveHttp(c.response, c.context));
  let ok = matches(r, c.expected);
  if (ok && !r.ok) {
    const sentByServer = r.error in STATUS && c.response.body.startsWith('{"success":false');
    const retry = sentByServer && IDEMPOTENT.has(c.response.request_method) && RETRYABLE.has(r.error);
    ok = retry === c.expected.auto_retry;
  }
  check(`http client: ${c.name}`, ok, JSON.stringify(r));
}

console.log(`${pass} passed, ${failures} failed`);
process.exit(failures ? 1 : 0);
