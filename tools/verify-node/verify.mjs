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
    acc = (acc << 6) | B64.indexOf(ch);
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

// ---------------------------------------------------------------- crypto
async function hkdf(ikm, salt, info, length) {
  const key = await subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info }, key, length * 8));
}
async function sha256(data) { return new Uint8Array(await subtle.digest("SHA-256", data)); }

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
  // importKey validates that the point is on the curve.
  return subtle.importKey("raw", raw, { name: alg, namedCurve: "P-256" }, false, alg === "ECDSA" ? ["verify"] : []);
}
async function ecdh(privKey, peerRaw) {
  const pub = await importPublic(peerRaw, "ECDH");
  return new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: pub }, privKey, 256));
}
async function verifyP1363(pubRaw, msg, sig) {
  if (sig.length !== 64) return false;
  const key = await importPublic(pubRaw, "ECDSA");
  return subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, sig, msg);
}

// ---------------------------------------------------------------- protocol
const SUITE = "P256-HKDF-SHA256-A256GCM";
const SERVER_CODES = new Set(["DSSC_MALFORMED_REQUEST", "DSSC_UNSUPPORTED_VERSION", "DSSC_UNSUPPORTED_ALGORITHM",
  "DSSC_UNAUTHENTICATED", "DSSC_SESSION_REQUIRED", "DSSC_SESSION_INVALID", "DSSC_SESSION_EXPIRED",
  "DSSC_INVALID_KEY_ID", "DSSC_UNKNOWN_CLIENT", "DSSC_ORIGIN_NOT_ALLOWED", "DSSC_STALE_REQUEST",
  "DSSC_REPLAY_DETECTED", "DSSC_DECRYPTION_FAILED", "DSSC_PAYLOAD_TOO_LARGE", "DSSC_RATE_LIMITED",
  "DSSC_INTERNAL_ERROR"]);
const ID_RE = /^[A-Za-z0-9._-]{1,64}$/;

function transcript(f) {
  return sha256(concat(lp("DSSC/1 handshake"), u32(f.version), lp(f.suite), lp(f.client_id),
    lp(f.client_public_key), lp(f.client_nonce), lp(f.server_public_key), lp(f.server_nonce),
    lp(f.session_id), u64(f.issued_at), u64(f.expires_at), u32(f.rotation_interval), lp(f.signing_key_id)));
}
const sigInput = (th) => concat(lp("DSSC/1 server signature"), th);
const deriveMaster = (z, cn, sn, th) => hkdf(z, concat(cn, sn), concat(lp("DSSC/1 master"), th), 32);
const trafficKey = (master, dir, epoch) =>
  hkdf(master, new Uint8Array(0), concat(lp("DSSC/1 traffic key"), lp(dir), u32(epoch)), 32);

const epochAt = (t, s) => (t < s.issued_at ? 0 : Math.floor((t - s.issued_at) / s.rotation_interval));
const maxEpoch = (s) => Math.floor((s.expires_at - s.issued_at - 1) / s.rotation_interval);

const isInt = (v) => typeof v === "number" && Number.isInteger(v);
function parseObject(text) {
  let v;
  try { v = JSON.parse(text); } catch { return null; }
  return v !== null && typeof v === "object" && !Array.isArray(v) ? v : null;
}
const sameKeys = (o, keys) => {
  const k = Object.keys(o);
  return k.length === keys.length && keys.every((x) => Object.prototype.hasOwnProperty.call(o, x));
};
const ENVELOPE = { encrypted: "boolean", version: "int", algorithm: "string", session_id: "string",
  key_id: "int", request_id: "string", timestamp: "int", content_type: "string", nonce: "string",
  ciphertext: "string" };

function aad(e, direction, method, target, status) {
  return concat(lp("DSSC/1 envelope"), u32(e.version), lp(e.algorithm), lp(e.session_id), u32(e.key_id),
    lp(direction), lp(e.request_id), u64(e.timestamp), lp(method), lp(target), u16(status), lp(e.content_type));
}

async function receive(input, transport, ctx) {
  const client = ctx.receiver === "client";
  const MAL = client ? "DSSC_PROTOCOL_ERROR" : "DSSC_MALFORMED_REQUEST";
  let text = input;
  if (transport === "header") {
    if (enc.encode(input).length > 2048) throw new DsscError("DSSC_PAYLOAD_TOO_LARGE");
    try { text = new TextDecoder("utf-8", { fatal: true }).decode(b64d(input)); } catch { throw new DsscError(MAL); }
  } else if (enc.encode(input).length > Math.ceil(((ctx.max_plaintext + 16) * 4) / 3) + 1024) {
    throw new DsscError("DSSC_PAYLOAD_TOO_LARGE");
  }
  const obj = parseObject(text);
  if (!obj) throw new DsscError(MAL);
  let env = obj;
  if (client && transport === "body") {
    if (sameKeys(obj, ["success", "data"]) && obj.success === true && obj.data && typeof obj.data === "object" && !Array.isArray(obj.data)) {
      env = obj.data;
    } else if (sameKeys(obj, ["success", "error"]) && obj.success === false && obj.error && typeof obj.error === "object") {
      const er = obj.error;
      if (sameKeys(er, ["code", "message"]) && typeof er.code === "string" && typeof er.message === "string" && SERVER_CODES.has(er.code)) {
        throw new DsscError(er.code);
      }
      throw new DsscError("DSSC_PROTOCOL_ERROR");
    } else throw new DsscError("DSSC_PROTOCOL_ERROR");
  }
  if (!sameKeys(env, Object.keys(ENVELOPE))) throw new DsscError(MAL);
  for (const [k, t] of Object.entries(ENVELOPE)) {
    if (t === "int" ? !isInt(env[k]) : typeof env[k] !== t) throw new DsscError(MAL);
  }
  if (env.encrypted !== true) throw new DsscError(MAL);
  if (env.version !== 1) throw new DsscError(client ? MAL : "DSSC_UNSUPPORTED_VERSION");
  if (env.algorithm !== "A256GCM") throw new DsscError(client ? MAL : "DSSC_UNSUPPORTED_ALGORITHM");
  let nonce, ct;
  try {
    b64d(env.session_id, 18);
    b64d(env.request_id, 16);
    nonce = b64d(env.nonce, 12);
    ct = b64d(env.ciphertext);
    if (ct.length < 16) throw new RangeError();
    if (env.content_type.length > 255 || !/^[\x20-\x7e]*$/.test(env.content_type)) throw new RangeError();
    if (env.key_id < 0 || env.key_id > 0xffffffff) throw new RangeError();
    if (env.timestamp < 0 || env.timestamp > Number.MAX_SAFE_INTEGER) throw new RangeError();
  } catch { throw new DsscError(MAL); }
  if (ct.length > ctx.max_plaintext + 16) throw new DsscError("DSSC_PAYLOAD_TOO_LARGE");

  let session;
  if (client) {
    session = ctx.sessions[0];
    if (env.session_id !== session.session_id) throw new DsscError("DSSC_RESPONSE_MISMATCH");
  } else {
    session = ctx.sessions.find((s) => s.session_id === env.session_id);
    if (!session || session.revoked) throw new DsscError("DSSC_SESSION_INVALID");
  }
  if (ctx.now >= session.expires_at) throw new DsscError("DSSC_SESSION_EXPIRED");
  if (client && env.request_id !== ctx.request_id) throw new DsscError("DSSC_RESPONSE_MISMATCH");
  if (env.key_id > maxEpoch(session) || Math.abs(env.key_id - epochAt(ctx.now, session)) > 1) {
    throw new DsscError("DSSC_INVALID_KEY_ID");
  }
  if (Math.abs(env.timestamp - ctx.now) > ctx.replay_window) throw new DsscError("DSSC_STALE_REQUEST");

  const direction = client ? "s2c" : "c2s";
  const keyBytes = await trafficKey(unhex(session.master), direction, env.key_id);
  const key = await subtle.importKey("raw", keyBytes, "AES-GCM", false, ["decrypt"]);
  let pt;
  try {
    pt = new Uint8Array(await subtle.decrypt(
      { name: "AES-GCM", iv: nonce, additionalData: aad(env, direction, ctx.method, ctx.target, client ? ctx.status : 0), tagLength: 128 },
      key, ct));
  } catch { throw new DsscError("DSSC_DECRYPTION_FAILED"); }

  if (client) {
    if (ctx.seen_nonces.some(([k, n]) => k === env.key_id && n === env.nonce)) throw new DsscError("DSSC_REPLAY_DETECTED");
  } else {
    if (ctx.seen_request_ids.some(([s, r]) => s === env.session_id && r === env.request_id)) throw new DsscError("DSSC_REPLAY_DETECTED");
    if (session.message_count >= ctx.max_messages) throw new DsscError("DSSC_RATE_LIMITED");
  }
  return { plaintext: pt, content_type: env.content_type };
}

// ---------------------------------------------------------------- runner
let pass = 0, fail = 0;
function check(name, cond, detail = "") {
  if (cond) pass++;
  else { fail++; console.error(`FAIL ${name} ${detail}`); }
}
async function outcome(fn) {
  try { return { ok: true, value: await fn() }; } catch (e) {
    if (e instanceof DsscError) return { ok: false, error: e.code };
    throw e;
  }
}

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
  const r = await outcome(async () => {
    try { return hex(await ecdh(await importPrivate(c.private_key, "ecdh"), b64d(c.public_key))); }
    catch (e) { if (e instanceof DsscError) throw e; throw new DsscError("invalid"); }
  });
  check(`ecdh ${c.name}`, c.valid ? r.ok && r.value === c.shared_secret : !r.ok);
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
  const fields = { version: 1, suite: SUITE, client_id: i.client_id, client_public_key: b64d(i.client_ephemeral_public_key),
    client_nonce: b64d(i.client_nonce), server_public_key: b64d(i.server_ephemeral_public_key), server_nonce: b64d(i.server_nonce),
    session_id: i.session_id, issued_at: i.issued_at, expires_at: i.expires_at, rotation_interval: i.rotation_interval,
    signing_key_id: i.signing_key_id };
  const th = await transcript(fields);
  check("handshake transcript hash", hex(th) === hs.intermediate.transcript_hash);
  check("handshake public keys", b64e(publicFromScalar(i.client_ephemeral_private_key)) === i.client_ephemeral_public_key
    && b64e(publicFromScalar(i.server_ephemeral_private_key)) === i.server_ephemeral_public_key);
  const zc = await ecdh(await importPrivate(i.client_ephemeral_private_key, "ecdh"), fields.server_public_key);
  const zs = await ecdh(await importPrivate(i.server_ephemeral_private_key, "ecdh"), fields.client_public_key);
  check("handshake shared secret", hex(zc) === hs.intermediate.shared_secret && hex(zs) === hex(zc));
  const master = await deriveMaster(zc, fields.client_nonce, fields.server_nonce, th);
  check("handshake master", hex(master) === hs.intermediate.master);
  for (const [k, v] of Object.entries(hs.traffic_keys)) {
    const [dir, ep] = k.split("/");
    check(`traffic key ${k}`, hex(await trafficKey(master, dir, Number(ep))) === v);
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
  if (enc.encode(raw).length > 8192) throw new DsscError("DSSC_MALFORMED_REQUEST");
  const o = parseObject(raw);
  const types = { version: "int", suite: "string", client_id: "string", client_public_key: "string", client_nonce: "string" };
  if (!o || !sameKeys(o, Object.keys(types)) || Object.entries(types).some(([k, t]) => (t === "int" ? !isInt(o[k]) : typeof o[k] !== t))) {
    throw new DsscError("DSSC_MALFORMED_REQUEST");
  }
  if (o.version !== 1) throw new DsscError("DSSC_UNSUPPORTED_VERSION");
  if (o.suite !== SUITE) throw new DsscError("DSSC_UNSUPPORTED_ALGORITHM");
  let cpub, cnonce;
  try {
    if (!ID_RE.test(o.client_id)) throw new RangeError();
    cpub = b64d(o.client_public_key, 65);
    cnonce = b64d(o.client_nonce, 32);
  } catch { throw new DsscError("DSSC_MALFORMED_REQUEST"); }
  const reg = hsv.registry[o.client_id];
  if (!reg || !reg.enabled) throw new DsscError("DSSC_UNKNOWN_CLIENT");
  if (reg.type === "browser" ? !(origin && reg.allowed_origins.includes(origin))
    : origin && reg.allowed_origins.length && !reg.allowed_origins.includes(origin)) throw new DsscError("DSSC_ORIGIN_NOT_ALLOWED");
  if (!subject && !reg.allow_unauthenticated) throw new DsscError("DSSC_UNAUTHENTICATED");
  const sv = hsv.server;
  let z;
  try { z = await ecdh(await importPrivate(sv.server_ephemeral_private_key, "ecdh"), cpub); }
  catch { throw new DsscError("DSSC_MALFORMED_REQUEST"); }
  const spub = publicFromScalar(sv.server_ephemeral_private_key);
  const f = { version: 1, suite: SUITE, client_id: o.client_id, client_public_key: cpub, client_nonce: cnonce,
    server_public_key: spub, server_nonce: b64d(sv.server_nonce), session_id: sv.session_id, issued_at: sv.now,
    expires_at: sv.now + sv.session_ttl, rotation_interval: sv.rotation_interval, signing_key_id: sv.signing_key_id };
  const th = await transcript(f);
  const sig = new Uint8Array(await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, await importPrivate(sv.server_signing_private_key, "sign"), sigInput(th)));
  return {
    response: { success: true, data: { version: 1, suite: SUITE, session_id: sv.session_id, server_public_key: b64e(spub),
      server_nonce: sv.server_nonce, issued_at: f.issued_at, expires_at: f.expires_at, rotation_interval: f.rotation_interval,
      signing_key_id: sv.signing_key_id, signature: b64e(sig) } },
    master: hex(await deriveMaster(z, cnonce, f.server_nonce, th)), subject: subject ?? "", client_id: o.client_id,
  };
}
for (const c of hsv.cases) {
  const r = await outcome(() => serverHandshake(c.request, c.origin, c.subject));
  if (!c.expected.ok) { check(`server handshake: ${c.name}`, !r.ok && r.error === c.expected.error, JSON.stringify(r)); continue; }
  const exp = structuredClone(c.expected.response), got = structuredClone(r.value.response);
  const sigOk = await verifyP1363(b64d(hsv.server.server_signing_public_key),
    sigInput(await transcript({ ...got.data, client_id: r.value.client_id, client_public_key: b64d(JSON.parse(c.request).client_public_key),
      client_nonce: b64d(JSON.parse(c.request).client_nonce), server_public_key: b64d(got.data.server_public_key),
      server_nonce: b64d(got.data.server_nonce) })), b64d(got.data.signature));
  delete exp.data.signature; delete got.data.signature;
  check(`server handshake: ${c.name}`, r.ok && sigOk && JSON.stringify(exp) === JSON.stringify(got)
    && r.value.master === c.expected.master && r.value.subject === c.expected.subject);
}

// client handshake processing
const hcv = load("handshake_client.json");
async function clientHandshake(raw) {
  const cl = hcv.client;
  const o = parseObject(raw);
  if (!o) throw new DsscError("DSSC_PROTOCOL_ERROR");
  if (sameKeys(o, ["success", "error"]) && o.success === false && o.error && typeof o.error === "object") {
    const er = o.error;
    if (sameKeys(er, ["code", "message"]) && typeof er.message === "string" && SERVER_CODES.has(er.code)) throw new DsscError(er.code);
    throw new DsscError("DSSC_PROTOCOL_ERROR");
  }
  if (!sameKeys(o, ["success", "data"]) || o.success !== true || !o.data || typeof o.data !== "object") throw new DsscError("DSSC_PROTOCOL_ERROR");
  const dd = o.data;
  const types = { version: "int", suite: "string", session_id: "string", server_public_key: "string", server_nonce: "string",
    issued_at: "int", expires_at: "int", rotation_interval: "int", signing_key_id: "string", signature: "string" };
  if (!sameKeys(dd, Object.keys(types)) || Object.entries(types).some(([k, t]) => (t === "int" ? !isInt(dd[k]) || dd[k] < 0 : typeof dd[k] !== t))) {
    throw new DsscError("DSSC_PROTOCOL_ERROR");
  }
  if (dd.version !== 1 || dd.suite !== SUITE) throw new DsscError("DSSC_PROTOCOL_ERROR");
  let spub, snonce, sig;
  try {
    b64d(dd.session_id, 18);
    spub = b64d(dd.server_public_key, 65);
    snonce = b64d(dd.server_nonce, 32);
    sig = b64d(dd.signature);
    if (!ID_RE.test(dd.signing_key_id)) throw new RangeError();
  } catch { throw new DsscError("DSSC_PROTOCOL_ERROR"); }
  if (!(dd.issued_at < dd.expires_at && dd.expires_at - dd.issued_at <= 86400 && dd.rotation_interval >= 1
    && dd.rotation_interval <= dd.expires_at - dd.issued_at)) throw new DsscError("DSSC_PROTOCOL_ERROR");
  const pinned = cl.pinned_keys[dd.signing_key_id];
  if (!pinned) throw new DsscError("DSSC_UNKNOWN_SIGNING_KEY");
  const cpub = publicFromScalar(cl.client_ephemeral_private_key);
  const th = await transcript({ ...dd, client_id: cl.client_id, client_public_key: cpub, client_nonce: b64d(cl.client_nonce),
    server_public_key: spub, server_nonce: snonce });
  if (!(await verifyP1363(b64d(pinned), sigInput(th), sig))) throw new DsscError("DSSC_SIGNATURE_INVALID");
  let z;
  try { z = await ecdh(await importPrivate(cl.client_ephemeral_private_key, "ecdh"), spub); }
  catch { throw new DsscError("DSSC_PROTOCOL_ERROR"); }
  return { master: hex(await deriveMaster(z, b64d(cl.client_nonce), snonce, th)), transcript_hash: hex(th) };
}
for (const c of hcv.cases) {
  const r = await outcome(() => clientHandshake(c.response));
  check(`client handshake: ${c.name}`, c.expected.ok
    ? r.ok && r.value.master === c.expected.master && r.value.transcript_hash === c.expected.transcript_hash
    : !r.ok && r.error === c.expected.error, JSON.stringify(r));
}

// envelope sealing
const ev = load("envelopes.json");
for (const c of ev.cases) {
  const kb = await trafficKey(unhex(ev.session.master), c.direction, c.key_id);
  check(`envelope key: ${c.name}`, hex(kb) === c.traffic_key);
  const a = aad({ version: 1, algorithm: "A256GCM", session_id: c.session_id, key_id: c.key_id, request_id: c.request_id,
    timestamp: c.timestamp, content_type: c.content_type }, c.direction, c.method, c.target, c.status);
  check(`envelope aad: ${c.name}`, hex(a) === c.aad);
  const key = await subtle.importKey("raw", kb, "AES-GCM", false, ["encrypt"]);
  const ct = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv: b64d(c.nonce), additionalData: a }, key, unhex(c.plaintext)));
  check(`envelope ciphertext: ${c.name}`, b64e(ct) === c.envelope.ciphertext);
}

// receive
for (const c of load("receive.json").cases) {
  const r = await outcome(() => receive(c.input, c.transport, c.context));
  check(`receive: ${c.name}`, c.expected.ok
    ? r.ok && hex(r.value.plaintext) === c.expected.plaintext && r.value.content_type === c.expected.content_type
    : !r.ok && r.error === c.expected.error, JSON.stringify(r));
}

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
