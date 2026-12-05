# Dexter Secure Communication Protocol — Version 1 (DSSC/1)

| Field            | Value                                                     |
|------------------|-----------------------------------------------------------|
| Status           | Draft for review (pre-1.0)                                |
| Protocol version | `1`                                                       |
| Cipher suite     | `P256-HKDF-SHA256-A256GCM` (the only suite in version 1)  |
| Repository       | https://github.com/dexter-ssc/secure-communication-spec   |

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**,
**SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY** and **OPTIONAL** are to be
interpreted as described in RFC 2119 and RFC 8174 when, and only when, they
appear in all capitals.

This document is normative. Every SDK in the `dexter-ssc` organization MUST
implement exactly what is described here. Any change to wire formats, byte
encodings, labels, limits or validation order MUST first be made in this
document and released as a new version of this repository.

---

## Table of contents

1. [Purpose and scope](#1-purpose-and-scope)
2. [Roles and trust model](#2-roles-and-trust-model)
3. [Cryptographic primitives](#3-cryptographic-primitives)
4. [Encoding conventions](#4-encoding-conventions)
5. [Identifiers and formats](#5-identifiers-and-formats)
6. [Client registration](#6-client-registration)
7. [Client authentication and origin control](#7-client-authentication-and-origin-control)
8. [Session establishment (handshake)](#8-session-establishment-handshake)
9. [Key derivation](#9-key-derivation)
10. [Key epochs and rotation](#10-key-epochs-and-rotation)
11. [Envelope format](#11-envelope-format)
12. [Additional authenticated data (AAD)](#12-additional-authenticated-data-aad)
13. [HTTP binding](#13-http-binding)
14. [Nonce management](#14-nonce-management)
15. [Replay protection](#15-replay-protection)
16. [Validation order](#16-validation-order)
17. [Session expiration and revocation](#17-session-expiration-and-revocation)
18. [Server signing key lifecycle](#18-server-signing-key-lifecycle)
19. [Limits](#19-limits)
20. [Error handling](#20-error-handling)
21. [Protocol versioning and downgrade protection](#21-protocol-versioning-and-downgrade-protection)
22. [Logging and secret handling](#22-logging-and-secret-handling)
23. [Conformance](#23-conformance)
24. [References](#24-references)

---

## 1. Purpose and scope

DSSC/1 is an application-layer protocol that runs **inside** an HTTPS
connection. It provides:

* confidentiality and integrity of HTTP request and response bodies between a
  registered client and a backend, independent of TLS termination points
  (load balancers, API gateways, CDNs, logging proxies);
* binding of every protected message to a specific session, direction,
  request, HTTP method, request target and HTTP status code;
* binding of every session to the backend's long-term identity (a pinned
  signing key) and to the application-level authenticated identity of the
  caller;
* replay protection for requests and response-to-request binding for
  responses.

DSSC/1 does **not** replace TLS. Deployments MUST use TLS (TLS 1.3
RECOMMENDED, TLS 1.2 with AEAD cipher suites as a minimum) for every request,
including the handshake.

DSSC/1 does **not** hide data from the legitimate end user or from anyone who
controls the client runtime. A browser user, a browser extension with page
access, or an attacker who has achieved script execution in the page (XSS) can
read decrypted data and can use the session to make requests. See
`docs/threat-model.md` and `docs/browser-security.md`.

DSSC/1 does not define user authentication. It relies on the application's
existing authentication (session cookie, OAuth 2.0 bearer token, mTLS, …) and
binds the cryptographic session to the identity that authentication produces.

**Intermediaries.** Against a *passive* or *logging* intermediary that sees
traffic after TLS termination, DSSC/1 protects all payloads. Against an
*active* intermediary at that position, DSSC/1 prevents reading or modifying
the traffic of sessions established by the genuine client. It does **not**
prevent such an intermediary from copying the application credential (cookie
or bearer token) that passes through it and establishing its own session as
that user. Preventing that requires sender-constrained credentials (for
example OAuth 2.0 DPoP, RFC 9449, or certificate-bound tokens, RFC 8705), which
are outside DSSC/1 and can be used together with it.

## 2. Roles and trust model

| Role       | Description |
|------------|-------------|
| **Client** | The party that initiates the handshake and sends requests. Typically a browser application using the JavaScript SDK, but any SDK can act as a client (service-to-service). |
| **Server** | The backend that answers the handshake, decrypts requests and encrypts responses. Implemented by the Java, PHP, Rust and Go SDKs (and optionally the Node.js build of the JavaScript SDK). |

Key material used by DSSC/1:

| Key | Lifetime | Holder | Purpose |
|-----|----------|--------|---------|
| Server signing key (ECDSA P-256) | Long-term (months), rotated | Server only (private); public part pinned in clients | Authenticates the server's handshake response. |
| Client ephemeral ECDH key (P-256) | One handshake | Client only | Key agreement. Never leaves the client, never reused. |
| Server ephemeral ECDH key (P-256) | One handshake | Server only | Key agreement. Discarded after the handshake. |
| Session master secret | One session (≤ 24 h) | Client and server | Root of traffic keys. Never transmitted. |
| Traffic keys (AES-256) | One key epoch | Client and server | Envelope encryption, one key per direction per epoch. |

The protocol uses **ephemeral–ephemeral ECDH** for key agreement, giving
forward secrecy for session traffic: compromise of the server signing key
after a session has ended does not reveal that session's traffic. The server
additionally holds a **long-term signing key** so that an active attacker who
can read and modify traffic inside the TLS tunnel (for example at a
compromised TLS-terminating proxy) cannot substitute its own ephemeral key.
Clients do **not** hold long-term keys: a browser cannot keep a secret from its
own user, so client identity is established by the application's
authentication (section 7), not by a client key.

## 3. Cryptographic primitives

DSSC/1 uses exactly one cipher suite, identified by the string
`P256-HKDF-SHA256-A256GCM`:

| Function | Primitive | Standard |
|----------|-----------|----------|
| Key agreement | ECDH over NIST P-256 (secp256r1); shared secret is the 32-byte big-endian x-coordinate | NIST SP 800-56A rev. 3, SEC 1 v2 |
| Server authentication | ECDSA over P-256 with SHA-256; signature encoded as 64-byte `r ‖ s` (IEEE P1363) | FIPS 186-5 |
| Key derivation | HKDF with HMAC-SHA-256 | RFC 5869 |
| Hash | SHA-256 | FIPS 180-4 |
| Authenticated encryption | AES-256-GCM, 96-bit nonce, 128-bit tag | NIST SP 800-38D |
| Randomness | Operating-system CSPRNG (`crypto.getRandomValues`, `SecureRandom`, `random_bytes`, `crypto/rand`, `getrandom`) | — |

**Rationale.** P-256 is chosen over X25519 because it is available in every
target environment without optional extensions: Web Crypto in all evergreen
browsers and Node.js, the JDK (`SunEC`), PHP's bundled OpenSSL extension,
Go's standard library and audited Rust crates. X25519 in Web Crypto is only
available in recent browser releases, and PHP would need `ext-sodium`. A future
protocol version MAY add an X25519 suite (see section 21).

Implementations MUST use well-reviewed library implementations of these
primitives. Implementations MUST NOT implement elliptic-curve arithmetic,
AES or GCM themselves. HKDF MAY be implemented on top of a library HMAC-SHA-256
where the platform does not provide HKDF (for example Java 21), and MUST then
pass the RFC 5869 test cases in the shared test vectors.

## 4. Encoding conventions

### 4.1 Base64url

All binary values in JSON and HTTP headers are encoded with the base64url
alphabet (RFC 4648 section 5) **without padding**.

Decoders MUST reject:

* any character outside `A–Z a–z 0–9 - _`;
* padding characters (`=`);
* whitespace;
* non-canonical encodings, i.e. strings whose decoded bytes do not re-encode to
  exactly the same string (this rejects strings of length ≡ 1 mod 4 and
  strings with non-zero unused trailing bits).

Decoders MUST check the decoded length against the length required by the
field (for example 12 bytes for a nonce).

### 4.2 Integers

`U16(n)`, `U32(n)` and `U64(n)` denote the unsigned big-endian encoding of
`n` in 2, 4 and 8 bytes. Encoders MUST reject values that do not fit.

### 4.3 Length-prefixed byte strings

`LP(x) = U32(len(x)) ‖ x`, where `x` is a byte string and `‖` is
concatenation. Text values are encoded as UTF-8 before length prefixing.
All labels in this document are ASCII.

### 4.4 JSON

* JSON documents MUST be UTF-8 encoded (RFC 8259).
* Senders MUST encode integer fields as JSON numbers without fraction or
  exponent. Receivers MUST reject integer fields whose value is not integral
  (for example `1.5`) or is outside the range `0 … 2^53 − 1` (or the narrower
  range of the field). Because some JSON parsers cannot distinguish `1` from
  `1.0`, receivers MAY accept an integral value written with a zero fraction.
* `true` and `false` are not integers; a boolean in an integer field MUST be
  rejected.
* Member names are matched exactly and case-sensitively. A member whose name
  differs only in case from a defined field (for example `Version`) is an
  unknown field. (Some decoders, such as Go's `encoding/json`, match
  case-insensitively by default and must not be used that way.)
* If an object contains the same member name more than once, receivers MUST
  use the **last** occurrence and ignore earlier ones. This is the behaviour of
  most JSON parsers; decoders that reject or keep the first duplicate (for
  example `serde` derive in Rust) must not be used directly. All values that
  influence decryption are authenticated, so this choice does not weaken the
  protocol; it only makes outcomes identical across implementations.
* Receivers MUST reject documents that are not a JSON object at the top level,
  that are missing a required field, that contain a field of the wrong type,
  or that contain a field not defined for that object in this version.
* The JSON serialization of an object is **never** an input to a hash, MAC,
  signature or AAD. All cryptographic inputs are the explicit byte encodings
  defined in sections 8, 9 and 12, so whitespace and field ordering do not
  affect interoperability.

### 4.5 Time

Times are integer Unix timestamps in seconds (UTC, leap seconds ignored).

## 5. Identifiers and formats

| Name | Format | Generation |
|------|--------|------------|
| `client_id` | 1–64 characters from `A–Z a–z 0–9 . _ -` | Assigned at registration (section 6). |
| `session_id` | base64url of 18 random bytes (exactly 24 characters) | Server CSPRNG at handshake. |
| `request_id` | base64url of 16 random bytes (exactly 22 characters) | Client CSPRNG, unique per request. |
| `signing_key_id` | 1–64 characters from `A–Z a–z 0–9 . _ -` | Assigned by the server operator. |
| `client_nonce`, `server_nonce` | 32 random bytes (43 base64url characters) | CSPRNG. |
| Public keys | 65-byte uncompressed SEC 1 point `0x04 ‖ X ‖ Y` (87 base64url characters) | — |
| AES-GCM nonce | 12 random bytes (16 base64url characters) | CSPRNG, per message (section 14). |
| `key_id` | Integer key epoch, `0 … 4294967295` | Section 10. |
| `content_type` | 0–255 bytes, printable ASCII (`0x20 … 0x7E`) | Media type of the plaintext. |

Receivers MUST validate each identifier against its format **before** using it
for any lookup, log entry or computation, and MUST reject non-conforming values
with `DSSC_MALFORMED_REQUEST`.

## 6. Client registration

A server MUST hold a registry of the clients allowed to establish sessions.
Each registration contains:

| Attribute | Type | Meaning |
|-----------|------|---------|
| `client_id` | string | Public identifier (section 5). It is **not** a secret. |
| `type` | `browser` \| `service` | `browser` clients are subject to origin checks (section 7.2). |
| `allowed_origins` | list of origins | Exact ASCII serializations `scheme://host[:port]` (RFC 6454). Wildcards are not permitted in version 1. REQUIRED and non-empty for `browser` clients. |
| `allow_unauthenticated` | boolean, default `false` | When `false` the handshake requires an authenticated subject (section 7.1). |
| `enabled` | boolean | Disabled clients cannot establish new sessions; existing sessions of a disabled client MUST be rejected. |
| `session_ttl` | seconds, optional | Overrides the server default (section 17), subject to the 24-hour maximum. |

The registry is server configuration. It MUST NOT be derived from data sent by
the client. How the registry is stored (configuration file, database) is an
implementation choice; it MUST NOT contain secrets in DSSC/1.

## 7. Client authentication and origin control

### 7.1 Subject binding

The handshake request is an ordinary HTTP request to the application and MUST
carry the application's normal credentials (session cookie, bearer token,
client certificate, …). The server SDK obtains the authenticated identity
through an application-supplied **subject resolver** and stores it in the
session record as `subject` (an opaque, non-empty string such as a user ID).

* If the resolver returns no subject and the client registration has
  `allow_unauthenticated = false`, the server MUST reject the handshake with
  `DSSC_UNAUTHENTICATED`.
* If `allow_unauthenticated = true` and no subject is available, the session is
  stored with an empty subject. Such a session is bound to the client
  registration only. This mode SHOULD only be used for pre-login endpoints.
* On **every** protected request the server MUST resolve the subject again
  using the application's authentication and MUST reject the request with
  `DSSC_SESSION_INVALID` unless it equals the session's subject byte for byte.
  (For an empty-subject session, the request MUST also resolve to no subject;
  after login the client must establish a new session.)

The cryptographic session therefore never grants more than the application
credential already grants: an attacker needs both the application credential
and the session keys.

### 7.2 Origin control

For clients of type `browser`:

* the handshake request MUST include an `Origin` header whose value exactly
  matches one of the registration's `allowed_origins`; otherwise the server
  MUST reject it with `DSSC_ORIGIN_NOT_ALLOWED`;
* every protected request that carries an `Origin` header MUST carry one of
  the registration's `allowed_origins`; otherwise the server MUST reject it
  with `DSSC_ORIGIN_NOT_ALLOWED`.

For clients of type `service`, an `Origin` header, if present, MUST also match
`allowed_origins` when that list is non-empty.

The origin check is defense in depth against cross-site use of a victim's
ambient credentials (cookies). It is **not** client authentication: any
non-browser program can send an arbitrary `Origin` header. Session keys are
never issued on the basis of the origin alone; section 7.1 always applies.

### 7.3 CORS

CORS is a browser relaxation mechanism, not an access-control mechanism. A
server that serves cross-origin browser clients:

* MUST echo `Access-Control-Allow-Origin` only for origins present in the
  union of the registered `allowed_origins`, never `*` when credentials are
  used;
* MUST send `Vary: Origin` on every response whose CORS headers depend on the
  request origin (including responses that omit CORS headers because the
  origin was not allowed);
* MUST list `Content-Type` and `DSSC-Envelope` in
  `Access-Control-Allow-Headers` for preflight responses
  (`application/vnd.dssc.envelope+json` is not a CORS-safelisted media type,
  so protected requests with a body are always preflighted);
* MUST list `DSSC-Envelope` in `Access-Control-Expose-Headers` on protected
  responses, so that header-form responses (section 13.2) are readable;
* MUST perform the checks of sections 7.1 and 7.2 regardless of CORS
  outcomes, because CORS is not enforced for non-browser clients.

## 8. Session establishment (handshake)

### 8.1 Overview

```
Client                                                      Server
  | generate ephemeral (c_priv, c_pub), client_nonce          |
  | POST {base}/handshake  {version, suite, client_id,        |
  |      client_public_key, client_nonce}  + app credentials  |
  |---------------------------------------------------------->|
  |                    validate version, suite, client, origin,|
  |                    subject; generate (s_priv, s_pub),      |
  |                    server_nonce, session_id; compute TH,   |
  |                    Z, master; sign TH; store session       |
  |  200 {success, data: {version, suite, session_id, ...,    |
  |       signing_key_id, signature}}                          |
  |<----------------------------------------------------------|
  | verify signature with pinned key; compute Z, TH, master    |
```

`{base}` is the configured protocol base path; the default is `/dssc/v1`.

### 8.2 Handshake request

`POST {base}/handshake`, `Content-Type: application/json`:

```json
{
  "version": 1,
  "suite": "P256-HKDF-SHA256-A256GCM",
  "client_id": "web-client-01",
  "client_public_key": "BASE64URL(65 bytes)",
  "client_nonce": "BASE64URL(32 bytes)"
}
```

The client MUST generate a fresh ephemeral ECDH key pair and a fresh
`client_nonce` for every handshake. In browsers the private key SHOULD be
generated as a non-extractable `CryptoKey`.

### 8.3 Server processing

The server MUST perform these steps in order and stop at the first failure:

1. Enforce the per-client-address handshake rate limit (section 19) →
   `DSSC_RATE_LIMITED`.
2. Enforce the request size limit (8 KiB) and parse the JSON object
   (section 4.4) → `DSSC_MALFORMED_REQUEST`.
3. `version` MUST be an enabled protocol version → `DSSC_UNSUPPORTED_VERSION`.
4. `suite` MUST equal `P256-HKDF-SHA256-A256GCM` → `DSSC_UNSUPPORTED_ALGORITHM`.
5. Validate formats of `client_id`, `client_public_key`, `client_nonce`
   (section 5) → `DSSC_MALFORMED_REQUEST`.
6. Look up the client registration; it MUST exist and be enabled →
   `DSSC_UNKNOWN_CLIENT`.
7. Origin checks (section 7.2) → `DSSC_ORIGIN_NOT_ALLOWED`.
8. Resolve the subject (section 7.1) → `DSSC_UNAUTHENTICATED`.
9. Enforce the per-subject handshake rate limit (section 19) →
   `DSSC_RATE_LIMITED`.
10. Decode `client_public_key` as an uncompressed P-256 point and verify that it
   lies on the curve and is not the point at infinity → `DSSC_MALFORMED_REQUEST`.
11. Generate the server ephemeral key pair, `server_nonce` and `session_id`
    from the CSPRNG. Set `issued_at` to the current server time,
    `rotation_interval` to the configured value and
    `expires_at = issued_at + session_ttl`.
12. Compute `Z`, `TH`, `master` (section 9) and the signature (section 8.5).
13. Store the session record (section 17.1). Discard the server ephemeral
    private key and `Z`.
14. Respond.

### 8.4 Transcript hash

```
TH = SHA-256(
       LP("DSSC/1 handshake")
     ‖ U32(version)
     ‖ LP(suite)
     ‖ LP(client_id)
     ‖ LP(client_public_key)      -- 65 raw bytes
     ‖ LP(client_nonce)           -- 32 raw bytes
     ‖ LP(server_public_key)      -- 65 raw bytes
     ‖ LP(server_nonce)           -- 32 raw bytes
     ‖ LP(session_id)             -- 24 ASCII bytes
     ‖ U64(issued_at)
     ‖ U64(expires_at)
     ‖ U32(rotation_interval)
     ‖ LP(signing_key_id)
     )
```

### 8.5 Server signature

```
signature = ECDSA-P256-SHA256-Sign(server_signing_private_key,
                                   LP("DSSC/1 server signature") ‖ TH)
```

The signature is the 64-byte concatenation of `r` and `s`, each as a 32-byte
big-endian integer (IEEE P1363). ECDSA signatures are randomized (or
deterministic per RFC 6979); verifiers MUST NOT assume a particular signature
value. Verifiers MUST reject signatures whose decoded length is not exactly 64
bytes.

### 8.6 Handshake response

HTTP `200`, `Content-Type: application/json`:

```json
{
  "success": true,
  "data": {
    "version": 1,
    "suite": "P256-HKDF-SHA256-A256GCM",
    "session_id": "24 base64url chars",
    "server_public_key": "BASE64URL(65 bytes)",
    "server_nonce": "BASE64URL(32 bytes)",
    "issued_at": 1764930000,
    "expires_at": 1764930900,
    "rotation_interval": 300,
    "signing_key_id": "srv-2026-12",
    "signature": "BASE64URL(64 bytes)"
  }
}
```

The response MUST carry `Cache-Control: no-store`.

### 8.7 Client processing

The client MUST, in order:

1. Parse the response (section 4.4); `success` MUST be `true`.
2. Check `version` and `suite` equal the values it sent → `DSSC_PROTOCOL_ERROR`.
3. Validate the formats of all fields; check
   `issued_at < expires_at`, `expires_at − issued_at ≤ 86400` and
   `1 ≤ rotation_interval ≤ expires_at − issued_at` → `DSSC_PROTOCOL_ERROR`.
4. Look up `signing_key_id` among its pinned server keys →
   `DSSC_UNKNOWN_SIGNING_KEY`.
5. Recompute `TH` from the values it sent and the values received, and verify
   the signature → `DSSC_SIGNATURE_INVALID`.
6. Decode and validate `server_public_key`, compute `Z` and `master`
   (section 9), and discard the client ephemeral private key.
7. Record `clock_offset = issued_at − local_time_at_response` for use in
   sections 10 and 15.

A client MUST NOT send any protected request in a session before step 5 has
succeeded.

## 9. Key derivation

```
Z      = ECDH-P256(own_private_key, peer_public_key)       -- 32-byte x-coordinate
master = HKDF-SHA256(IKM  = Z,
                     salt = client_nonce ‖ server_nonce,     -- 64 bytes
                     info = LP("DSSC/1 master") ‖ TH,
                     L    = 32)

K(direction, epoch) = HKDF-SHA256(IKM  = master,
                                  salt = (empty),            -- RFC 5869: HashLen zero bytes
                                  info = LP("DSSC/1 traffic key")
                                       ‖ LP(direction)
                                       ‖ U32(epoch),
                                  L    = 32)
```

`direction` is the ASCII string `c2s` for client-to-server messages and `s2c`
for server-to-client messages. Separate keys per direction guarantee that
client and server never encrypt under the same key, so their independently
generated nonces cannot collide.

`HKDF-SHA256` denotes the complete HKDF (Extract then Expand) of RFC 5869.

Implementations SHOULD keep `master` and traffic keys in non-exportable key
objects where the platform supports it (Web Crypto `extractable: false`) and
MUST erase byte copies of `Z` once `master` is derived where the language
allows it.

## 10. Key epochs and rotation

Traffic keys rotate on a fixed schedule derived from the session parameters,
so that no coordination between server nodes is needed.

```
epoch(t) = floor((t − issued_at) / rotation_interval)      for t ≥ issued_at, else 0
E_max    = floor((expires_at − issued_at − 1) / rotation_interval)
```

* A **sender** at time `t` MUST use `key_id = min(epoch(t), E_max)`.
* A **receiver** at time `t` MUST reject (`DSSC_INVALID_KEY_ID`) an envelope
  unless `0 ≤ key_id ≤ E_max` and `|key_id − epoch(t)| ≤ 1`.
* Clients compute `t` as `local_time + clock_offset` (section 8.7).
* The server default for `rotation_interval` is 300 seconds; it MUST be
  between 60 and 86400 seconds.

Implementations MAY cache derived traffic keys per epoch and MUST NOT cache
keys for epochs outside the acceptance window.

Rotation of the session itself (new ECDH exchange) happens by establishing a
new session; clients SHOULD do this before `expires_at` (section 17.3).

## 11. Envelope format

An envelope carries one encrypted message:

```json
{
  "encrypted": true,
  "version": 1,
  "algorithm": "A256GCM",
  "session_id": "24 base64url chars",
  "key_id": 0,
  "request_id": "22 base64url chars",
  "timestamp": 1764930042,
  "content_type": "application/json",
  "nonce": "BASE64URL(12 bytes)",
  "ciphertext": "BASE64URL(GCM ciphertext ‖ 16-byte tag)"
}
```

| Field | Rule |
|-------|------|
| `encrypted` | MUST be `true`. |
| `version` | MUST be `1`. |
| `algorithm` | MUST be `A256GCM`. |
| `session_id` | Section 5. |
| `key_id` | Section 10. |
| `request_id` | For requests: fresh random value. For responses: the `request_id` of the request being answered. |
| `timestamp` | Sender time (server time for clients, section 8.7). |
| `content_type` | Media type of the plaintext, empty string if none. |
| `nonce` | 12 bytes from the CSPRNG (section 14). |
| `ciphertext` | AES-256-GCM output: ciphertext followed by the 16-byte tag. Its decoded length is `len(plaintext) + 16`. |

Encryption:

```
key        = K(direction, key_id)
aad        = AAD(...)                                   -- section 12
ciphertext = AES-256-GCM-Encrypt(key, nonce, plaintext, aad)
```

Decryption MUST verify the tag and MUST NOT release any part of the plaintext
before the tag has been verified. Every tag failure — for any reason — MUST be
reported as `DSSC_DECRYPTION_FAILED` without further detail.

## 12. Additional authenticated data (AAD)

```
AAD = LP("DSSC/1 envelope")
    ‖ U32(version)
    ‖ LP(algorithm)          -- "A256GCM"
    ‖ LP(session_id)
    ‖ U32(key_id)
    ‖ LP(direction)          -- "c2s" or "s2c"
    ‖ LP(request_id)
    ‖ U64(timestamp)
    ‖ LP(method)             -- upper-case HTTP method, e.g. "GET"
    ‖ LP(target)             -- request target, section 12.1
    ‖ U16(status)            -- 0 for requests; HTTP status code for responses
    ‖ LP(content_type)
```

For responses, `method` and `target` are those of the request being answered,
so a response cannot be replayed as the answer to a different request.

### 12.1 Request target

`target` is the origin-form request target as transmitted on the wire
(RFC 9112 section 3.2.1): the absolute path, followed by `?` and the query
string if — and only if — the query string is non-empty. It is used byte for
byte with no decoding or normalization.

* Clients MUST compute it from the final URL they send (in browsers,
  `url.pathname + url.search` of the `URL` object passed to `fetch`).
* Servers MUST compute it from the raw request target received. When a
  reverse proxy rewrites paths (for example strips a prefix), the server MUST
  be configured with the external path prefix so that it reconstructs the
  target the client sent. Mismatches cause `DSSC_DECRYPTION_FAILED`.

## 13. HTTP binding

### 13.1 Protected requests

A protected request carries exactly one request envelope (`direction = c2s`):

* **With a body:** the HTTP body is the envelope JSON and the request
  `Content-Type` is `application/vnd.dssc.envelope+json`. The original body is
  the plaintext and its media type is `content_type`.
* **Without a body** (for example `GET`, `HEAD`, `DELETE`): the envelope
  encrypts the empty plaintext with `content_type = ""` and is sent in the
  `DSSC-Envelope` request header as base64url of the envelope JSON bytes. The
  ciphertext is then the 16-byte tag only, which authenticates the method,
  target, session and request identifier.

A request MUST NOT contain both forms. Servers MUST reject requests containing
both with `DSSC_MALFORMED_REQUEST`. Servers MUST reject `DSSC-Envelope` headers
longer than 2048 bytes.

After successful validation (section 16), the server SDK passes the decrypted
body and its `content_type` to the application as if they had been the
original request body, and makes the session context (session ID, subject,
client ID, request ID) available to the application.

### 13.2 Protected responses

The server SDK encrypts the application response body (`direction = s2c`,
`request_id` of the request, `status` = HTTP status code, `content_type` = the
application's `Content-Type`) and sends:

```json
{
  "success": true,
  "data": { ...envelope... }
}
```

with `Content-Type: application/vnd.dssc.envelope+json` and
`Cache-Control: no-store`. The HTTP status code is the application's status
code. `success: true` signals that the protocol layer produced an envelope; the
application outcome is the HTTP status, which is authenticated through the AAD.

Responses to protected requests MUST be encrypted, including application
error responses (4xx/5xx). Only protocol errors (section 20) are sent
unencrypted.

**Responses that cannot have a body.** HTTP forbids a body for responses to
`HEAD` requests and for status codes `204`, `205` and `304`. For these, the
server SDK seals the **empty** plaintext (`content_type = ""`) and sends the
envelope in a `DSSC-Envelope` **response** header (base64url of the envelope
JSON, at most 2048 bytes) with no body. Any body the application produced for
such a response is discarded. The client SDK MUST expect the header form
exactly when the request method is `HEAD` or the status is `204`, `205` or
`304`, and the body form (wrapper) otherwise; a response in the wrong form is
`DSSC_PROTOCOL_ERROR`. Since protected responses carry `Cache-Control:
no-store`, `304` responses are not expected in practice; the rule exists so
that every response to a protected request is authenticated.

**Redirects.** Clients MUST NOT follow redirects of protected requests
automatically (in browsers, `fetch(..., { redirect: "error" })` or
`redirect: "manual"`), because the follow-up request would be sent without an
envelope and its response could not be authenticated. A `3xx` response to a
protected request is sealed like any other response; client SDKs that can read
it pass the decrypted status and body to the caller, and SDKs running where the
platform hides redirect responses report `DSSC_PROTOCOL_ERROR`. Applications
SHOULD NOT redirect protected routes.

**Informational responses** (`1xx`) are not part of the protocol.

Headers set by the application are passed through unchanged and are **not**
authenticated. Sensitive data MUST NOT be placed in response headers.

### 13.3 Protocol endpoints

| Method and path | Protection | Purpose |
|-----------------|------------|---------|
| `POST {base}/handshake` | Application credentials | Establish a session (section 8). |
| `POST {base}/session/close` | Protected request (header form) | Revoke the current session (section 17.2). The encrypted response plaintext is `{"closed":true}`. |

A machine-readable description is in `spec/openapi.yaml`.

## 14. Nonce management

* Every envelope uses a fresh 12-byte nonce from the CSPRNG.
* Because client and server use different keys (section 9), and every node of
  a multi-node server draws nonces independently, nonce uniqueness relies on
  the 96-bit random space. The probability of any collision among `n` random
  nonces under one key is at most `n² / 2^97`.
* A sender MUST NOT encrypt more than `2^24` (16,777,216) messages under one
  traffic key. With this limit the collision probability is below `2^-48`,
  well inside the NIST SP 800-38D bound of `2^-32`. The bound is enforced by
  the per-session message cap of section 19: the server counts accepted
  requests in the session record with an atomic increment in the shared store
  (for example Redis `INCR`), and because each request produces at most one
  response, the count also bounds the server's responses. As the cap applies
  to the whole session, it also bounds every individual traffic key.
* Counter-based nonces MUST NOT be used, because counters cannot be kept
  consistent across stateless or multi-node servers.
* Receivers MUST reject envelopes whose `nonce` was already accepted under the
  same session, direction and `key_id` within the receiver's memory. Clients
  MUST keep the nonces of all responses accepted in the current session (the
  set is bounded by the session message cap and cleared when the session
  ends). Servers MAY rely on the replay cache (section 15) instead, because a
  request nonce is unique to a `request_id`.

## 15. Replay protection

### 15.1 Requests

* The server MUST reject a request envelope whose `timestamp` differs from the
  server's current time by more than the replay window `W`
  (default 60 seconds, maximum 300) → `DSSC_STALE_REQUEST`.
* After successful decryption, the server MUST atomically insert
  `(session_id, request_id)` into a replay cache shared by all nodes that serve
  the session, and MUST reject the request if the entry already exists →
  `DSSC_REPLAY_DETECTED`. Entries MUST be kept for at least `2W` after the
  envelope timestamp.
* Insertion MUST happen only after the AEAD tag has been verified, so that
  unauthenticated traffic cannot fill or poison the cache.
* Clients MUST generate a fresh `request_id` for each request, including
  retries.

### 15.2 Responses

* A client MUST accept a response envelope only if its `session_id` is the
  session used for the request and its `request_id` equals the `request_id`
  of that request, and MUST accept at most one response per `request_id`.
  Together with the AAD binding of method, target and status, this prevents
  replay or substitution of responses.
* Clients MUST reject responses whose `timestamp` differs from
  `local_time + clock_offset` by more than `W` → `DSSC_STALE_REQUEST`
  (reported as a client-side error).

## 16. Validation order

To avoid oracles, implementations MUST validate a received envelope in this
order and stop at the first failure.

Clients first apply the size limit to the response body and then parse the
response wrapper. The wrapper MUST be a JSON object with exactly the fields
`success` and `data` (`success` is `true`, `data` is the envelope object), or
exactly the fields `success` and `error` (`success` is `false`, `error` is an
object with exactly the string fields `code` and `message`). A protocol error
whose `code` is one of the server codes of section 20 is reported to the
caller as that code; any other wrapper is `DSSC_PROTOCOL_ERROR`. The checks
below then apply to `data`, with errors of steps 2–5 reported as
`DSSC_PROTOCOL_ERROR` instead of `DSSC_MALFORMED_REQUEST`,
`DSSC_UNSUPPORTED_VERSION` and `DSSC_UNSUPPORTED_ALGORITHM`.

Receivers of the header form (servers for bodyless requests, clients for
bodyless responses) first check the header length (more than 2048 bytes →
`DSSC_PAYLOAD_TOO_LARGE`), then decode the base64url value (failure →
`DSSC_MALFORMED_REQUEST`, or `DSSC_PROTOCOL_ERROR` for clients), then apply the
checks below to the decoded JSON, which is the envelope itself (there is no
`success`/`data` wrapper in the header form).

| # | Check | Error |
|---|-------|-------|
| 1 | Raw size limits: envelope JSON body, or `DSSC-Envelope` header (section 19) | `DSSC_PAYLOAD_TOO_LARGE` |
| 2 | JSON structure and field types (section 4.4); `encrypted` is `true` | `DSSC_MALFORMED_REQUEST` |
| 3 | `version` is supported | `DSSC_UNSUPPORTED_VERSION` |
| 4 | `algorithm` is `A256GCM` | `DSSC_UNSUPPORTED_ALGORITHM` |
| 5 | Formats of `session_id`, `request_id`, `nonce`, `ciphertext` (decoded length ≥ 16), `content_type`, `key_id`, `timestamp` | `DSSC_MALFORMED_REQUEST` |
| 5a | Decoded `ciphertext` length ≤ `max_plaintext + 16` | `DSSC_PAYLOAD_TOO_LARGE` |
| 6 | Server: session exists and is not revoked | `DSSC_SESSION_INVALID` |
| 6 | Client: `session_id` is the session used for the request | `DSSC_RESPONSE_MISMATCH` |
| 7 | Session not expired (`now < expires_at`) | `DSSC_SESSION_EXPIRED` |
| 8 | Subject, client and origin binding (server, section 7) | `DSSC_SESSION_INVALID` / `DSSC_ORIGIN_NOT_ALLOWED` |
| 9 | `request_id` matches the outstanding request (client) | `DSSC_RESPONSE_MISMATCH` |
| 10 | `key_id` within the acceptance window (section 10) | `DSSC_INVALID_KEY_ID` |
| 11 | `timestamp` within the replay window (section 15) | `DSSC_STALE_REQUEST` |
| 12 | AES-GCM decryption with AAD | `DSSC_DECRYPTION_FAILED` |
| 13 | Replay cache insert (server) / nonce not seen (client) | `DSSC_REPLAY_DETECTED` |
| 14 | Session message cap | `DSSC_RATE_LIMITED` |

All comparisons of secret-derived values (signatures are verified by the
library; AEAD tags by the AEAD) are performed by the cryptographic library in
constant time. Implementations MUST NOT compare tags or MACs with ordinary
equality operators.

## 17. Session expiration and revocation

### 17.1 Session record

A server stores, per session:

| Field | Notes |
|-------|-------|
| `session_id` | Lookup key. |
| `client_id`, `subject` | Binding (section 7). |
| `master` | 32-byte secret. See below. |
| `issued_at`, `expires_at`, `rotation_interval` | Key schedule. |
| `revoked` | Boolean. |
| `message_count` | For the cap of section 19. |

The session store MUST be shared by all server nodes that may receive requests
for a session. If the store is outside the server process (for example Redis
or a database), `master` MUST be stored encrypted with AES-256-GCM under a
store-wrapping key that is held in a secret manager or environment
configuration, never in source code, with `session_id` as AAD. Records MUST be
deleted at `expires_at` (for example with a store TTL).

### 17.2 Revocation

Servers MUST support revoking:

* a single session (`POST {base}/session/close` or an administrative API);
* all sessions of a subject (for example on logout or password change);
* all sessions of a client registration (by disabling it).

A revoked or expired session MUST be rejected on its next use. Revocation MUST
take effect on all nodes, which follows from the shared session store.

### 17.3 Expiration

* `session_ttl` default: 900 seconds (15 minutes). Maximum: 86400 seconds.
* Clients SHOULD establish a new session when less than `rotation_interval`
  remains before `expires_at`, and MUST establish a new session after
  receiving `DSSC_SESSION_EXPIRED`, `DSSC_SESSION_INVALID` or
  `DSSC_INVALID_KEY_ID`. In these cases the server has not passed the request
  to the application, so the client MAY retry the request once, with a new
  `request_id`, in the new session.
* Clients MUST erase all key material of a session when it expires, is
  revoked, or when the client is disposed.

## 18. Server signing key lifecycle

* The signing key pair is generated by the operator with a CSPRNG (for example
  `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256`), stored as
  PKCS#8 in a secret manager, HSM, KMS or a file readable only by the server
  process, and loaded at start-up. It MUST NOT be stored in source code,
  container images or client bundles.
* Each signing key has a `signing_key_id`. The server signs with exactly one
  active key.
* Clients are configured with a list of pinned public keys
  (`signing_key_id` → 65-byte uncompressed point, base64url).
* **Rotation:** (1) generate a new key; (2) ship clients that pin both old and
  new public keys; (3) switch the server to the new key; (4) after all clients
  have updated, remove the old key from clients. Step (3) affects only new
  sessions.
* **Compromise:** switch the server to a new key, revoke all sessions, and
  ship clients that no longer pin the compromised key.
* RECOMMENDED rotation period: 90 days or less.

## 19. Limits

| Limit | Default | Bounds | Applies to |
|-------|---------|--------|-----------|
| Maximum plaintext size | 1 MiB (1,048,576 bytes) | 1 KiB … 16 MiB | Both directions |
| Maximum handshake request body | 8 KiB | fixed | Server |
| Maximum `DSSC-Envelope` header | 2048 bytes | fixed | Server |
| Maximum envelope JSON body | `ceil((max_plaintext + 16) · 4/3) + 1024` | derived | Both |
| Session TTL | 900 s | 60 s … 86400 s | Server |
| Rotation interval | 300 s | 60 s … 86400 s | Server |
| Replay window `W` | 60 s | 5 s … 300 s | Both |
| Accepted requests per session (bounds responses too) | 1,000,000 | ≤ 2^24 | Server |
| Handshakes per subject (section 8.3 step 9) | 30 per minute | configurable | Server |
| Handshakes per client address (section 8.3 step 1) | 120 per minute | configurable | Server |

Receivers MUST check size limits **before** reading or decoding more data than
the limit allows.

## 20. Error handling

Protocol errors are sent unencrypted:

```json
{
  "success": false,
  "error": {
    "code": "DSSC_SESSION_EXPIRED",
    "message": "The secure session has expired."
  }
}
```

with `Content-Type: application/json` and `Cache-Control: no-store`.

| Code | HTTP | Sent by | Client action |
|------|------|---------|---------------|
| `DSSC_MALFORMED_REQUEST` | 400 | Server | Fix the client; do not retry. |
| `DSSC_UNSUPPORTED_VERSION` | 400 | Server | Do not retry with another version. |
| `DSSC_UNSUPPORTED_ALGORITHM` | 400 | Server | Do not retry. |
| `DSSC_UNAUTHENTICATED` | 401 | Server | Authenticate with the application first. |
| `DSSC_SESSION_REQUIRED` | 401 | Server | Establish a session. |
| `DSSC_SESSION_INVALID` | 401 | Server | New handshake, retry once. |
| `DSSC_SESSION_EXPIRED` | 401 | Server | New handshake, retry once. |
| `DSSC_INVALID_KEY_ID` | 401 | Server | New handshake, retry once (often clock drift). |
| `DSSC_UNKNOWN_CLIENT` | 403 | Server | Configuration error. |
| `DSSC_ORIGIN_NOT_ALLOWED` | 403 | Server | Configuration error. |
| `DSSC_STALE_REQUEST` | 400 | Server | Retry once with fresh timestamp and `request_id`. |
| `DSSC_REPLAY_DETECTED` | 409 | Server | Do not retry automatically. |
| `DSSC_DECRYPTION_FAILED` | 400 | Server | Do not retry automatically. |
| `DSSC_PAYLOAD_TOO_LARGE` | 413 | Server | Do not retry. |
| `DSSC_RATE_LIMITED` | 429 | Server | Back off (`Retry-After`). |
| `DSSC_INTERNAL_ERROR` | 500 | Server | Retry with back-off. |
| `DSSC_PROTOCOL_ERROR` | — | Client only | Invalid server response. |
| `DSSC_UNKNOWN_SIGNING_KEY` | — | Client only | Server key not pinned. |
| `DSSC_SIGNATURE_INVALID` | — | Client only | Possible attack; abort. |
| `DSSC_RESPONSE_MISMATCH` | — | Client only | Possible attack; abort. |

Rules:

* `message` is fixed per code and MUST NOT contain keys, plaintext, nonces,
  tags, stack traces, internal identifiers or library error text.
* All AEAD failures map to `DSSC_DECRYPTION_FAILED` regardless of cause.
* Client-side errors MUST NOT expose partially decrypted data.
* Responses to `HEAD` requests carry no body, so a protocol error in response
  to `HEAD` is reported by clients as `DSSC_PROTOCOL_ERROR` with the HTTP
  status.
* A client MUST treat an unencrypted response to a protected request as an
  error unless it is a well-formed protocol error from the list above; it MUST
  NOT pass unencrypted application data to the caller.

## 21. Protocol versioning and downgrade protection

* The protocol version is an integer. Version 1 has exactly one cipher suite.
  New algorithms will only be introduced by a new protocol version; there is
  no in-band algorithm negotiation.
* A client sends exactly one `version` and `suite`, as configured. It MUST NOT
  automatically retry with a different version or suite after an error.
* A server MAY enable several versions concurrently during a migration. It
  MUST answer using the version requested, or reject it; it MUST NOT select a
  different version.
* `version` and `suite` are covered by the server signature (via `TH`), and
  `version` and `algorithm` are covered by every envelope's AAD, so an
  attacker cannot alter them without detection.
* Labels in this document contain the version number (`DSSC/1 …`). A future
  version MUST use different labels, so keys and signatures cannot be confused
  across versions.
* Within version 1, changes that alter bytes on the wire or any computation are
  not permitted. Clarifications are released as patch versions of this
  specification; SDKs state which specification version they implement.

## 22. Logging and secret handling

Implementations MUST NOT log, include in exceptions or expose in metrics:
private keys, `Z`, `master`, traffic keys, plaintext, ciphertext, nonces,
tags, signatures, application credentials or the raw `DSSC-Envelope` header.

Implementations MAY log: error codes, `client_id`, the first 8 characters of
`session_id`, `key_id`, `request_id`, timestamps and sizes.

Implementations MUST NOT place session identifiers or keys in URLs. Browser
SDKs MUST keep keys in memory only (never in `localStorage`,
`sessionStorage`, IndexedDB or cookies).

## 23. Conformance

An implementation conforms to DSSC/1 when it:

1. passes every vector in `test-vectors/v1/` that applies to its roles
   (primitives, handshake, envelope and negative vectors);
2. interoperates in the cross-language matrix of `conformance/` (envelopes
   produced by each SDK are opened by every other SDK, in both directions);
3. enforces the validation order of section 16 and the limits of section 19.

## 24. References

* RFC 2119, RFC 8174 — Requirement levels.
* RFC 4648 — Base16, Base32 and Base64 Data Encodings.
* RFC 5869 — HMAC-based Extract-and-Expand Key Derivation Function (HKDF).
* RFC 6454 — The Web Origin Concept.
* RFC 8259 — The JSON Data Interchange Format.
* RFC 8446 — TLS 1.3.
* RFC 9110, RFC 9112 — HTTP Semantics, HTTP/1.1.
* NIST SP 800-38D — Galois/Counter Mode.
* NIST SP 800-56A rev. 3 — Pair-wise key establishment using discrete logarithm cryptography.
* FIPS 186-5 — Digital Signature Standard.
* SEC 1 v2 — Elliptic Curve Cryptography.
* W3C Web Cryptography API.
