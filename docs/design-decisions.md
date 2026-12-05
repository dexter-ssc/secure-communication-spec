# Design decisions

This page records the decisions behind DSSC/1, the alternatives considered and
why they were rejected. Changing any of these decisions requires a new protocol
version (see `spec/PROTOCOL.md` section 21).

## D1. One fixed cipher suite, no negotiation

**Decision.** Version 1 has exactly one suite: `P256-HKDF-SHA256-A256GCM`.

**Why.** Negotiation is the root cause of most downgrade attacks. With one suite
per version, the only way to change algorithms is to change the protocol
version, which is covered by the server signature and every envelope's AAD.

**Consequence.** Adding a suite (for example X25519) means publishing DSSC/2.
Servers can run DSSC/1 and DSSC/2 side by side during migration.

## D2. P-256 instead of X25519

**Decision.** ECDH and ECDSA use NIST P-256.

**Why.** Every target runtime supports P-256 natively without optional
extensions: Web Crypto in all evergreen browsers and Node.js, the JDK
(`SunEC`), PHP's bundled OpenSSL extension (`openssl_pkey_derive`), Go's
`crypto/ecdh` and `crypto/ecdsa`, and the RustCrypto `p256` crate. X25519 in
Web Crypto is limited to recent browser releases, and PHP would require
`ext-sodium`. Interoperability across five ecosystems was weighted above the
implementation-robustness advantages of X25519.

**Mitigation of P-256 pitfalls.** Public keys are accepted only in uncompressed
form and are validated on the curve by the library before use (invalid-curve
attacks). The test vectors include off-curve, compressed and identity
encodings.

## D3. Ephemeral ECDH plus a long-term server signing key

**Decision.** Both sides use fresh ephemeral ECDH keys per session (forward
secrecy). The server signs the handshake transcript with a long-term ECDSA key
pinned in clients. Clients have no long-term keys.

**Alternatives.**

* *Unauthenticated ephemeral ECDH.* Rejected: anyone who can modify traffic
  inside TLS (for example a compromised TLS-terminating proxy) could run a
  man-in-the-middle exchange, and the encryption layer would add nothing.
* *Static server ECDH key (ECIES-style).* Rejected: no forward secrecy; a
  leaked server key would expose all past traffic.
* *Client long-term keys.* Rejected for browsers: a browser application cannot
  hold a secret that its own user (or injected script) cannot read. Client
  identity is therefore taken from the application's authentication, and the
  session is bound to it (D5).

**Limitation.** The pinned signature protects the genuine client's session.
It does not stop an active intermediary that can read the application
credential from opening its own session as that user (threat T25). Binding the
credential to a client-held key (DPoP-style) would close this gap; it is not
part of version 1 and is listed as an open question for review.

## D4. Random 96-bit nonces with direction-separated keys

**Decision.** Each envelope uses a CSPRNG nonce. Client-to-server and
server-to-client traffic use different keys. Each key is limited to 2^24
messages.

**Why.** Counter nonces require a single, strictly ordered counter per key. A
PHP-FPM backend or a horizontally scaled service cannot keep such a counter
without a coordinated store, and any mistake reuses a nonce, which is
catastrophic for GCM. With random nonces the collision probability for 2^24
messages is below 2^-48. Separate keys per direction mean that client and
server, which generate nonces independently, never share a key.

## D5. Binding to application authentication, not to the origin

**Decision.** The handshake is an authenticated application request. The
server stores the authenticated subject in the session and re-checks it on
every request. Browser clients are additionally restricted to registered
origins.

**Why.** The `Origin` header is enforced by browsers only; any other HTTP client
can set it freely. A `client_id` embedded in a JavaScript bundle is public. The
only identity that is actually verified is the application's authentication.
Requiring it means an attacker needs both the user's credential and the
session keys, and the session can never grant more than the credential.

## D6. Explicit byte encodings for every cryptographic input

**Decision.** Transcript, AAD and HKDF info strings are built from
length-prefixed fields (`U32` length + bytes) and fixed-width integers. JSON is
never hashed or authenticated.

**Why.** JSON canonicalization differs between libraries (key order,
whitespace, number formatting, Unicode escaping). Byte-level definitions are
easy to implement identically in every language and are fully covered by the
test vectors.

## D7. Time-derived key epochs

**Decision.** The traffic-key epoch is a function of time since `issued_at`
and the session's `rotation_interval`; receivers accept the current epoch ±1.

**Why.** Rotation needs no message exchange and no shared counter, so all
server nodes agree without coordination. Clients compute time from the
server's clock offset measured at the handshake, so wrong client clocks do not
break rotation.

## D8. Request authentication for every protected request

**Decision.** Every protected request carries an envelope, even when there is
no body (the header form encrypts an empty plaintext, which authenticates
method, target, session and request ID).

**Why.** Replay protection needs authenticated request identifiers. Without
them, a server could not distinguish a replayed request from a fresh one, and
responses could not be bound to the request they answer.

## D9. Stateful sessions with a shared store

**Decision.** Session records are stored server-side in a store shared by all
nodes; the master secret is wrapped with a store-wrapping key when the store is
external.

**Alternative.** *Stateless encrypted session tickets.* Rejected for version 1:
revocation and replay protection need shared state anyway, and a ticket
encryption key would become a single high-value secret.

## D10. Protocol errors are unencrypted and generic

**Decision.** Protocol-layer failures are reported with fixed codes and fixed
messages, unencrypted. All AEAD failures map to `DSSC_DECRYPTION_FAILED`.

**Why.** Clients need to react to errors (for example re-handshake) when no
valid session exists. Fixed messages and a fixed validation order prevent the
error channel from becoming an oracle.
