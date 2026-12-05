# Threat model

This threat model covers DSSC/1 as specified in `spec/PROTOCOL.md`. It uses
STRIDE categories and states for each threat whether DSSC/1 mitigates it,
partially mitigates it, or leaves it out of scope.

## Assets

| Asset | Why it matters |
|-------|----------------|
| Response and request plaintext | Financial and personal data. |
| Session master secret and traffic keys | Allow reading and forging traffic of one session. |
| Server signing private key | Allows impersonating the server to clients for new sessions. |
| Store-wrapping key | Allows reading master secrets stored in an external session store. |
| Application credentials (cookies, tokens) | Allow acting as the user. |

## Trust boundaries

```
 [Browser / client runtime] --TLS--> [CDN / WAF / load balancer] --(TLS or plain)--> [Application server + SDK] --> [Session store]
         untrusted user                    may log or inspect traffic                       trusted                        trusted, shared
```

## Attackers

| ID | Attacker | Capabilities |
|----|----------|--------------|
| A1 | Passive network observer | Sees TLS-protected traffic. |
| A2 | Intermediary inside TLS | Reads and modifies decrypted traffic at a TLS-terminating component (CDN, WAF, logging proxy, compromised load balancer). |
| A3 | Other web origin | Runs script on another site the victim visits; can trigger requests with the victim's ambient cookies. |
| A4 | Script in the application origin (XSS, malicious dependency, extension) | Executes code inside the client application. |
| A5 | Malicious authenticated user | Controls their own client completely. |
| A6 | Non-browser client without credentials | Can send arbitrary HTTP requests, including forged `Origin` headers. |
| A7 | Attacker with read access to the session store | Reads stored session records. |
| A8 | Attacker with server code execution | Controls the backend. |

## Threats and mitigations

| # | Threat | Category | Attacker | Mitigation | Status |
|---|--------|----------|----------|------------|--------|
| T1 | Reading payloads at a passive or logging TLS-terminating intermediary | Information disclosure | A2 (passive) | Payloads are AES-256-GCM encrypted end to end between client and application server. | Mitigated |
| T2 | Man-in-the-middle on the genuine client's handshake inside TLS (reading or modifying that session's traffic) | Spoofing | A2 | Server signs the transcript with a pinned long-term key; clients refuse unknown keys. | Mitigated |
| T3 | Modifying envelopes, method, path, status or metadata | Tampering | A2 | AEAD tag over ciphertext and AAD (version, algorithm, session, key epoch, direction, request ID, timestamp, method, target, status, content type). | Mitigated |
| T4 | Replaying a captured request | Tampering | A2 | Timestamp window plus shared replay cache keyed by `(session_id, request_id)`; inserted only after successful decryption. | Mitigated |
| T5 | Replaying or swapping a response | Tampering | A2 | Response AAD contains the request's `request_id`, method and target; the client accepts one response per outstanding request ID and tracks seen nonces. | Mitigated |
| T6 | Reflecting a message back to its sender | Tampering | A2 | Separate keys per direction; direction in AAD. | Mitigated |
| T7 | Algorithm or version downgrade | Tampering | A2 | Single suite per version, no negotiation; version and suite are signed and in AAD; clients never fall back. | Mitigated |
| T8 | Nonce reuse under one key | Information disclosure | — | 96-bit CSPRNG nonces, direction-separated keys, 2^24 message cap per key, time-based key rotation. | Mitigated |
| T9 | Recovering past traffic after server signing-key compromise | Information disclosure | A8 (later) | Ephemeral–ephemeral ECDH gives forward secrecy; the signing key only authenticates. | Mitigated |
| T10 | Invalid-curve / small-subgroup attacks on ECDH | Information disclosure | A2, A6 | Only uncompressed P-256 points accepted; libraries validate points; vectors include invalid points. | Mitigated |
| T11 | Establishing a session without credentials | Spoofing / elevation | A6 | Handshake requires an authenticated subject unless the registration explicitly allows anonymous sessions; registered `client_id` required. | Mitigated |
| T12 | Using a stolen session from a different account | Elevation | A2, A6 | Subject re-checked on every request; session is useless without the matching application credential. | Mitigated |
| T13 | Cross-site use of the victim's cookies to create a session | Spoofing | A3 | Origin allowlist for browser clients; CORS restricted to registered origins; the attacker origin cannot read the handshake response (no keys). | Mitigated (relies on browser enforcement of `Origin` and CORS) |
| T14 | Script in the application origin reads decrypted data or uses the session | Information disclosure / elevation | A4 | Out of scope for cryptography. Partially reduced: keys are non-extractable `CryptoKey` objects held in memory only, so injected script cannot copy keys for offline use, but it can still call the SDK while the page is open. CSP, Trusted Types, dependency control and SRI are required. See `browser-security.md`. | Partially mitigated |
| T15 | Legitimate user extracts their own data or automates the API | — | A5 | Out of scope. The user is entitled to their data. DSSC/1 is not a DRM or anti-automation system. | Not applicable |
| T16 | Reading master secrets from the session store | Information disclosure | A7 | Master secrets in external stores are wrapped with AES-256-GCM under a separately held key, with `session_id` as AAD; records expire at `expires_at`. | Mitigated if the wrapping key is held separately |
| T17 | Backend compromise | All | A8 | Out of scope. A compromised backend sees all plaintext by design. | Not applicable |
| T18 | Exhausting server resources with handshakes or large envelopes | Denial of service | A6 | Handshake rate limits, size limits checked before parsing, message caps per session. | Partially mitigated (volumetric DoS needs infrastructure controls) |
| T19 | Error messages as an oracle | Information disclosure | A2, A6 | Fixed validation order, fixed messages, all AEAD failures map to one code. | Mitigated |
| T20 | Secrets in logs | Information disclosure | Operators, log pipeline | Logging rules in section 22; SDKs must redact by construction. | Depends on each SDK; each SDK must include tests for it |
| T21 | Timing side channels in comparisons | Information disclosure | A2 | Tags and signatures are verified by the cryptographic libraries in constant time; no custom comparisons of secret data. | Mitigated by library choice |
| T22 | Session fixation | Spoofing | A3, A6 | Session IDs are generated by the server from the CSPRNG and only used together with keys derived from the client's ephemeral key. | Mitigated |
| T23 | Clock manipulation to extend key or session validity | Tampering | A5 | Expiry and epochs are enforced by the server's clock; the client clock only affects the client's own acceptance. | Mitigated |
| T24 | Compromised or malicious dependency in an SDK | Tampering | Supply chain | Minimal dependencies, pinned versions, lock files, dependency scanning in CI, signed releases where the registry supports it. | Partially mitigated |
| T26 | Intermediary lets a request reach the application, then replaces the response with an unauthenticated protocol error to provoke a duplicate submission | Tampering | A2 (active) | Automatic retries only for idempotent methods and server-sent retryable codes; client-detected failures use client-only codes that are never retried; non-idempotent operations use application idempotency keys. | Mitigated |
| T27 | Handshake answered by, or envelope replayed to, a different deployment sharing a signing key or session store | Spoofing / tampering | A2 | `server_id` bound into the transcript and every AAD; replay cache scope must equal session store scope. | Mitigated |
| T28 | Intermediary substitutes its own credential so the victim's session is bound to the attacker's account | Spoofing | A2 (active) | Signed `subject_hash` in the handshake response; clients compare it with the expected user when the application configures it. | Mitigated when the application configures the expected subject |
| T29 | Unauthenticated request headers change the operation (method override, appended form body) | Tampering | A2 | Method-override headers rejected; header-form requests must have an empty body; request headers documented as unauthenticated. | Mitigated |
| T30 | Write access to the session store un-revokes, extends or rebinds sessions | Tampering | A7 (write) | Immutable record fields sealed as one AEAD ciphertext with `session_id` as AAD; revocation kept in separate entries. | Mitigated for binding and lifetime; an attacker with write access can still delete revocation entries |
| T25 | Active intermediary copies the application credential (cookie, bearer token) that passes through it and establishes its **own** DSSC session as the user | Spoofing / information disclosure | A2 (active) | Not prevented by DSSC/1: the credential is visible after TLS termination, and DSSC/1 accepts any holder of a valid credential. Requires sender-constrained credentials (OAuth 2.0 DPoP, RFC 9449; certificate-bound tokens, RFC 8705) or end-to-end TLS to the application server. | Not mitigated by DSSC/1 |

## Residual risks

* **Active intermediaries with access to credentials (T25).** DSSC/1 stops an
  active intermediary from reading the genuine client's session, but not from
  using the application credential it observes to open a session of its own.
  Deployments that must resist a compromised TLS terminator need
  sender-constrained credentials in addition to DSSC/1.
* **Client-side compromise (T14).** No protocol can protect data from code that
  runs inside the client. DSSC/1 reduces key exfiltration in browsers but does
  not prevent misuse of an open session.
* **TLS remains required.** DSSC/1 does not protect HTTP headers, URLs, query
  strings, cookies or response headers. Put no sensitive data there.
* **Traffic analysis.** Message sizes and timing are visible to A1/A2.
  DSSC/1 does not pad messages.
* **Signing-key distribution.** Clients must receive the pinned server public
  keys through a trusted channel. In browsers the keys arrive inside the
  application's JavaScript; if that code passes through the same intermediary,
  an active intermediary can replace the keys (section 2 of the
  specification). Serve the client code over a path the intermediary cannot
  modify, with Subresource Integrity, when that threat matters.
* **Availability of the shared store.** If the session store is unavailable,
  protected endpoints fail closed.

## Assumptions

* Library implementations of AES-GCM, ECDH, ECDSA, HKDF and SHA-256 are correct
  and constant-time where required.
* The operating-system CSPRNG is properly seeded.
* Server clocks are synchronized (NTP) to within a few seconds.
* The application's authentication is sound.
