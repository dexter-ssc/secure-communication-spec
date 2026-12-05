# Frequently asked questions

### Why encrypt payloads if we already use TLS?

TLS protects data between two TLS endpoints. In many deployments TLS ends at a
CDN, WAF, API gateway or load balancer, and traffic beyond it is visible to
those components and to their logs. DSSC/1 keeps payloads encrypted from the
client runtime to the application server, and authenticates the server with a
key the application controls. TLS is still required. The limits of this
protection against an *active* intermediary are described below.

### Can DSSC/1 stop users from reading their own data?

No. The client must decrypt data to display it. Anyone who controls the client
(the user, a browser extension, a debugger) can read it. DSSC/1 is not DRM.

### Can it stop someone from calling our API with a custom client?

No. A `client_id` in a browser bundle is public, and the `Origin` header is
only enforced by browsers. What DSSC/1 does guarantee is that every session is
bound to the application's authenticated user, so a custom client gets nothing
the user's own credentials would not already grant.

### Does DSSC/1 protect against XSS?

Not by itself. Session keys are non-extractable, so injected script cannot copy
them for later use, but it can use the SDK while the page is open. Use a strict
CSP, Trusted Types and dependency controls. See `browser-security.md`.

### Why P-256 and not X25519?

Native support in all five target environments without optional extensions.
See `design-decisions.md` (D2).

### Why not encrypt with a static server public key?

That would lose forward secrecy: anyone who later obtains the server key could
decrypt every recorded message. DSSC/1 uses ephemeral keys for encryption and
the long-term key only for authentication.

### Why are nonces random and not counters?

Counters must never repeat, which is hard to guarantee with several server
processes and stateless runtimes such as PHP-FPM. With random 96-bit nonces,
separate keys per direction and at most 2^24 messages per key, the collision
probability is below 2^-48. See `design-decisions.md` (D4).

### Are response headers protected?

No. Only the body, the HTTP status, the method, the request target and the
envelope metadata are authenticated. Do not put sensitive data in headers or
URLs.

### What happens when the session expires mid-request?

The server answers with `DSSC_SESSION_EXPIRED` before the application handler
runs. The client SDK performs a new handshake and retries the request once.

### Does the server need shared storage?

Yes, when more than one process can receive requests for a session: session
records and the replay cache must be shared (for example Redis). Single-process
deployments can use the in-memory store.

### Is DSSC/1 audited?

No. An internal security review will be performed and published before the
first SDK release. No independent third-party audit has been performed. Treat
0.x releases accordingly.

### Does DSSC/1 protect against a compromised load balancer or CDN?

Partly. It prevents such a component from reading or modifying the traffic of
sessions created by the genuine client. It does not prevent it from copying the
user's cookie or bearer token as it passes through and opening its own session
as that user. Sender-constrained credentials (OAuth 2.0 DPoP, mTLS-bound
tokens) are needed for that; see threat T25 in `threat-model.md`.

### How do we change the protocol?

Open an issue in this repository using the protocol change template. Changes to
wire formats require a new protocol version.
