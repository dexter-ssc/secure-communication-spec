# Architecture

## Layers

```
┌───────────────────────────────────────────────────────────────┐
│ Application code (frontend)        Application code (backend) │
├───────────────────────────────────────────────────────────────┤
│ Client SDK                         Server SDK middleware      │
│  · handshake initiator              · handshake responder     │
│  · request sealing                  · request opening         │
│  · response opening                 · response sealing        │
│  · session renewal                  · session store, replay   │
├───────────────────────────────────────────────────────────────┤
│ DSSC/1 envelopes (AES-256-GCM, AAD-bound metadata)            │
├───────────────────────────────────────────────────────────────┤
│ HTTP                                                          │
├───────────────────────────────────────────────────────────────┤
│ TLS 1.3 (required)                                            │
└───────────────────────────────────────────────────────────────┘
```

DSSC/1 is independent of business logic. The server SDK sits in the HTTP
middleware chain **after** the application's authentication middleware (it
needs the authenticated subject) and **before** the route handlers (which see
only plaintext). The client SDK wraps `fetch` (or an Axios adapter) so that
frontend code issues ordinary requests.

## Components every SDK implements

| Component | Responsibility |
|-----------|----------------|
| **Codec** | Strict base64url, length-prefixed encoding, JSON validation. |
| **Crypto** | ECDH, ECDSA (P1363), HKDF, AES-256-GCM through vetted libraries only. |
| **Handshake** | Initiator (client) and responder (server) per section 8. |
| **Key schedule** | Master and traffic keys, epochs per sections 9–10. |
| **Envelope** | Seal and open with the validation order of section 16. |
| **Session store** (server) | Shared storage of session records, master wrapping, revocation. |
| **Replay cache** (server) | Atomic insert-if-absent with expiry. |
| **Client registry** (server) | Registered clients, origins, anonymous policy. |
| **Middleware / adapter** | Framework integration: Spring Boot, Laravel, Axum/Tower, `net/http`, `fetch`/Axios. |
| **Interop tool** | Command-line seal/open/handshake used by the conformance matrix. |

## Server-side request flow

1. Application authentication runs and establishes the subject.
2. DSSC middleware:
   * handshake path → section 8.3, response, stop;
   * protected route without an envelope → `DSSC_SESSION_REQUIRED`;
   * protected route with an envelope → validate and open (section 16), replace
     the request body with the plaintext, attach the session context.
3. Route handler runs on plaintext.
4. DSSC middleware seals the response (status, content type and body) and
   returns the envelope wrapper.

## Deployment topologies

| Topology | Session store | Notes |
|----------|---------------|-------|
| Single process | In-memory | Development, small services. Sessions are lost on restart (clients re-handshake transparently). |
| Several processes / nodes | Shared (Redis, database) | Required for correct revocation and replay protection. Master secrets are wrapped. |
| PHP-FPM | Shared (Redis, database, Laravel cache) | PHP has no in-process state between requests. |
| Behind a path-rewriting proxy | Any | Configure the external path prefix (section 12.1). |

## What is intentionally out of the architecture

* User authentication and authorization (provided by the application).
* Transport security (TLS).
* Protection of HTTP headers, URLs and query strings.
* Client attestation or anti-automation.

See [docs/design-decisions.md](docs/design-decisions.md) for the reasoning
behind each architectural choice and [docs/diagrams.md](docs/diagrams.md) for
sequence and data-flow diagrams.
