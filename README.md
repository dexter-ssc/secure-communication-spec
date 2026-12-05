# Dexter Secure Communication — Protocol Specification

Specification, shared test vectors and conformance tooling for **DSSC/1**, the
payload-encryption protocol used by the `dexter-ssc` SDKs.

DSSC/1 adds an end-to-end encryption layer for HTTP request and response
bodies between a registered client (typically a browser application) and an
application server, inside TLS. It is designed so that TLS-terminating
components (CDNs, WAFs, API gateways, logging proxies) see only ciphertext,
and so that every encrypted session is tied to the application's
authenticated user and to a server key that clients pin. It does not, on its
own, stop an *active* intermediary from reusing the user's credential to open
its own session; see [threat T25](docs/threat-model.md).

> **Status:** draft specification under review, release line `0.x`. The
> protocol has **not** been audited by an independent third party. Wire formats
> may still change before `1.0.0`.

## At a glance

| Property | DSSC/1 |
|----------|--------|
| Key agreement | Ephemeral–ephemeral ECDH over P-256 (forward secrecy) |
| Server authentication | ECDSA P-256 signature over the handshake transcript, pinned public keys |
| Client authentication | The application's own authentication (cookie, bearer token, mTLS), bound to the session |
| Key derivation | HKDF-SHA-256, separate keys per direction and per time epoch |
| Payload encryption | AES-256-GCM, random 96-bit nonces, authenticated metadata (AAD) |
| Replay protection | Request IDs, timestamps and a shared replay cache; responses bound to their request |
| Negotiation | None — one suite per protocol version |

## Repository layout

| Path | Contents |
|------|----------|
| [`spec/PROTOCOL.md`](spec/PROTOCOL.md) | Normative specification. |
| [`spec/openapi.yaml`](spec/openapi.yaml) | OpenAPI 3.1 description of the protocol endpoints and message shapes. |
| [`test-vectors/v1/`](test-vectors/v1/) | Shared test vectors every SDK must pass. |
| [`tools/reference/`](tools/reference/) | Python reference implementation used to generate the vectors (test tool only). |
| [`tools/verify-node/`](tools/verify-node/) | Independent Web Crypto implementation that checks the vectors. |
| [`conformance/`](conformance/) | Cross-language interoperability matrix. |
| [`docs/`](docs/) | Architecture, threat model, diagrams, lifecycles, FAQ. |

## SDKs

The SDKs are developed after this specification is accepted. Planned:

| Repository | Language | Planned role | Status |
|------------|----------|--------------|--------|
| `dexter-ssc/secure-communication-java` | Java 21+ | Server (Spring Boot starter), client | Planned |
| `dexter-ssc/secure-communication-php` | PHP 8.3+ | Server (Laravel middleware), client | Planned |
| `dexter-ssc/secure-communication-rust` | Rust (stable) | Server (Tower/Axum layer), client | Planned |
| `dexter-ssc/secure-communication-go` | Go 1.24+ | Server (`net/http` middleware), client | Planned |
| `dexter-ssc/secure-communication-js` | TypeScript | Browser and Node.js client | Planned |

## Documentation

* [Installation](INSTALLATION.md) — using the vectors and tools
* [Quick start](QUICKSTART.md) — the protocol in five minutes
* [Architecture](ARCHITECTURE.md)
* [Configuration](CONFIGURATION.md) — protocol parameters and their bounds
* [API reference](API_REFERENCE.md) — HTTP endpoints and message formats
* [Integration](INTEGRATION.md) — deploying DSSC/1 in an application
* [Security](SECURITY.md) — reporting vulnerabilities, security properties
* [Troubleshooting](TROUBLESHOOTING.md)
* [Design decisions](docs/design-decisions.md)
* [Threat model](docs/threat-model.md)
* [Browser security and XSS](docs/browser-security.md)
* [Sequence and data-flow diagrams](docs/diagrams.md)
* [Key and session lifecycles](docs/lifecycles.md)
* [Error codes](docs/error-codes.md)
* [Compatibility](docs/compatibility.md)
* [Wire examples](docs/examples.md)
* [FAQ](docs/faq.md)

## Checking the test vectors

```bash
python3 -m pip install -r tools/requirements.txt
python3 tools/generate_vectors.py --check
node tools/verify-node/verify.mjs
```

The first command regenerates the vectors in memory and fails if the committed
files differ. The second checks every vector with an independent Web Crypto
implementation (Node.js 20 or newer).

## Contributing

Protocol changes start as an issue using the *Protocol change* template. See
[CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
