# Protocol and cross-language compatibility

## Version scheme

There are two independent version numbers:

| Version | Example | Meaning |
|---------|---------|---------|
| **Protocol version** | `1` | Wire format and cryptography. Appears in every message. Changes only when bytes on the wire or computations change. |
| **Specification release** | `0.1.0` | Version of this repository (Semantic Versioning). Patch releases clarify text or add test vectors; minor releases add optional features that do not change version-1 bytes; a new protocol version is published as a new major section and a new vector directory (`test-vectors/v2/`). |

Each SDK release states the protocol versions it implements and the
specification release it was tested against.

## Compatibility rules

* All SDKs implementing protocol version 1 interoperate, regardless of their
  own version numbers.
* A server MAY enable several protocol versions during a migration. Clients
  never fall back automatically.
* Test vectors for a protocol version are append-only: existing cases are never
  changed, only new cases are added. A change to an existing expected value is
  a specification bug and is handled as a security-relevant issue.

## Cross-language requirements

Every SDK, in every language, MUST:

| Area | Requirement |
|------|-------------|
| Base64url | Strict canonical decoding (no padding, no whitespace, no unused bits). Most standard decoders are lenient; SDKs re-encode and compare. |
| JSON integers | Reject booleans, strings and non-integral numbers. In PHP, `json_decode` returns `float` for `1.5` and `int` for `1`; in JavaScript use `Number.isInteger`. |
| JSON unknown fields | Reject. Go: `DisallowUnknownFields`; Java/Jackson: `FAIL_ON_UNKNOWN_PROPERTIES`; Rust/serde: `deny_unknown_fields`. |
| Text encoding | UTF-8 everywhere. `LP()` lengths count bytes, not characters. |
| ECDSA signatures | 64-byte `r ‖ s`. Java: `SHA256withECDSAinP1363Format`; PHP OpenSSL returns DER and must be converted; Go: `ecdsa.Sign` returns `r, s` as big integers that must be left-padded to 32 bytes each. |
| EC public keys | 65-byte uncompressed points, validated on the curve. |
| HKDF with empty salt | Treated as 32 zero bytes (RFC 5869). Web Crypto accepts an empty `salt`; Java implementations must substitute zeros explicitly. |
| Request target | Raw path and query as sent, no decoding (`%D8%B9` stays `%D8%B9`). |
| Integer encoding in AAD | Big-endian, fixed width. |

## Interoperability matrix

The `conformance/` directory runs every SDK's interoperability tool against
every other: each SDK seals envelopes with random nonces, and every other SDK
opens them; handshakes are performed in both roles. The matrix is the
acceptance criterion for an SDK release.

| Producer ↓ / Consumer → | Java | PHP | Rust | Go | JavaScript |
|-------------------------|------|-----|------|----|------------|
| Java | — | required | required | required | required |
| PHP | required | — | required | required | required |
| Rust | required | required | — | required | required |
| Go | required | required | required | — | required |
| JavaScript | required | required | required | required | — |

The current status of each cell is published in the conformance workflow
results; this table states the requirement, not the result.
