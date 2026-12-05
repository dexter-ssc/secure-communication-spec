# Changelog

All notable changes to this specification are documented here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the
repository uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- DSSC/1 draft specification (`spec/PROTOCOL.md`): P-256 ECDH handshake signed
  with a pinned server key, HKDF-SHA-256 key schedule with per-direction and
  per-epoch traffic keys, AES-256-GCM envelopes with authenticated metadata,
  replay protection, session expiry and revocation, error codes and versioning
  rules.
- OpenAPI 3.1 description of the protocol endpoints (`spec/openapi.yaml`).
- Shared test vectors (`test-vectors/v1/`): primitive known-answer tests
  (RFC 5869, GCM specification), handshake, server and client handshake
  processing, envelope sealing, and receiver validation including negative
  cases.
- Python reference implementation and vector generator; independent Web Crypto
  verifier.
- Design decisions, threat model, browser security notes, diagrams,
  lifecycles, compatibility rules, error-code guide, wire examples and FAQ.
- `server_id` bound into the transcript and every AAD; signed `subject_hash`
  in the handshake response; `DSSC_SUBJECT_MISMATCH` and
  `DSSC_RESPONSE_STALE` client codes.
- Automatic retries limited to idempotent methods and server-sent retryable
  codes; protocol errors are accepted only with the HTTP status of section 20.
- HTTP binding rules: request form selection, header-form requests with empty
  bodies, method-override rejection, empty-query targets, header-form
  responses for `HEAD`, `204`, `205` and `304`, redirects.
- Session record integrity in external stores; replay cache scope; client
  per-key seal counting.
- Version checked before the remaining structure; integers accepted by IEEE
  754 value; last-occurrence rule for duplicate members; compact
  serialization.
- `http.json` vectors.
