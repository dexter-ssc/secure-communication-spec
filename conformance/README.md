# Cross-language conformance

Static vectors prove that each SDK computes the same bytes as the reference.
The conformance matrix additionally proves that SDKs interoperate with
**random** nonces, keys and IDs, in both directions.

## Interop tool contract

Each SDK will include a command-line program `dssc-interop` (built from its
repository, not published as a package) that reads one JSON request from
standard input and writes one JSON response to standard output.

| Operation | Input | Output |
|-----------|-------|--------|
| `seal` | `master` (hex), session parameters, `direction`, `method`, `target`, `status`, `content_type`, `plaintext` (hex), `now` | HTTP body (or header value) with a freshly sealed envelope using random nonce and request ID |
| `open` | `master`, session parameters, receiver context as in `receive.json`, `input` | `{ok, plaintext, content_type}` or `{ok:false, error}` |
| `handshake-respond` | registry, signing key, handshake request body, origin, subject, `now` | `{response, master}` using random ephemeral key, nonce and session ID |
| `handshake-complete` | client state from `handshake-init`, pinned keys, response body | `{master}` or `{error}` |
| `handshake-init` | `client_id` | `{request, state}` where `state` holds the ephemeral private key and nonce for the test only |

## Matrix

For every ordered pair (A, B) of SDKs:

1. A `handshake-init` → B `handshake-respond` → A `handshake-complete`; both
   masters must be equal.
2. A `seal` (c2s) → B `open` as server; A `seal` (s2c) → B `open` as client.
3. Tampering checks: flip one byte of the produced ciphertext, nonce and tag;
   B must return `DSSC_DECRYPTION_FAILED` (or `DSSC_MALFORMED_REQUEST` for a
   nonce of wrong length).
4. Replay check: B opens the same request twice; the second attempt returns
   `DSSC_REPLAY_DETECTED`.

## Status

The runner (`run_matrix.py`) and the Docker images for each SDK are added
together with the SDKs. Until then, the matrix requirement is defined here and
the static vectors are enforced by the `vectors` workflow.
