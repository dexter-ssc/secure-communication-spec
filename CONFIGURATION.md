# Configuration

Protocol parameters that every SDK exposes, with defaults and permitted bounds
(`spec/PROTOCOL.md` section 19). SDKs reject values outside the bounds at
start-up.

## Server parameters

| Parameter | Default | Bounds | Description |
|-----------|---------|--------|-------------|
| `server_id` | — (required) | 1–255 printable ASCII | Deployment identity bound into every handshake and envelope. Use the API origin, e.g. `https://api.example.com`. Clients must use the same value. |
| `base_path` | `/dssc/v1` | path | Where the handshake and close endpoints are mounted. |
| `session_ttl` | 900 s | 60 – 86400 s | Session lifetime. Shorter is safer; clients renew transparently. |
| `rotation_interval` | 300 s | 60 – 86400 s, ≤ `session_ttl` | Traffic-key epoch length. |
| `replay_window` | 60 s | 5 – 300 s | Allowed timestamp difference; replay cache retention is twice this value. |
| `max_plaintext` | 1 MiB | 1 KiB – 16 MiB | Largest body per message, both directions. |
| `max_messages_per_session` | 1,000,000 | ≤ 2^24 | Messages per session before the client must renew. |
| `handshake_rate_limit` | 30 / minute per subject, 120 / minute per client address | > 0 | Section 8.3 steps 1 and 11. |
| `signing_key` | — (required) | PKCS#8 P-256 private key | Loaded from a secret manager, KMS, HSM or protected file. Never from source code. |
| `signing_key_id` | — (required) | identifier | Published to clients together with the public key. |
| `store_wrapping_key` | — | 32 bytes | Required when the session store is outside the process. |
| `clients` | — (required) | registry | See below. |
| `external_path_prefix` | empty | path | Prefix removed by a reverse proxy before the request reaches the server. |
| `protected_routes` | — | patterns | Routes that require DSSC/1. |

### Client registry entry

```yaml
clients:
  - client_id: web-client-01
    type: browser            # browser | service
    allowed_origins:
      - https://app.example.com
    allow_unauthenticated: false
    enabled: true
    session_ttl: 900         # optional override
```

## Client parameters

| Parameter | Default | Description |
|-----------|---------|-------------|
| `base_url` | — (required) | API origin, e.g. `https://api.example.com`. |
| `client_id` | — (required) | Registered client identifier. |
| `server_id` | origin of `base_url` | Must equal the server's `server_id`. |
| `expected_subject` | none | When set, the handshake fails with `DSSC_SUBJECT_MISMATCH` unless the session is bound to this user ID. |
| `server_keys` | — (required) | Map of `signing_key_id` → base64url uncompressed P-256 public key. |
| `base_path` | `/dssc/v1` | Must match the server. |
| `replay_window` | 60 s | Response freshness window. |
| `max_plaintext` | 1 MiB | Must not exceed the server's value. |
| `renew_before` | `rotation_interval` | Start a new handshake this long before expiry. |

## Generating keys

Server signing key and the public key to pin in clients:

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out signing-key.pem
openssl pkey -in signing-key.pem -pubout -outform DER | tail -c 65 | basenc --base64url | tr -d '=\n'
```

The second command prints the 65-byte uncompressed public point in base64url
(the last 65 bytes of the DER `SubjectPublicKeyInfo`), which is the format
used in client configuration.

Store-wrapping key:

```bash
openssl rand -base64 32
```

Keep both keys out of source control, container images and client bundles.
