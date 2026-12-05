# API reference

HTTP-level reference for DSSC/1. Each SDK's own `API_REFERENCE.md` documents
its programming interface. Machine-readable form:
[`spec/openapi.yaml`](spec/openapi.yaml).

## Endpoints

### `POST {base}/handshake`

| | |
|---|---|
| Authentication | The application's own (cookie, bearer token, mTLS). |
| Request body | `application/json`, at most 8 KiB. |
| Success | `200`, `application/json`, `Cache-Control: no-store`. |
| Errors | Section 20 protocol errors. |

Request fields:

| Field | Type | Description |
|-------|------|-------------|
| `version` | integer | `1` |
| `suite` | string | `P256-HKDF-SHA256-A256GCM` |
| `client_id` | string | Registered client identifier. |
| `client_public_key` | base64url (65 bytes) | Ephemeral uncompressed P-256 point. |
| `client_nonce` | base64url (32 bytes) | Random. |

Response `data` fields:

| Field | Type | Description |
|-------|------|-------------|
| `version`, `suite` | | Echo of the request. |
| `session_id` | string (24 chars) | Session identifier. |
| `server_public_key` | base64url (65 bytes) | Ephemeral uncompressed P-256 point. |
| `server_nonce` | base64url (32 bytes) | Random. |
| `issued_at`, `expires_at` | integer | Unix seconds, server clock. |
| `rotation_interval` | integer | Seconds per key epoch. |
| `signing_key_id` | string | Which pinned key verifies `signature`. |
| `signature` | base64url (64 bytes) | ECDSA P-256 / SHA-256 over the transcript, `r ‖ s`. |

### `POST {base}/session/close`

Protected request in header form with an empty body. Revokes the session. The
encrypted response plaintext is `{"closed":true}`.

## Protected application routes

### Request with a body

```
Content-Type: application/vnd.dssc.envelope+json
<envelope JSON>
```

### Request without a body

```
DSSC-Envelope: <base64url of envelope JSON>
```

### Response

```
<application status>
Content-Type: application/vnd.dssc.envelope+json
Cache-Control: no-store

{"success": true, "data": <envelope JSON>}
```

### Envelope fields

| Field | Type | Description |
|-------|------|-------------|
| `encrypted` | boolean | Always `true`. |
| `version` | integer | `1` |
| `algorithm` | string | `A256GCM` |
| `session_id` | string | Session identifier. |
| `key_id` | integer | Key epoch. |
| `request_id` | string (22 chars) | Request identifier; responses echo the request's value. |
| `timestamp` | integer | Sender time in server clock, Unix seconds. |
| `content_type` | string | Media type of the plaintext. |
| `nonce` | base64url (12 bytes) | Random per message. |
| `ciphertext` | base64url | AES-256-GCM ciphertext followed by the 16-byte tag. |

## Headers

| Header | Direction | Description |
|--------|-----------|-------------|
| `DSSC-Envelope` | Request | Header-form envelope, at most 2048 bytes. |
| `Origin` | Request | Checked against the client registration for browser clients. |
| `Content-Type: application/vnd.dssc.envelope+json` | Both | Body is an envelope (request) or envelope wrapper (response). |
| `Cache-Control: no-store` | Response | Set on handshake, envelope and error responses. |
| `Vary: Origin` | Response | Set whenever CORS headers depend on the origin. |

## Error object

```json
{ "success": false, "error": { "code": "DSSC_…", "message": "…" } }
```

Codes and HTTP statuses: [docs/error-codes.md](docs/error-codes.md).
