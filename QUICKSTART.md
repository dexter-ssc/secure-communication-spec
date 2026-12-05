# Quick start

This page explains DSSC/1 in five minutes. The normative text is
[`spec/PROTOCOL.md`](spec/PROTOCOL.md); real messages are in
[`docs/examples.md`](docs/examples.md).

## 1. The server publishes a signing key

The operator creates a P-256 signing key, keeps the private key in a secret
manager and ships the public key inside client builds (see
[CONFIGURATION.md](CONFIGURATION.md#generating-keys)).

## 2. The logged-in client performs a handshake

```
POST /dssc/v1/handshake            (with the user's normal cookie or bearer token)
{ version, suite, client_id, client_public_key, client_nonce }
```

The server checks the client registration, the `Origin`, and the logged-in
user; creates a session; and returns its own ephemeral public key and nonce,
signed with the signing key. Both sides compute the same `master` secret with
ECDH and HKDF. Nothing secret crosses the network.

## 3. Requests and responses carry envelopes

```
POST /api/v1/transfers
Content-Type: application/vnd.dssc.envelope+json

{ "encrypted": true, "version": 1, "algorithm": "A256GCM",
  "session_id": "...", "key_id": 0, "request_id": "...", "timestamp": ...,
  "content_type": "application/json", "nonce": "...", "ciphertext": "..." }
```

Requests without a body put the envelope in the `DSSC-Envelope` header. The
response wraps an envelope in `{ "success": true, "data": { ... } }`. The
method, path, status code and metadata are authenticated, so they cannot be
changed in transit.

## 4. The SDKs do all of this for you

Frontend:

```ts
const client = new SecureClient({
  baseURL: "https://api.example.com",
  clientId: "web-client-01",
  // signing_key_id -> base64url public key, see CONFIGURATION.md
  serverKeys: { "srv-2026-12": "<base64url uncompressed P-256 public key>" },
});
await client.initialize();
const response = await client.get("/api/v1/accounts");
```

Backend: register the middleware after your authentication middleware and
list the protected routes. Handlers receive and return plaintext. See the
README of each SDK for complete, runnable examples.

## 5. Check an implementation against the vectors

```bash
python3 -m pip install -r tools/requirements.txt
python3 tools/generate_vectors.py --check
node tools/verify-node/verify.mjs
```
