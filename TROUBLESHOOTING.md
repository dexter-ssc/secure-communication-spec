# Troubleshooting

## Every protected request fails with `DSSC_DECRYPTION_FAILED`

The client and server compute different AAD. Usual causes:

* **Path rewriting.** A proxy strips or adds a path prefix. Set
  `external_path_prefix` on the server so it reconstructs the target the client
  sent.
* **URL normalization.** A proxy decodes `%2F`, removes duplicate slashes or
  reorders query parameters. The target is used byte for byte; disable
  normalization for protected routes.
* **Method override.** A proxy or framework rewrites `POST` with
  `X-HTTP-Method-Override`. The original method must be used.
* **Different master secret.** The request reached a node that does not share
  the session store (it would normally report `DSSC_SESSION_INVALID`).

## `DSSC_SESSION_INVALID` right after a successful handshake

Nodes do not share the session store, or the store's wrapping key differs
between nodes. Configure a shared store and identical wrapping keys.

## Intermittent `DSSC_INVALID_KEY_ID` or `DSSC_STALE_REQUEST`

Server clocks differ. Synchronize all nodes with NTP. Clients use the server's
clock offset, so client clock errors do not cause this.

## `DSSC_REPLAY_DETECTED` on legitimate traffic

Something retries requests automatically: a load balancer, an API gateway or a
service mesh retry policy. Disable retries for protected routes; the client SDK
already retries correctly with a new request ID.

## `DSSC_ORIGIN_NOT_ALLOWED`

The origin must match exactly: scheme, host and port. `https://app.example.com`
and `https://app.example.com:443` are the same origin as serialized by
browsers (default ports are omitted); `http://` and `https://` are different.

## `DSSC_PROTOCOL_ERROR` on the client

The client received something that is not a DSSC/1 message — typically an HTML
error page from a proxy, a `502` from a load balancer, or an unencrypted
response because the route is not configured as protected. Inspect the raw
response in the browser's network panel.

## `DSSC_SIGNATURE_INVALID` on every handshake

Most often the client's `server_id` differs from the server's (for example
`https://api.example.com` vs `https://api.example.com/`). Both must be
byte-identical. Otherwise the client pins a public key that does not match the
server's signing key.

## A `POST` failed with `DSSC_SESSION_EXPIRED` and was not retried

By design (section 17.3): protocol errors are unauthenticated, so the SDK never
re-sends non-idempotent requests on its own. Retry in application code, with an
idempotency key in the request body if the operation must not run twice.

## `DSSC_UNKNOWN_SIGNING_KEY`

The server signs with a key that the client build does not pin. Deploy client
builds with the new public key before switching the server.

## Checking an implementation

Run the shared vectors in the SDK's test suite. A single failing vector usually
points to one of: lenient base64url decoding, `LP()` lengths counted in
characters instead of bytes, little-endian integers, DER instead of P1363
signatures, or HKDF with a `null` salt implemented incorrectly.
