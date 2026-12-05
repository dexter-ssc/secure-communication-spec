# Integration guide

How to add DSSC/1 to an existing application. Framework-specific steps are in
each SDK's `INTEGRATION.md`.

## Checklist

1. **TLS everywhere.** HTTPS for every request, HSTS on the API and frontend
   origins.
2. **Create the signing key** and store it in your secret manager
   ([CONFIGURATION.md](CONFIGURATION.md#generating-keys)). Record its
   `signing_key_id` and public key.
3. **Register clients** with exact origins. Use `type: service` for
   server-to-server clients.
4. **Choose a session store.** In-memory for a single process; Redis or a
   database for anything else. Generate a store-wrapping key for external
   stores.
5. **Order the middleware:** application authentication → DSSC middleware →
   route handlers.
6. **Select protected routes.** Start with the routes that return sensitive
   data. The handshake endpoint must not be protected by DSSC itself but must
   be behind application authentication.
7. **Configure CORS** for registered origins only, with `Vary: Origin`, and
   allow the `DSSC-Envelope` request header.
8. **Path rewriting.** If a proxy strips a prefix (for example `/api`), set
   `external_path_prefix`.
9. **Disable automatic retries** of non-idempotent requests in proxies and API
   gateways in front of protected routes (they would be rejected as replays).
10. **Frontend:** install the JavaScript SDK, configure `baseURL`, `clientId`
    and `serverKeys`, call `initialize()` after login, and call `close()` on
    logout.
11. **Logout and password change:** revoke the user's sessions on the server.
12. **Monitoring:** alert on rising rates of `DSSC_DECRYPTION_FAILED`,
    `DSSC_SIGNATURE_INVALID` (reported by clients) and
    `DSSC_REPLAY_DETECTED`.
13. **Key rotation:** schedule signing-key rotation (90 days) — pin the next
    key in clients before activating it.

## Rolling out to an existing API

1. Deploy the server SDK with no protected routes; deploy the handshake
   endpoint.
2. Ship the client SDK; it performs handshakes but routes are still plain.
3. Enable protection route by route. Clients using the SDK handle both
   encrypted and protocol-error responses; plain responses to protected
   requests are rejected by design.

## Things DSSC/1 does not change

* Your authorization logic. Handlers still check permissions.
* Response headers, cookies, URLs and query strings remain unencrypted.
* File uploads above `max_plaintext` need a different mechanism (for example
  pre-signed storage URLs).
