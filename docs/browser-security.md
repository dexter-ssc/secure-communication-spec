# Browser security considerations

The JavaScript SDK runs inside an environment that the end user controls. This
page states plainly what DSSC/1 can and cannot do there, and what an
application must do in addition.

## What DSSC/1 provides in the browser

* Payloads are protected from TLS-terminating intermediaries, logging proxies
  and CDNs between the browser and the application server.
* The server's identity is verified against pinned keys, independent of the
  certificate chain of whatever component terminates TLS.
* Responses are bound to the requests they answer, and requests cannot be
  replayed.
* Session keys are created with Web Crypto as **non-extractable** `CryptoKey`
  objects and kept in memory only. Script cannot export them to use them
  elsewhere.

## What DSSC/1 does not provide

* **It does not hide data from the user.** Anyone who controls the browser —
  the user, a browser extension with page access, a debugger, a modified
  browser — can read decrypted data and can make requests through the SDK.
  This is inherent: data the application displays must be decrypted in the
  browser.
* **It does not protect against XSS.** Script injected into the application's
  origin runs with the same privileges as the application. It cannot export
  non-extractable keys, but it can call the SDK, read decrypted responses and
  send authenticated requests for as long as the page is open.
* **It does not authenticate the application code.** The `client_id` and the
  pinned server keys are part of the public JavaScript bundle. Any program can
  claim any `client_id`; the server relies on the user's authentication
  (section 7 of the specification).
* **It does not prevent automation.** A legitimate user can script their own
  access. DSSC/1 is not an anti-bot or DRM mechanism.

## Required complementary controls

| Control | Purpose |
|---------|---------|
| Strict Content Security Policy (`script-src` with nonces or hashes, no `unsafe-inline`, no `unsafe-eval`) | Reduce XSS. |
| Trusted Types (`require-trusted-types-for 'script'`) | Prevent DOM XSS sinks. |
| Subresource Integrity for third-party scripts, or self-hosting | Prevent script substitution. |
| Dependency review and lock files | Reduce supply-chain risk in the bundle. |
| `HttpOnly`, `Secure`, `SameSite=Lax` or `Strict` cookies | Keep application credentials out of script and reduce CSRF. |
| HSTS | Prevent TLS stripping. |
| Short session TTL, revocation on logout | Limit the window of misuse. |
| Never store keys or decrypted data in `localStorage`, `sessionStorage`, IndexedDB or service-worker caches | Prevent persistence of secrets. |
| `Cache-Control: no-store` on protected responses (set by the server SDKs) | Prevent decrypted data being cached by the browser. |

## CORS and origin checks

CORS is a mechanism by which a server **relaxes** the browser's same-origin
policy; it is not an access-control mechanism. Non-browser clients ignore it.
The server SDKs therefore:

1. check the `Origin` header against the client registration in their own code
   (not only through CORS headers);
2. send `Access-Control-Allow-Origin` only for registered origins and always
   add `Vary: Origin`;
3. still require application authentication for the handshake.

## Same-origin deployment

When the application and API share an origin, CORS is not involved. Browsers
still send `Origin` on `POST` requests, so the handshake origin check works
unchanged.
