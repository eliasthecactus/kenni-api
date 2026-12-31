# Security model

KENNI's backend is a **blind relay** plus a small business directory. It is designed
so that compromising the server does not compromise anyone's identity or let anyone be
impersonated to their contacts.

## What the server can and cannot do

- **Cannot** read names, photos, contacts, or message content — profile data
  never reaches it, verification payloads are opaque signed envelopes, and family
  alerts are encrypted on the phone with the pairwise key.
- **Cannot** forge a verification: every request/response is signed on-device
  with an Ed25519 key, and verified on the recipient's device against the public
  key exchanged out-of-band (QR/link). The server holds no signing keys. Live
  Activity updates only say "answered"; the verdict is decided in the app.
- **Cannot** introduce a contact: identities are exchanged directly between
  users. The server only relays.
- **Stores** only what routing needs: public key ↔ APNs token registrations,
  short-lived envelopes (verification requests: 90 s, family alerts: 24 h), an
  optional client-side-encrypted backup blob it cannot read, the blocks a key
  asked for, and the digests of the contact tokens a phone accepts (below).
  `DELETE /v1/me` removes all of it.
- **Business directory:** the server *is* the trust anchor for "this is an approved
  business". A compromised server or super-admin account could approve a fake
  business, which is why the admin sign-in needs a second factor and every
  action is audited.

## Request authentication

Every authenticated endpoint requires a signature over

    kenni/v2/{context}\n{host}\n{METHOD}\n{path}\n{timestamp}\n{nonce}\n{body}

(`context` = `api` or `business-device`) with the caller's Ed25519 key. The server
checks a ±300 s timestamp window and accepts each `(key, nonce)` once (database
replay cache), so captured requests can't be replayed — here or, because the host
is signed, against another instance. App versions ≤ 1.0.2 sign the older v1 format
without host and nonce; those are replay-cached by signature, counted in
`kenni_legacy_signatures_total`, and can be switched off with
`ACCEPT_LEGACY_SIGNATURES=false`.

Key ids are accepted in one spelling only (unpadded base64url), so a key can't get
around a block or the replay cache by writing itself differently.

## Contact tokens

Two contacts share a secret the relay never sees. Both phones derive from it a token
for "messages to Bob" (HKDF over the pairwise secret and Bob's key). Bob's phone
registers the SHA-256 of each token it expects; Alice sends hers along with a request.

- With a valid token, a request has its own rate limit that strangers can't use up.
- Without one, it shares a small limit. Once every phone of the recipient asked for
  `contactsOnly`, it gets the same 404 as an unknown recipient.
- **What the server learns:** roughly how many contacts someone has. The app pads the
  list with random-looking entries to the next power of two (at least 16) and sorts it.
  These stand-ins are derived from the user's own key and stay the same, so comparing
  two lists doesn't reveal which entries are real. The server can't tell who the contacts are, and because tokens differ per direction it
  can't match two people's lists. Who asks whom is visible while a request is relayed,
  as before.
- Phones on app versions < 2.0 send no list, which keeps their owner reachable without
  tokens.

## Anti-abuse

- Rate limits per network (`RATE_LIMIT`; an IPv4 address or an IPv6 /64), per signing
  key and per sender→recipient pair. Senders without a contact token share a limit per
  recipient, of which one sender and one network only get a part. Contacts, family
  alerts and outbound verifications have their own.
- Client IPs come from `X-Forwarded-For` only via trusted proxies (`TRUST_PROXY`).
- Wrong business PINs draw from a global budget (`PIN_FAILURE_BUDGET`), on top of the
  per-network limits, so guessing can't be spread across many addresses. One network
  can only use a small part of it, so it can't stop everybody else's checks.
- Recipients can block a key; blocked senders get the same 404 as an unknown key.
- Request-body cap (2 MB), per-endpoint payload limits, strict input validation.
- APNs tokens reported dead by Apple are removed.
- Conservative security headers on every response; the admin portal has a strict CSP,
  per-session CSRF tokens and HTTP-only cookies.

## Residual risks

- **Recipient enumeration:** `POST /v1/verify/requests` returns 404 for an
  unregistered, blocking or contacts-only target, so a 201 reveals that a key is
  registered. Keys are exchanged privately, so exposure is limited.
- **Lockout from many networks:** until a recipient is contacts-only, someone with many
  networks can use up the shared limit for senders without a token. Contacts with a
  token are not affected.
- **Business PIN relay:** a scammer who gets a real PIN from a business during a
  parallel call can pass it on within 90 s. The customer sees the representative's
  name and the app asks them to only trust PINs from a call *they* placed;
  outbound verifications (business → customer's KENNI ID) avoid the problem for
  calls the business makes.
- **In-memory rate limiter** is per instance (see README).

## Deployment notes

- Never commit the APNs `.p8`; provide it via `APNS_KEY_P8` (or a mounted file
  referenced by `APNS_KEY_PATH`). Both are gitignored.
- Keep `BUSINESS_TOKEN_SECRET` stable and secret: rotating it invalidates
  enrollment links, PINs and stored SSO client secrets.
- Optionally set `ADMIN_TOTP_SECRET` for a second factor; without it the sign-in needs
  only `ADMIN_PSK` and the API logs a warning at startup.
- Run behind TLS (Coolify/Traefik terminate it at `kenniapi.benavo.ch`).

## Reporting

Found something? Email **kenni@benavo.ch**. Please don't open a public issue for
security reports.
