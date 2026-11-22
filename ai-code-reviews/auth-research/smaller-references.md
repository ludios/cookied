# Smaller references: Lucia's SvelteKit example, The Copenhagen Book, phx.gen.auth, postkit, and the TypeScript WebAuthn/TOTP libraries

Read on 2026-11-22 by Claude Fable 5.2, for the survey in [README.md](README.md). Each section
names its clone under `~/cloned/` and the commit that was read; paths are relative to that clone.

## Lucia: `example-sveltekit-email-password-webauthn`

Clone `example-sveltekit-email-password-webauthn`, commit `c3811a6` (2024-10-08), archived
upstream. https://github.com/lucia-auth/example-sveltekit-email-password-webauthn

By the author of Lucia, Oslo and The Copenhagen Book. It is the only reference that shares
cookied's approach (SvelteKit form actions, plain SQL, no ORM), although on SQLite
(`better-sqlite3`, synchronous queries) instead of PostgreSQL, and it is small: about 1,000 lines in
`src/lib/server/` and about 25 route files. It is a teaching example, not a hardened product.

Schema (`setup.sql`), which is the most useful part:

- `session(id = hex(sha256(token)), user_id, expires_at, two_factor_verified)`. The cookie holds
  the 160-bit token; the row is keyed by its hash (`src/lib/server/session.ts:8-9`, `:93-108`).
- **`passkey_credential` and `security_key_credential` are two separate tables** with the same
  columns (`id` = credential id, `user_id`, `name`, `algorithm`, `public_key`). The ceremony
  options differ accordingly: passkeys register with `residentKey: "required"`,
  `userVerification: "required"`
  (`src/routes/2fa/passkey/register/+page.svelte:42-46`); security keys with
  `residentKey: "discouraged"`, `userVerification: "discouraged"`,
  `authenticatorAttachment: "cross-platform"`
  (`src/routes/2fa/security-key/register/+page.svelte:42-47`).
- `totp_credential(user_id UNIQUE, key)`, with the key encrypted by AES-128-GCM under one
  environment key (`src/lib/server/encryption.ts`).
- `user.recovery_code`: **one** recovery code per user, stored encrypted (not hashed), which when
  used is replaced by a new code (a conditional update), deletes every second factor, and marks
  all sessions as not two-factor-verified
  (`src/lib/server/2fa.ts:10-49`).
- `password_reset_session(id = hash of a cookie token, user_id, email, code, expires_at,
  email_verified, two_factor_verified)`: 10-minute lifetime
  (`src/lib/server/password-reset.ts:9-28`).

Flow design worth noting:

- **Login creates a real session at once, with `two_factor_verified = 0`**
  (`src/routes/login/+page.server.ts`, the end of `action`), and each second-factor route flips
  the flag (`setSessionAs2FAVerified`). A passkey login creates the session with the flag already
  set (`src/routes/login/passkey/+server.ts`, end of `POST`): a passkey with user verification
  counts as both factors.
- **Password reset is its own small state machine in a row**, not a link token: request by email
  -> a `password_reset_session` cookie plus an emailed short code -> `email_verified` -> if the
  user has a second factor, `two_factor_verified` through TOTP, passkey, security key or the
  recovery code (`src/routes/reset-password/2fa/*`) -> new password. Only then: delete all of the
  user's reset sessions and all of their sessions, and create a fresh session that carries the
  reset session's `two_factor_verified` (`src/routes/reset-password/+page.server.ts:45-77`).
  So a reset never bypasses the second factor, and the reset is bound to the browser that asked
  for it.
- Password change in settings: a session that has passed the second factor (if one is
  enrolled), the current password, HaveIBeenPwned check, delete all sessions, create a new one (`src/routes/settings/+page.server.ts:105-129`).
- Rate limiting primitives in 146 lines (`src/lib/server/rate-limit.ts`): a refilling token
  bucket, an expiring token bucket, and a `Throttler` with a per-user escalating delay
  (`[0, 1, 2, 4, 8, 16, 30, 60, 180, 300]` seconds) that is reset on success. All in memory.

Weaknesses (do not copy):

- Every action must itself remember `if (user.registered2FA && !session.twoFactorVerified)`
  (seven such checks in `src/routes/settings/+page.server.ts` alone). A forgotten check fails
  open. A half-authenticated session must not be an ordinary session with a flag that callers
  are trusted to test.
- WebAuthn challenges are an in-memory `Set` with no expiry and no binding to a session or user
  (`src/lib/server/webauthn.ts:4-17`).
- No signature-counter handling, no backup-eligible/backup-state flags, no transports stored.
- No TOTP replay protection; the login route tells "Account does not exist" apart from "Invalid
  password".
- `@oslojs/webauthn` parses, and offers a few helpers (comparing the relying-party id hash,
  assembling the signed message); the application calls each check itself (relying-party id
  hash, flags, type, challenge, origin, signature per algorithm). Those roughly 100 lines are
  repeated in eight route files.

## The Copenhagen Book

Clone `copenhagen`, commit `fb7eb3a` (2026-06-03). https://github.com/pilcrowonpaper/copenhagen

A short guideline (about 10,000 words), not code. The rules that bear on the planned features:

- Server-side tokens: at least 112 bits of entropy; store reset tokens as SHA-256; **a single-use
  token must be fetched and deleted atomically** (`pages/server-side-tokens.md`).
- Password reset (`pages/password-reset.md`): link valid about 1 hour (24 at most); a new request
  invalidates older tokens, or re-sends the one that is still valid; delete on use; **invalidate all sessions on reset**; a reset may mark
  the email as verified; `Referrer-Policy: strict-origin` on any URL that carries a token; **if
  the user has a second factor, demand it before accepting the new password**; strict limits on
  anything that sends email.
- MFA (`pages/mfa.md`): TOTP = SHA-1, 160-bit key, 6 digits, 30 s; encrypting the key at rest is
  optional and only helps against database-only leaks; throttle, for example a 15 to 60 minute
  block after 5 consecutive failures; recovery codes may be as short as 40 bits if throttled, and
  such short codes should be hashed with a password-hashing algorithm unless they can be stored
  securely.
- Sessions (`pages/sessions.md`): long-lived sessions plus **sudo mode** for security-critical
  actions are an accepted alternative to short sessions.

## Phoenix `phx.gen.auth`

Clone `phoenix`, commit `37d3421` (2026-11-20), directory `priv/templates/phx.gen.auth/`. About 800
lines of generated Elixir for the core (`schema_token.ex.eex`, `context_functions.ex.eex`,
`auth.ex.eex`, `migration.ex.eex`). No second factors and no WebAuthn; valuable for its token
design, which has been reviewed by many people.

- **One `users_tokens` table** for sessions and for emailed tokens: `token`, `context`
  (`"session"`, `"login"`, `"change:<old email>"`), `sent_to`, `authenticated_at`, `inserted_at`
  (`schema_token.ex.eex:17-25`).
- Emailed tokens: 32 random bytes; the email gets the token, the table gets its SHA-256. A login
  link is valid for 15 minutes and only while **`sent_to` still equals the user's current
  email**. An email-change token is valid for 7 days; its `context` is `"change:<the address
  that was current when it was requested>"`, which binds it to that address, and its `sent_to`
  is the proposed new address (`schema_token.ex.eex:68-122`).
- Current versions have **no password-reset flow at all**: a forgotten password is handled by an
  emailed login link ("magic link") followed by setting a new password in settings under sudo
  mode. That removes one whole flow.
- Sudo mode: the session token row carries `authenticated_at`, and `sudo_mode?/2` checks that it
  is younger than N minutes (`context_functions.ex.eex:78-89`; required by plug and LiveView hook
  in `auth.ex.eex:234-237`, `:273-276`).
- Changing the password deletes **all** of the user's tokens, sessions included, in the same
  transaction (`context_functions.ex.eex:278-283`).
- The session token is reissued when older than 7 days (`auth.ex.eex:27`, `:93-97`).

## postkit `authn`

Clone `postkit`, commit `4aec865` (2026-08-12), directory `authn/`.
https://github.com/varunchopra/postkit (13 stars; found by GitHub code search; unreviewed).

Auth state as PL/pgSQL functions over a few tables, which is cookied's style. Read only as a
shape check, not as a reference:

- `authn.tokens(token_hash, token_type IN ('password_reset','email_verify','magic_link'),
  expires_at, used_at)` and a `consume_token` function that is one
  `UPDATE ... SET used_at = now() WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()
  RETURNING user_id` (`authn/src/functions/030_tokens.sql:53-105`): atomic single use in one
  statement. (Abbreviated here: the real statement also matches the token type and namespace and
  requires an enabled user.)
- A single polymorphic `authn.credentials(credential_type IN ('totp','recovery_code','webauthn'),
  lookup_key, secret_data, sign_count, consumed_at, ...)` table
  (`authn/src/schema/001_tables.sql:106-134`). The polymorphism buys little and loses the
  per-type constraints; the per-type tables of Rodauth and of the Lucia example are clearer.
- It leaves all cryptography (TOTP check, WebAuthn verification, hashing) to the caller.

## TypeScript libraries for the cryptographic parts

- **`@simplewebauthn/server`** (clone `SimpleWebAuthn`, commit `01d1a64`, 2026-11-06, version
  14.1.0; same author as `py_webauthn`, which Warehouse uses). `verifyRegistrationResponse` and
  `verifyAuthenticationResponse` check one response against the challenge, origin and
  relying-party id that the application passes in (the relying-party id is optional at
  registration, so pass it), the flags, and the signature. They do not decide which account a
  credential belongs to: the application looks the credential up by its id, hands its stored
  public key and counter to the verifier, and for a usernameless login must itself check that
  the returned user handle belongs to the credential's owner. Registration returns what should
  be stored: credential id, public key, counter and transports (the `WebAuthnCredential` type,
  `packages/server/src/types/index.ts:186-193`), plus `userVerified`, `credentialDeviceType`
  (single-device or multi-device, from the backup-eligible flag), `credentialBackedUp` and AAGUID
  (`packages/server/src/registration/verifyRegistrationResponse.ts:344-363`). Authentication
  returns the credential id, the new counter, `userVerified`, `credentialDeviceType` and
  `credentialBackedUp`
  (`packages/server/src/authentication/verifyAuthenticationResponse.ts:334-346`).
  `requireUserVerification` defaults to `true` (`verifyAuthenticationResponse.ts:65`); a counter
  that does not increase is an error unless both the stored and the new counter are 0 (`:267-277`).
  Cost: about ten dependencies (`@peculiar/asn1-*`, `@peculiar/x509`, `tiny-cbor`,
  `reflect-metadata`), nearly all for attestation formats, which a site that asks for
  `attestation: "none"` does not need.
- **`@oslojs/webauthn`** (clone `oslo-webauthn`, commit `c18f664`, 2024-09-22): parsers and a
  few helpers, zero dependencies beyond other Oslo packages; the application calls every check
  (see the Lucia example above). Apparently no longer developed.
- **`@oslojs/otp`** (clone `oslo-otp`, commit `deaad77`, 2025-11-12; 153 lines including HOTP): TOTP is small enough to write
  on `node:crypto` (HMAC-SHA-1 over an 8-byte counter, dynamic truncation) and test against the
  RFC 6238 vectors, which avoids a dependency and makes it natural to return **which time-step
  matched**, as replay protection needs.
