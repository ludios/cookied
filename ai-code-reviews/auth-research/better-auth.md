# Better Auth: authentication design notes

Read at commit `7e229f0` (2026-11-22) of https://github.com/better-auth/better-auth, on 2026-11-22, by a
Claude Opus 5.5 subagent, for the survey in [README.md](README.md). Paths are relative to the
clone (`~/cloned/better-auth`). Claims marked "(unverified)" come from documentation or inference
instead of code that was read.

Stack: TypeScript; Better Auth version 1.7.27 (`packages/better-auth/package.json`). It uses its
own router, `better-call`, and a database-agnostic adapter layer (Kysely, Drizzle, Prisma, Mongo, memory), plus an optional key-value "secondary
storage". Abbreviations: `BA/` = `packages/better-auth/src/`, `CORE/` = `packages/core/src/`,
`PK/` = `packages/passkey/src/`, `2FA/` = `BA/plugins/two-factor/`.

## 1. Data model

The schema is declared in TypeScript and is portable across databases (`CORE/db/get-tables.ts`):
string ids by default, and only unique, index and foreign-key constraints (no CHECKs).

- **Password**: stored in `account.password`, on the row with `providerId = "credential"`
  (get-tables.ts:319-323; BA/api/routes/sign-in.ts:543-546). Hashed with scrypt from the external
  package `@better-auth/utils`. A test pins N=16384, r=16, p=1, dkLen=64, NFKC normalization, and
  the format `salt:hexkey` (BA/crypto/password.test.ts:68-80); the parameters are not stored in
  the hash string.
- **Sessions**: `session(id, token UNIQUE, userId FK ON DELETE CASCADE + index, expiresAt,
  ipAddress, userAgent, createdAt, updatedAt)` (get-tables.ts:130-190). **The token is stored
  plain**: `generateId(32)`, about 190 bits (BA/db/internal-adapter.ts:652). Lookup is
  `where token = <cookie value>` (internal-adapter.ts:784-796). The cookie holds the token plus an
  HMAC-SHA256 signature made with the app secret (BA/cookies/index.ts:371-380).
- **`verification`**: a generic key-value table, `verification(identifier INDEX (not unique),
  value, expiresAt)` (get-tables.ts:90-125). It holds reset tokens, 2FA challenges and their
  counters, trust-device records, 2FA OTPs, passkey challenges, and even locks. **`identifier` is
  plain by default**; with `storeIdentifier: "hashed"` it becomes SHA-256
  (BA/db/verification-token-storage.ts:13-26). `value` is stored exactly as each caller passes it,
  with no hashing by the table; for example, 2FA OTP codes are stored plain by default, and hashed
  or encrypted only with the `storeOTP` option (2FA/otp/index.ts:111-129).
- **TOTP secret and recovery codes**: `twoFactor(secret, backupCodes, userId FK + index (not
  unique), verified, failedVerificationCount, lockedUntil)` plus `user.twoFactorEnabled`
  (2FA/schema.ts:3-58). Both are **encrypted** with XChaCha20-Poly1305. The key is
  `SHA-256(app secret)`, the same key for every ciphertext. A `$ba$<version>$` envelope supports
  key rotation (BA/crypto/index.ts:47-104). HKDF keys per purpose exist only for OAuth
  (BA/crypto/purpose.ts:6-47).
- **WebAuthn**: `passkey(name, publicKey, userId FK + index, credentialID INDEX (not unique),
  counter, deviceType, backedUp, transports (comma-separated), createdAt, aaguid)` (PK/schema.ts:3-53).
- **Email verification and change-email tokens**: stateless HS256 JWTs signed with the raw app
  secret; they are not stored (BA/api/routes/email-verification.ts:17-43).
- **Audit log**: absent.

## 2. Login state machine

- **Password sign-in always creates a real session and cookie first** (sign-in.ts:617-637). Then
  the 2FA plugin's after-hook runs, for `/sign-in/email`, `/sign-in/username` and
  `/sign-in/phone-number` only (2FA/index.ts:55-59). The hook:
  1. deletes the session and expires its cookies (index.ts:607-609);
  2. inserts a `verification` row `2fa-<20 random chars>` → userId (expires in 10 min), plus an
     attempt-counter row (index.ts:610-631);
  3. sets the signed cookie `two_factor` = that identifier (index.ts:632-637);
  4. returns `{twoFactorRedirect, twoFactorMethods}` (index.ts:668-671).
- **What binds the pending state**: only possession of the signed cookie (nothing ties it to an IP
  or user agent). On success, the challenge row is consumed atomically **before** a new session is
  created (2FA/verify-two-factor.ts:83-107).
- **This create-then-delete design has already caused two bypasses**, both documented in
  2FA/two-factor.security.test.ts. First (lines 15-26): the raw response still carried the valid
  session cookies. With the cookie cache enabled, they could be replayed, even to call
  `/two-factor/disable`. Second (lines 405-418): the challenge's expiry was ignored, and the row
  was deleted only after the session was created. Expired challenges could therefore be replayed,
  and two concurrent requests could each mint a session.
- **Choosing among second factors**: TOTP is offered if a verified TOTP row exists, OTP if the app
  configured `sendOTP`; backup codes are always accepted (index.ts:638-666). All factors use the
  same challenge. TOTP and backup codes share 5 attempts per challenge
  (verify-two-factor.ts:155-206). The OTP has a separate counter of 5 attempts per code
  (otp/index.ts:345-360, 404-412).
- **The second factor is skipped by every other login path.** Magic link, email-OTP sign-in,
  social login, passkeys (PK/routes.ts:1033) and `autoSignInAfterVerification`
  (email-verification.ts:520-540) never check `twoFactorEnabled`. Outside the plugin, only the
  anonymous plugin consults it (BA/plugins/anonymous/index.ts:392).
- **Trust device**: the signed cookie holds `HMAC(secret, userId!trustId)!trustId`, backed by a
  30-day row (verify-two-factor.ts:110-143). Each use replaces both the cookie value and the row
  (index.ts:560-590). Only `/two-factor/disable` revokes it, and only in the current browser
  (index.ts:517-535); a password change or reset does not.
- **Session id rotation**: every login mints a new token, so fixation is not possible. Enabling or
  disabling 2FA creates a new session and deletes the old one (index.ts:327-338, 501-515).
  Sessions last 7 days and slide: `expiresAt` is extended at most once a day, without changing
  the token (session.ts:326-377). I found no absolute session lifetime. Sign-in also returns the
  raw token in its JSON body (sign-in.ts:645).

## 3. Forgot password / reset by email

- **Token**: `generateId(24)`, about 143 bits (BA/api/routes/password.ts:131). It is stored as the
  row `reset-password:<token>` → userId, valid 1 h, and plain unless `storeIdentifier` is
  configured (password.ts:125-137). The GET link handler redirects to the app with `?token=` in
  the URL (password.ts:212-230).
- **Enumeration and timing**: an unknown email gets the same response, plus a little fake work
  (password.ts:112-123). For a known email, however, the request **awaits** the email send by
  default, unless `backgroundTasks.handler` is configured (BA/context/create-context.ts:412-426).
  So the response time reveals whether the account exists.
- **Reset**: the token is first looked up without being consumed (a rejection by HIBP keeps the
  link usable). Then one transaction consumes it, so only one request can win. The same
  transaction optionally deletes the user's sessions and updates or creates the password
  (password.ts:290-314; BA/utils/password.ts:40-63). Exceptions, documented at
  BA/utils/password.ts:24-39: a token held only in secondary storage is spent by `getAndDelete`
  even if a later step fails; sessions in secondary storage are removed only after the commit; and
  an adapter without transactions runs the steps one after another, with no rollback.
- **Sessions: `revokeSessionsOnPasswordReset` defaults to false**
  (CORE/types/init-options.ts:887-889), so by default an attacker's sessions survive a reset.
- **Other invalidation: none.** A newer token, a login, a password change or an email change
  leaves outstanding reset tokens valid. The only `reset-password:` uses are password.ts:134, 222
  and 290.
- A reset also **creates a password for an OAuth-only user** (utils/password.ts:52-60).
- **2FA**: the reset neither bypasses nor requires it; 2FA stays enabled, and the user is not
  logged in afterwards. Trust-device rows survive.
- **Notification**: only the hook `onPasswordReset` (password.ts:316-322).

## 4. Change password (while logged in)

- **Requirements**: the current password, and a session re-read from the store instead of the
  cookie cache (BA/api/routes/update-user.ts:185, 276-283). Freshness is not required.
- **Other sessions are revoked only if the client sends `revokeOtherSessions: true`**
  (update-user.ts:285-307). The client makes this choice, not the server.
- **Notification**: no email.
- **Password policy**: length 8 to 128 (create-context.ts:375-376). A breach check is optional: the
  `haveIBeenPwned` plugin sends a padded 5-character SHA-1 prefix, wraps `password.hash` on the
  listed paths, and rejects the password if the API fails (BA/plugins/haveibeenpwned/index.ts:56-83,
  119-150). No zxcvbn.
- **Rehash-on-login**: absent.

## 5. TOTP

- **Secret**: 32 random characters from a 64-character alphabet (192 bits), used directly as the
  key (2FA/index.ts:357). Imported secrets are stored as `base32:…` (totp/index.ts:60-72). SHA-1,
  6 digits, 30 s (totp/index.ts:99-103). The window is ±1 step (docs 2fa.mdx:295; unverified,
  because the implementation lives in `@better-auth/utils`).
- **Enrollment**: `/two-factor/enable` requires the password, but not freshness. It stores the row
  with `verified: false` (index.ts:353-398). The first valid code sets `twoFactorEnabled`
  (totp/index.ts:345-374). The email/SMS method (`method: "otp"`) is enabled without proving that
  the channel works (index.ts:320-339).
- **Replay prevention: absent.** No used time-step is stored (totp/index.ts:319-324).
- **Attempt limits**:
  - 5 attempts per challenge;
  - per account, 10 consecutive failures lock the second factor for 15 min (constant.ts:6-11;
    verify-two-factor.ts:247-310). These counters use atomic increments.
  - per IP, 3 requests per 10 s on `/two-factor/*` (index.ts:685-693);
  - verification from an already logged-in session has no attempt cap
    (verify-two-factor.ts:218-223).

## 6. WebAuthn

- **Library**: `@simplewebauthn/server` ^13.3.2 (packages/passkey/package.json:62).
- **Challenge**: a random id in a signed 5-minute cookie, backed by a `verification` row of JSON
  `{type, expectedChallenge, userData}` (PK/routes.ts:381-405, 565-583). The row is consumed
  atomically and its ceremony type checked (routes.ts:682-701, 952-969). Mixing up registration
  and authentication challenges was a fixed bug (packages/passkey/CHANGELOG.md:263).
- **Registration options** (routes.ts:349-377):
  - `user.id` is **a fresh random string for each registration, never stored**;
  - attestation `none`; residentKey `preferred`; userVerification `preferred`;
  - `authenticatorAttachment` comes from a query parameter;
  - `excludeCredentials` lists the user's credentials, with transports;
  - `pubKeyCredParams` is the library default (unverified).
  - Registering requires a fresh session (routes.ts:222, 629), but not the password.
- **Verification on login**:
  - The expected origin comes from server configuration (PK/utils.ts:29-60). It used to come from
    the request (passkey/CHANGELOG.md:47).
  - **The UV flag is checked only if configured as `required`** (routes.ts:740, 1003).
  - The sign count is overwritten without a compare-and-set (routes.ts:1021-1031).
  - `backedUp` and `deviceType` are never updated after registration (routes.ts:809-821).
  - Transports are stored.
  - The credential is looked up by `credentialID`; the userHandle is ignored (routes.ts:970-985).
- **Passkeys and security keys are not distinguished.** There is one table, and every credential is
  a first-factor login. The 2FA plugin has no WebAuthn factor.
- **Usernameless login**: supported, since `allowCredentials` is omitted when there is no session
  (routes.ts:521-557). Conditional UI is the client option `autoFill` (PK/client.ts:48, 80).
- **Does a passkey login skip TOTP? Yes.** It creates the session directly (routes.ts:1033-1052).
- **Naming and limits**: the name comes from the request or a hook, and there is a small map from
  AAGUID to authenticator name (PK/authenticator-metadata.ts). There is no limit on the number of
  passkeys. Deletion needs only a session and ownership: no freshness, and no rule for the last
  credential (routes.ts:1158-1170).

## 7. Recovery codes

- **Count, format, entropy**: 10 codes, each 10 characters from [a-zA-Z0-9] (about 59.5 bits),
  shown as `xxxxx-xxxxx` (2FA/backup-codes/index.ts:65-70).
- **Storage**: one JSON array, encrypted with the shared key (72-88).
- **Single use**: verification decrypts the array and checks `codes.includes(code)` (106-121). It
  then writes the shortened array with a compare-and-swap on the whole ciphertext; a lost race
  returns CONFLICT (380-404).
- **When shown and regeneration**: shown at enrollment (index.ts:403-407). Regeneration requires
  the password and replaces all codes (backup-codes/index.ts:434-540).
- A server-only endpoint can decrypt any user's codes (552).

## 8. Re-authentication ("sudo mode")

- **Recency**: `freshAge` (default 1 day) is measured from `session.createdAt`
  (session.ts:604-624). It means "logged in recently", and only a new login can renew it.
- **Actions that require a fresh session**: listing sessions, unlinking an account, registering a
  passkey, and deleting the user without a password (session.ts:632; account.ts:493;
  PK/routes.ts:222; update-user.ts:585-590).
- **Factors that can satisfy re-authentication**: only the password, asked again by
  change-password, enabling or disabling 2FA, showing the TOTP URI, and regenerating backup codes.
- **Unguarded actions**:
  - **`/change-email` needs no password and no freshness** (update-user.ts:697). Unless
    `sendChangeEmailConfirmation` is configured, only the new address gets a link
    (update-user.ts:762-765, 884-911). A stolen session can therefore change the email and then
    reset the password (when the app has enabled change-email).
  - `/two-factor/disable` needs the password but no second factor.

## 9. Rate limiting / lockout

- **Keys**: `ip|path` only (CORE/utils/ip.ts:412-416).
- **Limits**: 100 per 10 s by default; sign-in, sign-up, change-password and change-email 3 per
  10 s; reset emails 3 per 60 s (BA/api/rate-limiter/index.ts:440-469).
- **Storage**: enabled by default only in production. It is kept in process memory unless
  configured otherwise (create-context.ts:357-364).
- **No per-account limit on password guessing.**
- **When an attacker hammers an account**: per-IP limits do not touch the legitimate user. But if
  the client IP cannot be determined, everyone shares one bucket per path
  (rate-limiter/index.ts:343-359), so 3 sign-ins per 10 s apply to the whole site.
- **Lockout**: exists only for the second factor (10 failures, 15 min), and only someone who already
  knows the password can trigger it.
- A rate-limit bypass with a spoofed X-Forwarded-For chain was fixed recently
  (better-auth/CHANGELOG.md:1736).

## 10. Audit log and notifications

- No audit table. Sessions record IP and user agent (internal-adapter.ts:640-641).
  `preserveSessionInDatabase` keeps revoked session rows when secondary storage is used
  (internal-adapter.ts:90-99).
- Every email is an app-supplied callback: reset, verification, change-email confirmation,
  delete-account confirmation, `onExistingUserSignUp`, and OTP sends. There is no built-in notice
  for a password change, 2FA changes, a new passkey, or a new login. `databaseHooks`
  (init-options.ts:1436) are the extension point.

## 11. Verdict

**(a) Ideas worth taking, most valuable first**

1. **Consume every challenge atomically before granting anything, and check its ceremony type.**
   This is done for 2FA challenges, reset tokens and passkey challenges
   (verify-two-factor.ts:83-93; password.ts:306-312; PK/routes.ts:682-701). The PostgreSQL
   equivalent is `DELETE … WHERE secret_hash = $1 AND expires_at > now() RETURNING …`.
2. **Two levels of limits on the second factor**: a budget per challenge that kills the challenge
   when spent, and a lockout per account on consecutive failures. Both use atomic increments
   (verify-two-factor.ts:155-206, 247-310).
3. **Trust-device token = HMAC over (userId, row id) plus a server row, rotated on each use**
   (index.ts:77-117, 560-590).
4. **Revoke unproven account access**: when someone first proves control of an unverified email,
   delete the earlier sessions and account links (BA/db/revoke-unproven-account-access.ts:31-40).
   This defends against account pre-hijacking.
5. **Bind change-email tokens to the userId and the current email**, so a link does not transfer to
   the next owner of an address (email-verification.ts:326-343).
6. **Use `two-factor.security.test.ts` and the changelogs as a checklist of real bypasses.**

**(b) Weak or not worth copying**

- **Plain session tokens, used as both the lookup key and the bearer credential.** They are
  returned in the sign-in JSON (sign-in.ts:645). `/list-sessions` also returns every session's
  token, because the `token` field lacks `returned: false` (get-tables.ts:140-145), and
  `/revoke-session` takes a raw token (session.ts:682-690). So one session can harvest the raw
  tokens of all the others. A raw token works as a bearer credential wherever the bearer plugin is
  installed, as that plugin accepts unsigned tokens unless `requireSignature` is set
  (BA/plugins/bearer/index.ts:73-84); the cookie path also needs the token's HMAC signature
  (BA/cookies/index.ts:371-380). cookied's id + hashed secret design is better.
- **Single-use secrets stored plain**: reset, 2FA, trust-device and passkey identifiers are plain by
  default, and hashing them is opt-in.
- **2FA as an after-hook that deletes a session it had just created** (index.ts:596-609). This has
  already produced two bypasses, and it gates only 3 hard-coded paths. A real "pending" state,
  where no session row exists until every factor has passed, is safer.
- **One key for everything**: the same encryption key protects every secret, and the same raw secret
  also signs cookies and JWTs. Use HKDF with one label per purpose.
- **Backup codes encrypted, not hashed**, and kept as one blob. Store one hashed row per code
  instead.
- **No TOTP replay prevention.**
- **Weak defaults**: sessions survive a reset; on password change, revoking sessions is the
  client's choice; UV is only "preferred"; the rate limiter is off outside production and kept per
  process; change-email needs neither a password nor freshness.
- **No real sudo mode**: freshness is just the session's age. With only a stolen fresh cookie, an
  attacker can register a passkey and keep access without the password or 2FA.
- **Password hashes cannot be upgraded**: scrypt parameters are fixed, and the hash format does not
  record them.
- **Invariants live in application code, because the schema must be portable.**
  `verification.identifier`, `passkey.credentialID` and `twoFactor.userId` are not unique.
  Consuming a token relies on a transaction plus an in-process promise lock, with a FIXME
  (internal-adapter.ts:315-335, 1602-1620).
- **Timing leaks**: the reset request awaits the email send by default; username sign-in skips
  the decoy hash for users without a password (plugins/username/index.ts:490-497).

**(c) Size, entanglement, suitability**

- **Size**: about 17k lines (without tests or OAuth providers). Routes are 6.0k, the internal adapter
  1.8k, cookies 1.5k, 2FA 2.8k, passkey 2.2k, rate limiter, middlewares and crypto 1.4k. On top of
  that come about 5k lines of core database code and a 1.85k-line options type. A large share of
  the route code is OpenAPI metadata (estimate).
- **Entanglement**: heavy. Everything is a `better-call` endpoint and runs through before/after
  hooks, the database adapter abstraction, and three session stores (database, secondary storage,
  stateless cookie cache). Nearly every branch depends on option flags.
- **Code quality and security rigor**: careful, well-commented code, with about 21k lines of tests
  for routes, 2FA and passkeys. But the security record is reactive. Recent fixes cover:
  - the 2FA cookie-leak bypass;
  - 2FA challenges that could be used twice;
  - WebAuthn origins taken from the request;
  - passkey challenges usable for the other ceremony;
  - a rate-limit bypass through X-Forwarded-For;
  - an unchecked OAuth state (better-auth/CHANGELOG.md:1736, 2487;
    passkey/CHANGELOG.md:45-49, 263).

  Most of these come from its flexibility: plugins, hooks, the cookie cache, and portable storage.
- **Depend, translate, or borrow?** Borrow ideas only.
  - Depending on it would bring its schema (string ids by default, although serial ids and renamed
    tables and columns are options, CORE/types/init-options.ts:238-242, 454-462; a generic key-value
    table; its own account and token layout), its migrations and its weak defaults. None of that
    fits cookied, a PostgreSQL-only, SQL-first library with invariants in the database.
  - Translating it would copy its structural mistakes: plain tokens, 2FA in a hook, and invariants
    held by locks.
- **Score: 2/5.** It is a good catalogue of edge cases and regression tests, but its architecture is
  shaped by database portability and plugin hooks, and too many of its security properties are
  opt-in.
