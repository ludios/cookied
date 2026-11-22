# Authelia: authentication design notes

Read at commit `bac38d0` (2026-11-22) of https://github.com/authelia/authelia, on 2026-11-22, by a
Claude Opus 5.5 subagent, for the survey in [README.md](README.md). Paths are relative to
the clone (`~/cloned/authelia`). Claims marked "(unverified)" come from documentation or
inference instead of code that was read.

Context: Authelia is a forward-auth portal. Passwords and emails live in an external user backend
(LDAP or a YAML file); SQL holds only factors, tokens, sessions, logs and bans, keyed by a bare
`username VARCHAR(100)` without foreign keys. Access rules demand one_factor or two_factor per
resource, so a one-factor session is a real session.

## 1. Data model

Postgres migrations: `internal/storage/migrations/postgres/V00NN.*.up.sql`.

- **Password**: not in SQL. File backend: a PHC digest in the YAML file; default argon2id t=3,
  m=64 MiB, p=4, 32-byte key, 16-byte salt (`internal/configuration/schema/authentication.go:218-227`).
- **TOTP**: `totp_configurations(username UNIQUE, issuer, algorithm, digits, period, secret BYTEA,
  created_at, last_used_at)` (V0002:13-25). One TOTP per user; saving uses REPLACE/upsert
  (`internal/storage/sql_provider_queries.go:214-220`). `secret` is encrypted (see below).
  `totp_history(username, step CHAR(64), created_at)`, UNIQUE(username, step) (V0015).
- **WebAuthn**: `webauthn_users(rpid, username, userid CHAR(64))` UNIQUE(rpid, username) (V0012:33-40);
  `webauthn_credentials` with `kid` UNIQUE and UNIQUE(rpid, username, description) (V0012:1-25,
  V0019, V0024; columns in section 6). `public_key` and `attestation` are encrypted.
- **Recovery codes**: `recovery_codes(username, signature UNIQUE, created_at, consumed_at,
  consumed_ip, revoked_at, revoked_ip)` and `recovery_codes_lock(username PK)` (V0033).
- **Reset tokens**: `identity_verification(jti UNIQUE, iat, issued_ip, exp, username, action,
  consumed, consumed_ip, revoked, revoked_ip)` (V0001:16-28, V0014). The JTI is plain; the token
  itself is an HMAC-signed JWT that is never stored.
- **Elevation codes**: `one_time_code(public_id, signature, issued, issued_ip, expires, username,
  intent, consumed*, revoked*, code BYTEA)`, UNIQUE(signature, username) (V0013).
- **Sessions** (new "internal" storage, the default): `session(issuer CHAR(64), signature CHAR(64),
  public_id CHAR(36), username, expiration, data BYTEA)`, UNIQUE(issuer, signature),
  UNIQUE(issuer, public_id) (V0031). Redis/memory is an alternative backend.
- **Audit/regulation**: `authentication_logs` (V0001:1-14; section 10); `banned_user` /
  `banned_ip` (time, expires, expired, revoked, source, reason) (V0020).

**Column encryption.** Master key = HKDF-SHA256(`storage.encryption_key`,
info `authelia:kdf:storage:encryption_key:v1`) (`internal/storage/sql_provider.go:49`,
`internal/storage/const.go:137`). Cipher: AES-256-GCM, random 12-byte nonce prepended
(`internal/utils/crypto.go:824-845`). AAD = `authelia:storage:<table>:<column>:<row>[:<issuer>]`
(`internal/storage/encryption_aad.go:78-85`), so a ciphertext cannot be moved to another row or user.
Encrypted: TOTP secret (row = username, `sql_provider.go:793`), WebAuthn public key and attestation
(row = KID, issuer = RPID, `sql_provider.go:932-937`), one-time code (row = signature,
`sql_provider.go:1240`), OAuth2 session blobs, `cached_data.value`. An `encryption` table holds a
check value (to detect a wrong key) and **per-purpose random HMAC keys** (64 or 128 bytes,
generated lazily, stored encrypted under the master key:
`internal/storage/sql_provider_encryption.go:707-736`). Keyed hashes (never plaintext):
TOTP history steps (HMAC-SHA256), one-time codes (HMAC-SHA512), recovery codes (HMAC-SHA256),
session ids (HMAC-SHA256, key named "session", `internal/middlewares/startup.go:91`).

**Sessions.** Cookie = base64url(32 random bytes) (`internal/session/strategy.go:345`). Row key =
hex HMAC-SHA256(session key, raw id) (`internal/session/codec.go:84-89`). `data` = msgpack
`UserSession` sealed with AES-GCM under HKDF(`session.secret`), AAD
`authelia:session:v2:<domain>:<signature>` (`codec.go:24`, `93-126`). Destroyed sessions become
tombstones (empty data) until expiry, so that a racing late `Save` cannot resurrect them
(`sql_provider_queries.go:494-501`, `547-550`). Cookie Secure, HttpOnly, SameSite lax
(`strategy.go:352-362`). Expiry 1 h, inactivity 5 min, remember-me 30 days, anonymous 10 min
(`internal/configuration/schema/session.go:51-62`).

## 2. Login state machine

There is no separate partial-login object. One server-side `UserSession`
(`internal/session/types_msgp.go:24-64`) holds `Username`, `FirstFactorAuthnTimestamp`,
`SecondFactorAuthnTimestamp`, an AMR flag set, and per-ceremony slots (`WebAuthn`,
`WebAuthnConditional`, `TOTP` pending enrollment, `PasswordResetUsername`, `Elevations`). The level
is **derived** and never stored: knowledge AND possession means TwoFactor, and so does a federated
identity (a login through an external identity provider) plus possession; any one of knowledge, possession or a federated
identity alone means OneFactor (`internal/session/user_session.go:65-82`; categories in
`internal/authorization/amr.go:123-130`). The passkey special case is shown below.

```go
case s.AuthenticationMethodRefs.FactorPossession() && s.AuthenticationMethodRefs.FactorKnowledge():
	return authentication.TwoFactor
case passkey2FA && s.AuthenticationMethodRefs.WebAuthn && s.AuthenticationMethodRefs.WebAuthnUserVerified:
	return authentication.TwoFactor
```

- Binding: the cookie only (not IP or user agent). Second-factor endpoints need `Require1FA`
  (`internal/middlewares/require_auth.go:16-25`). The pending state lives as long as the session.
- A username can only be set by `Strategy.New(username)`; login does `Destroy` + `Regenerate` +
  `New` (`internal/handlers/handler_firstfactor_password.go:103-121`), so nothing carries over
  from the pre-login session (no fixation).
- `Regenerate` (`strategy.go:168-213`) rotates the id on every level change: TOTP
  (`handler_sign_totp.go:194`), WebAuthn (`handler_sign_webauthn.go:276`), recovery code
  (`handler_sign_recovery_code.go:131`), password-as-second-factor (`handler_sign_password.go:98`),
  elevation, reset and change-password steps.
- Choice among factors: any enrolled method is accepted; `user_preferences.second_factor_method`
  only picks the UI default.

## 3. Forgot password / reset by email

- Start (`internal/middlewares/identity_verification.go:22-158`): JTI = UUIDv4 (122 bits, line 64);
  a row is saved with issued_ip and exp; a JWT (default HS256, signed with a configured
  `jwt_secret`, lines 78-91) is put in the **URL query** of the link `/reset-password/step2?token=`.
  The email also carries a **revoke link**. Default lifetime 5 min
  (`internal/configuration/schema/identity_validation.go:34-38`).
- Enumeration: a failed lookup (unknown user, no email) still returns 200 OK
  (`identity_verification.go:53-57`), padded by a timing delay seeded at 500 ms
  (`handler_reset_password.go:288-296`). Per-IP buckets: bursts 5/10/15 refilling 1 per 10/15/30 min
  (`internal/configuration/schema/server.go:297-303`; semantics in section 9).
- Finish (`identity_verification.go:164-296`): JWT verified (issuer, algorithm, iat);
  `FindIdentityVerification` rejects revoked, consumed or expired rows (`sql_provider.go:1211-1220`);
  action checked; session regenerated; row consumed by
  `UPDATE ... WHERE jti=? AND consumed IS NULL`, which must change exactly one row
  (`sql_provider_queries.go:72-75`, `sql_provider.go:1179-1187`). Single-use: yes, atomically. But
  revocation and expiry are checked only by the earlier `FindIdentityVerification`, not in that
  `UPDATE`, so a revoke that commits between the two does not stop the reset (the one-time-code and
  recovery-code updates do require `revoked IS NULL`, `sql_provider_queries.go:108-111`, `144-147`).
- Not invalidated by a newer token, a password change, or a login.
- The token becomes `PasswordResetUsername` in the session (`handler_reset_password.go:298-317`);
  `POST /api/reset-password` checks the policy, calls `UpdatePassword`, clears the flag, and emails
  "Password changed" (lines 186-254). The code admits the flag has no expiry of its own
  (lines 165-167): it relies on the 10-minute anonymous-session expiry, and in a logged-in session
  it lives as long as that session.
- Afterwards: **not logged in**; 2FA untouched, so the next login still needs it. **Existing
  sessions are not revoked**: `GetIDsByUsername` exists in the session repository but nothing
  calls it.

## 4. Change password (while logged in)

`internal/handlers/handler_change_password.go`, route behind `RequireElevated`
(`internal/server/handlers.go:272`).

- The current password is required (`ChangePassword(username, old, new)`, line 79). The file backend
  also rejects a blank new password and new == old (`internal/authentication/file_user_provider.go:205-211`).
  A wrong old password is **not** recorded by the regulator (no `doMarkAuthenticationAttempt` in
  this file).
- The session is regenerated (line 44). **Other sessions are not invalidated.** A notification email
  is sent (lines 139-159).
- Policy: either "standard" (min/max length plus character-class regexes) or zxcvbn score
  (`internal/middlewares/password_policy.go:22-64`). **Neither is enabled by default**, so any
  non-empty password passes. The reset path does not even reject an empty password
  (`resetPasswordStep2RequestBody` has no `valid:"required"`). No breach (HIBP) check. No
  rehash-on-login (`file_user_provider.go:113` only verifies).

## 5. TOTP

- Generation by `github.com/authelia/otp`. Secret 32 random bytes by default (minimum 20), SHA1,
  6 digits, 30 s, skew 1 (`internal/configuration/schema/totp.go:42-62`, `const.go:213-217`,
  `internal/totp/totp.go:29-33`).
- Enrollment: PUT keeps the pending secret in the sealed session for 10 min
  (`handler_register_totp.go:111-118`); POST verifies one code, records its step in history, saves
  with REPLACE (lines 206-235), and emails "2FA added". **An existing TOTP is silently replaced.**
- Verification (`internal/handlers/handler_sign_totp.go:111-214`): length 6 or 8, then
  `ValidateCustomStep` returns the matched step.
- **Replay prevention**: `totp_history` stores
  `HMAC-SHA256(otp_key, decimal(step*period) || username)` (`sql_provider.go:845-861`,
  `sql_provider_encryption.go:659-667`); check-then-insert, with UNIQUE(username, step) making a
  concurrent double use fail closed. Exact-match only (no "last used step"), so an unused older
  code inside the window still works. **Never pruned**; only truncated when the HMAC key is
  rotated by CLI (`internal/commands/storage_run.go:397`). Can be disabled
  (`handler_sign_totp.go:159`).
- **Attempt limiting: per IP only** (in-memory buckets: bursts 30/40/50 refilling 1 per
  1/2/10 min, `schema/server.go:310-316`). TOTP failures are logged but **never ban the user**
  (section 9), so a distributed attacker who knows the password is not limited per account.

## 6. WebAuthn

- Library: `go-webauthn/webauthn v0.18.2`; front end `@simplewebauthn/browser`, with
  `useBrowserAutofill` for conditional UI (`web/src/services/WebAuthn.ts:121-128`).
- RP ID = hostname of the request origin unless `relying_parties` are configured
  (`internal/webauthn/provider.go:32-49`). Timeout 60 s, enforced (`provider.go:69-80`; the
  library's expiry check is unverified).
- Challenge: in the sealed session; conditional UI has its own slot so that a background
  ceremony does not clobber an explicit one (`types_msgp.go:45-48`). Registration and passkey slots
  are cleared in a `defer` after one attempt; the second-factor slot only after a successful
  `ValidateLogin` (`handler_sign_webauthn.go:220-235`).
- Registration options (`internal/handlers/handler_register_webauthn.go:114-179`):
  `excludeCredentials` = all of the user's credentials for that RP ID; the credProps extension;
  pubKeyCredParams ML-DSA-44/65/87, EdDSA, ES256, RS256, ES384, ES512, RS384, RS512, PS256/384/512;
  attestation default "indirect" (`schema/webauthn.go:119`). residentKey and userVerification come
  from config; the default values in code are empty (the documentation says "preferred";
  unverified what go-webauthn sends then). Optional MDS checks (off by default). Description:
  1-64 chars, unique per user case-insensitively (lines 62, 99-101).
- `user.id` = 64 random characters (letters, digits, symbols) per (rpid, username), created lazily
  in `webauthn_users` (`internal/handlers/webauthn.go:23-41`).
- Stored per credential: rpid, description, kid, AAGUID, attestation type and format, attachment,
  transports (CSV), sign count, `clone_warning` (sticky: `CASE clone_warning WHEN TRUE THEN TRUE
  ELSE ? END`, `sql_provider_queries.go:286-293`), `legacy` (rows migrated in V0012), `backup_eligible`,
  `backup_state`, `present`, `verified`, `discoverable` (credProps `rk`, else false:
  `internal/webauthn/util.go:23-43`), public key, attestation. `UpdateSignInInfo` refreshes only
  the last-use time, sign count and clone flag, and fills in an empty (legacy) attestation type or
  RP ID (`internal/model/webauthn.go:168-184`), so BS/UV/UP stay at their registration values. A
  clone warning rejects the login (`handler_sign_webauthn.go:267`,
  `handler_firstfactor_passkey.go:285`). BE can be prohibited by policy (`util.go:47-48`).
- **Passkey vs security key**: same table, separated by the `discoverable` flag. A passkey login
  (`/api/firstfactor/passkey`, only when `enable_passkey_login`, default false,
  `internal/configuration/schema/webauthn.go:21`) uses
  `BeginDiscoverableMediatedLogin` and finds the user by user handle; it loads only discoverable
  credentials unless `experimental_enable_passkey_upgrade` is set
  (`internal/handlers/webauthn.go:53-75`). A non-discoverable credential that succeeds there is
  "passively upgraded" to discoverable (`handler_firstfactor_passkey.go:245-255`). The second-factor
  flow uses `BeginLogin` with allowCredentials (`handler_sign_webauthn.go:86-100`).
- **A passkey counts as possession only** (`SetOneFactorPasskey`): the user must then type the
  password at `/api/secondfactor/password` (`handlers.go:342`) to reach two factors. TOTP after a
  passkey does **not** give two factors (possession + possession). Only with
  `experimental_enable_passkey_uv_two_factors` (default false) does passkey + UV equal TwoFactor
  (`user_session.go:71`). The passkey login still applies the user ban
  (`handler_firstfactor_passkey.go:309`).
- AMR "hardware/software" comes from the client-reported `authenticatorAttachment`, which is not
  signed (`handler_sign_webauthn.go:287-290`).
- No limit on the number of credentials, and no rule that protects the last credential. Deletion
  checks ownership (`handler_webauthn_credentials.go:262`).

## 7. Recovery codes

- 10 codes per batch; 32 characters from the 30-character unambiguous alphabet `ABCDEFGHJKLMNPQRTUVWYXZ2346789`
  (about 157 bits), shown in groups of 4 with hyphens (`internal/model/recovery_code.go:19-25`, `36`).
- Storage: `HMAC-SHA256(rc_key, username || normalized)` only. The normalization removes `-`, `_`
  and whitespace and uppercases (`internal/storage/sql_provider_recovery_codes.go:33-57`).
- Single-use: `UPDATE ... WHERE id=? AND consumed_at IS NULL AND revoked_at IS NULL`, and exactly
  one row must change (`sql_provider_recovery_codes.go:127-147`).
- Regeneration (route behind `RequireElevated`, `handlers.go:318`) revokes the old batch and inserts
  the new one in one transaction, serialized by an upsert on a per-user lock row
  (`sql_provider_recovery_codes.go:62-90`). The plaintexts are returned once in the response, and
  an email is sent (`handler_register_recovery_codes.go:68-97`).
- Use: allowed only after a knowledge factor (`handler_sign_recovery_code.go:51`). The session
  becomes TwoFactor. An email is sent on each use. A warning is logged when 2 or fewer codes
  remain (lines 151-159). Attempts are limited per IP only.

## 8. Re-authentication ("sudo mode")

`RequireElevated` (`internal/middlewares/require_auth.go:28-140`) guards change password, TOTP
register/delete, WebAuthn register/rename/delete, recovery-code generation and external-identity
links (`internal/server/handlers.go:272-376`). It asks for neither the password nor a second
factor, but for an **emailed one-time code**:

- `POST /api/user/session/elevation` (`internal/handlers/handler_session_elevation.go:125-253`):
  regenerates the session id; makes an 8-character code (configurable 6-12) from the 30-character
  alphabet (`internal/model/one_time_code.go:36`); stores `HMAC-SHA512(otc_key, username || IP ||
  intent || code)` plus the AES-GCM-encrypted code (`sql_provider.go:1237-1251`); emails it with a
  revoke link (an unauthenticated DELETE by public UUID, lines 210-234).
- `PUT` (lines 258-411): the lookup recomputes the HMAC with the **current IP**, so the code is
  bound to username + IP + intent, **not to the session**. Checks expiry (5 min), revoked, consumed,
  intent; regenerates the session; consumes the row; stores `Elevation{ID, RemoteIP, Expires=now+10 min}`
  in the session. No per-code attempt counter; only per-IP buckets (bursts 3/5/15 refilling 1 per
  10/20/60 min, `schema/server.go:342-346`).
- Enforcement requires an unexpired elevation from the same IP (`require_auth.go:113-123`).
- `skip_second_factor` skips elevation for **any** TwoFactor session, with no recency check, even a
  30-day remember-me one (`require_auth.go:67-71`). `require_second_factor` demands TwoFactor first
  if the user has TOTP, WebAuthn or Duo (`require_auth.go:73-95`). Both default to false
  (`schema/identity_validation.go:29-30`).
- **So under the defaults, email access alone takes over a 2FA account**: reset the password by
  email, log in at OneFactor, elevate with an emailed code, REPLACE the TOTP secret or add a
  WebAuthn key, then complete 2FA.
- `/api/firstfactor/reauthenticate` (password; updates only the first-factor timestamp) serves
  OIDC max_age-style flows (`handler_firstfactor_password.go:147-278`).

## 9. Rate limiting / lockout

- **Regulator** (`internal/regulation/regulator.go`): default mode `user`; 3 failures within 2 min
  give a 5-min ban (`schema/regulation.go:20-25`); mode `ip` is optional. It counts **only `1FA`
  failures** (`regulator.go:59`; SQL `auth_type = '1FA'`, `sql_provider_queries.go:409-421`). The
  window starts after the previous ban's expiry, so attempts made while banned do not count
  (`sql_provider.go:1960-1966`). A ban ends at first failure + ban_time (`regulator.go:186-214`).
  Bans are `banned_user` / `banned_ip` rows, listable and revocable by CLI.
- `BanCheck` runs **before** the password check (`handler_firstfactor_password.go:54`) and in the
  passkey login (`handler_firstfactor_passkey.go:309`); **not** for TOTP, WebAuthn,
  password-as-second-factor, recovery codes or change password. Unknown usernames are logged as ""
  and can only cause IP bans (`handler_firstfactor_password.go:44-45`).
- **DoS on the legitimate user**: anyone who knows a username can send 3 wrong passwords every
  ~5 min and keep the account banned indefinitely, **passkey logins included**; the user sees only
  the generic failure. IP mode adds NAT collateral.
- **Per-endpoint IP rate limits** (`internal/middlewares/rate_limiting.go`): in-memory
  `x/time/rate` buckets per IPv4 address or IPv6 /64 (lines 384-394). `rate.Every(Period)` with
  burst = Requests (lines 306-307) means "N per period" is really a burst of N, then 1 per period.
  Not persistent, not shared between replicas. Applied to reset, TOTP, recovery codes,
  password-as-second-factor, Duo, elevation and external-identity login; not to any
  `/api/firstfactor*` route (password login, re-authentication, passkey login) nor to the WebAuthn
  second factor (`internal/server/handlers.go:256-387`). Of the routes without a bucket, only the
  three first-factor POST routes run the regulator's `BanCheck`.
- **Timing padding** (`internal/middlewares/timing_attack_delay.go`): every response is delayed to
  max(moving average of the last 10 *successful* durations, 250 ms) + 0-85 ms jitter
  (lines 43-52, 171-172). It is used for password login (seed 1 s, `handlers.go:254-257`) and reset
  start. There is no decoy hash for unknown users; the padding hides the missing hash.

## 10. Audit log and notifications

- `authentication_logs(time, successful, banned, username, auth_type, remote_ip, request_uri,
  request_method)`, indexed (time, username, auth_type) and (time, remote_ip, auth_type): one row
  per attempt for 1FA, Passkey, TOTP, WebAuthn, Duo, Password and Recovery; URI/method come from the
  Referer's `rd`/`rm` parameters (`regulator.go:41-55`, `internal/handlers/response.go:506-527`).
  Pruned by `authelia storage logs auth prune` (`internal/commands/storage_run.go:2217`). Not recorded there: elevation, password change or reset, 2FA enrollment
  (application log and email only).
- Email templates (`internal/templates/embed/notification/`): `IdentityVerificationJWT` (reset link
  + revoke link), `IdentityVerificationOTC` (elevation code + revoke link), and a generic `Event`
  (`internal/handlers/util.go:83-120`). `Event` is used for: password changed, password reset,
  password reset failed (policy), 2FA added or removed (TOTP, WebAuthn), recovery codes generated,
  recovery code used. No email on a new login or device, on a ban, or after an elevation succeeds.

## 11. Verdict

**(a) Ideas worth taking**

1. Derive the authentication level from factor *categories* (knowledge, possession) recorded as
   AMR flags, instead of storing a level (`user_session.go:65-82`). This makes passkey + password
   two factors and passkey + TOTP not, with only two special cases (federated identity + possession,
   and the experimental passkey + UV flag), and gives RFC 8176 `amr` for free.
2. AES-GCM column encryption with AAD `table:column:row`, per-purpose random HMAC keys stored
   encrypted under one master key, and a check-value row that detects a wrong key
   (`encryption_aad.go`, `sql_provider_encryption.go:707-736`). For cookied: TOTP secrets with
   row-bound AAD; recovery codes as keyed HMACs (high entropy, about 157 bits, so no argon2 needed);
   short one-time codes (8 characters, about 39 bits) as keyed HMACs too, which rely on the secret
   HMAC key, the 5-minute expiry and online attempt limits instead of on their entropy.
3. Single-use rows with timestamped `consumed_*` / `revoked_*` columns (time + IP) and an atomic
   `UPDATE ... WHERE consumed IS NULL AND revoked IS NULL` that must affect exactly one row (Authelia
   does this for one-time codes and recovery codes; its reset-token `UPDATE` checks only `consumed`,
   section 3). For cookied, use it for reset tokens, one-time codes and recovery codes, with the
   expiry check in the same `WHERE`; put a **revoke link** in every email.
4. Recovery-code regeneration as one transaction under a per-user lock row; plaintext returned once;
   email on generation and on each use.
5. TOTP: pending secret kept server-side with a 10-minute expiry until a confirming code arrives; the
   enrollment code's step goes into the replay history; a UNIQUE index makes replay checks race-safe.
6. Response padding to the moving average of successful durations plus jitter, for login and
   reset start; it complements cookied's decoy hash.

**(b) Weak, bug-prone, or not to copy**

- Email alone takes over a 2FA account by default (section 8): 2FA management is guarded only by
  email possession, TOTP registration silently overwrites, and `require_second_factor` is false.
  cookied's re-authentication should require the strongest enrolled factor.
- No session revocation on password change or reset, although per-user session lookup exists.
- The regulator ignores second-factor and change-password failures; per-account 2FA attempts are
  unlimited across IPs; buckets are in-memory. Meanwhile the per-user ban is a cheap, indefinite
  lockout that also blocks passkey logins.
- Reset as JWT + DB row: double machinery, token in the URL query, and a session flag without its
  own expiry. A random token stored hashed is simpler.
- `skip_second_factor` has no recency check. IP binding of codes and elevations breaks on mobile
  networks, yet the code is not bound to the session.
- TOTP replay as an exact-match HMAC set, never pruned (nor are `one_time_code`,
  `identity_verification`). `last_used_step` with `step <= last` rejected is simpler and stronger.
- Session saves in a `defer` with errors only logged (passkey and WebAuthn POST): a success
  response may not have been persisted.
- Redundant crypto: one-time codes are HMAC'd *and* encrypted *and* compared again; WebAuthn public
  keys are encrypted. HMAC inputs are concatenated without length prefixes (harmless only thanks to
  the extra `username = ?` filter).
- No default password policy; BE/BS/UV flags never refreshed; AMR hardware flag from unsigned
  client data.

**(c) Size and suitability.** About 10.5k lines of non-test Go in the files read (handlers,
middlewares, session, regulation, totp, webauthn, models), plus about 1.5k lines of the
4k-line SQL storage layer, excluding OIDC, authz, LDAP, Duo and the generated msgpack code. The
code is heavily entangled: fasthttp `AutheliaCtx`, a provider bag, the config schema, multi-domain
cookies, per-resource policy levels, and external user backends. **Score 2/5**: a strong source of
individual mechanisms (encryption with AAD, AMR-derived levels, single-use rows, recovery codes),
but its forward-auth architecture and its email-rooted re-authentication are not a model to
translate wholesale.
