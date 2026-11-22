# Discourse: authentication design notes

Read at commit `ba3bd0d0` (2026-11-20) of https://github.com/discourse/discourse, on 2026-11-22, by a
Claude Opus 5.5 subagent, for the survey in [README.md](README.md). Paths are relative to the clone
(`~/cloned/discourse`). Claims marked "(unverified)" come from documentation or inference instead
of code that was read.

Stack: Ruby on Rails, PostgreSQL, Redis (server-side session store, rate limits). WebAuthn is verified
by hand-written code on top of the `cbor` and `cose` gems; TOTP uses `rotp` 6.4.0.

## 1. Data model

- **Password**: `user_passwords`, one row per user (app/models/user_password.rb:76-92): PBKDF2-HMAC-SHA256,
  600 000 iterations, 32-byte hex hash (config/application.rb:159-160), salt `SecureRandom.hex(16)`, a PHC-like
  `password_algorithm` string (user_password.rb:5-6), and `password_expired_at` (an admin can force a reset;
  logging in with the expired password returns `reason: "expired"`, app/controllers/session_controller.rb:401-404).
- **TOTP**: `user_second_factors` rows with `method=1`; `data` = Base32 secret **in plaintext**; `enabled`,
  `name`, `last_used` (app/models/user_second_factor.rb:48-66). At most 50 per user.
- **Recovery codes**: same table, `method=2`, one row per code, `data` = JSON `{salt, code_hash}`
  (app/models/concerns/second_factor_manager.rb:244-299).
- **WebAuthn**: `user_security_keys` (app/models/user_security_key.rb:31-58): `credential_id` (base64, UNIQUE),
  `public_key` (base64 COSE), `factor_type` (0 second factor, 1 passkey, 2 unused), `enabled`, `name`,
  `last_used`. **No sign count, transports, AAGUID or BE/BS** (db/migrate/20190904104533_create_user_security_keys.rb:7-12).
  WebAuthn `user.id` = `users.secure_identifier` = `SecureRandom.hex(20)`, UNIQUE (app/models/user.rb:1993-1998).
- **Email tokens** (signup, reset, email login, email change in one table): `email_tokens.token_hash` =
  unsalted SHA-256 of `SecureRandom.hex` (128 bits), UNIQUE; `scope`, `email`, `confirmed`, `expired`
  (app/models/email_token.rb:20-25, 98-121).
- **Email codes** (newer, behind the "upcoming change" `enable_local_logins_via_code`): `email_login_codes` with
  `code_hash` = HMAC-SHA256(secret_key_base, 6-digit code), `attempts`, `expires_at`, `consumed_at`, `purpose`
  (app/models/email_login_code.rb:7-48).
- **Sessions**: `user_auth_tokens` (app/models/user_auth_token.rb:296-321): `auth_token`, `prev_auth_token`
  (each UNIQUE), `auth_token_seen`, `seen_at`, `rotated_at`, IP, user agent, impersonation columns. Token =
  `SecureRandom.hex(16)`, stored as `SHA1.base64digest(token + secret_key_base)` (lines 220-222): peppered,
  not an HMAC. At most 60 sessions per user; the oldest are deleted (lines 285-293).
- **Server session**: Redis keys under a random id kept in the Rails cookie session, fixed 1-hour TTL
  (lib/server_session.rb; lib/freedom_patches/request_server_session.rb:4-7). Holds WebAuthn challenges,
  staged TOTP secrets, the trusted-session flag and step-up challenges.
- **Audit**: `user_auth_token_logs` (action, hashed token, IP, user agent, path) and `user_histories`.

## 2. Login state machine

There is **no partial-login state**. `POST /session` carries `login`, `password` and, when needed,
`second_factor_token` + `second_factor_method`, all verified in one request (session_controller.rb:369-424).
Without a second factor the response is a failure payload listing the enabled methods plus, for security
keys, a freshly staged challenge and credential ids (lines 894-907); the client re-POSTs password and code
together (client side unverified). So nothing can be fixated or skipped; the password is hashed again on
every 2FA attempt; the "second factor required" answer confirms the password (inherent to two-step login).
The client picks `second_factor_method` (1 TOTP, 2 backup code, 3 security key, 4 passkey-as-2FA); the
server checks it is enabled for the user (second_factor_manager.rb:126-132, 172-184).

`log_on_user` always creates a new token row and cookie (lib/auth/default_current_user_provider.rb:284-306),
so `_t` cannot be fixated. The Rails session (holding `server_session_id`) is reset only on logout
(session_controller.rb:835), not on login. Nothing rotates on a privilege change.

Cookie `_t`: Rails encrypted cookie with `{token, user_id, username, trust_level, issued_at}`, HttpOnly,
Secure if `force_https`, SameSite from the hidden setting `same_site_cookies` (default Lax), persistent
(if `persistent_sessions`, default true) for `maximum_session_age` (default 60 days)
(default_current_user_provider.rb:327-347, 514-523; config/site_settings.yml:1021-1027, 3134-3143).

### The rotating session token scheme

1. Lookup accepts the current or the previous hash (user_auth_token.rb:150), tolerating in-flight requests
   with the old cookie and lost `Set-Cookie` responses.
2. The first presentation of the current token sets `auth_token_seen` via
   `UPDATE … WHERE id AND auth_token = token` (lines 192-204).
3. After a request, `refresh_session` rotates if the token was seen and rotated over 10 minutes ago, or is
   **unseen** and rotated over 1 minute ago (the new cookie apparently did not arrive)
   (default_current_user_provider.rb:252-279).
4. `rotate!` is one guarded UPDATE: `prev := CASE WHEN seen THEN current ELSE prev END`, new current,
   `seen := false`, `WHERE id AND (auth_token_seen OR rotated_at < now − 30 s)` (user_auth_token.rb:243-263).
   Concurrent requests thus cause at most one rotation; the losers set no cookie.
5. If the prev token arrives after the current one was seen, and the rotation is over 1 minute old,
   `seen` is reset so the next request rotates urgently and resynchronizes the old token's holder (lines 171-190).
6. Expiry slides with `rotated_at` (line 11); there is no absolute lifetime.

**Stolen-token detection: none.** Both holders of a copied token are accepted; step 5 may log one of them
out, but nothing revokes the session or alerts anyone, and those log rows exist only with the hidden
`verbose_auth_token_logging` (lines 58-60, 181-189). (The spec "keeps prev token valid for 1 minute after
it is confirmed" actually shows it valid 10 minutes later, spec/models/user_auth_token_spec.rb:273-289.)
Rotation only kills a copied-but-unused cookie after the real client's next two seen-rotations (10–20
minutes of activity).

**Adopt instead of a fixed per-session secret? No.** It costs a write per active session every 10 minutes
(with system-versioned tables, a history row too; `rotate` is always logged, user_auth_token.rb:269),
`Set-Cookie` on ordinary responses, and subtle concurrency rules, for no theft detection. Real detection
needs refresh-token-family semantics (reuse revokes the session), which lost cookies and multiple tabs
make prone to false positives (unverified as Discourse's reason).

**Suspicious login** (staff only): a job checks whether the new IP geolocates within 100 km of any previous
IP in `user_auth_token_logs`; if not, it logs `suspicious` and emails the user (user_auth_token.rb:83-98,
133-140; app/jobs/regular/suspicious_login.rb).

## 3. Forgot password / reset by email

- Token: 128 bits, SHA-256 stored, valid 48 h (`email_token_valid_hours`) (email_token.rb:12-25).
- Invalidation: a new token expires the user's older ones of the same scope (email_token.rb:27-33); a
  password change expires all email tokens and destroys all sessions (user.rb:2152-2163). **Login and email
  change do not**: lib/email_updater.rb never expires tokens, and `EmailToken.confirm` writes `token.email`
  back as the primary email (email_token.rb:58-63). So after an email change, a live reset link sent to the
  *old* address works and switches the primary email back (from reading; not tested).
- Single use, but only sequentially: GET uses `confirmable` (no consumption) and stores `password-<token> →
  user_id` in the server session; PUT calls `EmailToken.confirm` (consumes, and activates the account),
  which works from any browser, even one that never opened the link. Retries after a validation error
  work only from a server session holding that entry, i.e. one that ran the GET or the first PUT
  (users_controller.rb:2205-2229). `confirm` selects the unconfirmed token, then updates it without a lock
  or an `unconfirmed` predicate, so two concurrent PUTs can both succeed (email_token.rb:51-56).
- **The reset page demands the second factor** (TOTP, backup code or security key). Success is remembered as
  `second-factor-<token>` so a retry after a rejected password burns no second TOTP step
  (users_controller.rb:964-985). The check runs after `EmailToken.confirm` has already consumed the token,
  written its email as primary and activated the account (lines 959-967), so a failed second factor does
  not undo those. Passkey-only users get no 2FA check (second_factor_manager.rb:88-94). 2FA stays enabled.
- Afterwards: all sessions destroyed, CSRF token reset, `change_password` history row, user **logged in**
  (users_controller.rb:994-1017, 1071-1083). Bug: sessions are destroyed *before* `@user.save` validates the
  password (line 998), so a rejected password still logs out everywhere.
- Enumeration: with `hide_email_address_taken` (default true) only an email is accepted and `user_found`
  is omitted (session_controller.rb:730-756). Rate limits still leak it: 6/day for a known account vs.
  5/hour for an unknown login (lines 744-749, 1622-1628), so the 6th request in an hour differs.
- Newer code path: 6-digit emailed code; HMAC'd; 5 attempts counted atomically (`UPDATE … WHERE attempts <
  max RETURNING`); 10 minutes; atomic `consume!`; one live code per email and purpose; bound to the
  requesting browser via `server_session[:password_reset_code]`; success mints a normal reset token
  (email_login_code.rb:24-90; session_controller.rb:761-782, 1630-1643).
- Email-link login also demands the second factor (session_controller.rb:500-530).

## 4. Change password (while logged in)

Absent as a distinct flow: "Change password" posts to `/session/forgot_password`
(frontend/discourse/app/models/user.ts:1520-1525), i.e. the email reset; no current-password form. Any
change destroys all sessions and expires email tokens (user.rb:2152-2163); no notification email. Policy:
≥10 characters (≥15 for admins), not the username/name/email/current password, not in a 100k common-password
list, ≥6 distinct characters, ≤200 (lib/validators/user_password_validator.rb; lib/common_passwords.rb). No
HIBP, no zxcvbn. Rehash on login when the algorithm string differs (user_password.rb:32-39, 65-73). Hash
compared with `!=` (line 35).

## 5. TOTP

- Secret `ROTP::Base32.random` (160 bits by default, unverified), staged in the server session for 1 h;
  the row is created only after a code verifies (users_controller.rb:1705-1718, 1829-1855). The staged
  secret is not deleted, and enrollment verifies without `after:`, so the enrollment code works once more at login.
- Window ±30 s, i.e. 3 steps (second_factor_manager.rb:4, 46-53).
- Replay: per-row `last_used`, checked with `after:`, storing the **later of now and the matched step**, so
  a code accepted early through drift cannot be reused (lines 44-59). Not atomic under concurrency.
- Limits: 6/min per IP and per username (application_controller.rb:654-662). No longer window, no lockout:
  with the password, 8 640 guesses/day, about 2.6 %/day success.
- Disabling one TOTP keeps its secret (`enabled=false`, users_controller.rb:1886-1895).

## 6. WebAuthn

- Library: none; hand-written checks plus `cose`/`cbor` (lib/discourse_webauthn/).
- Challenge: `SecureRandom.hex(30)` (its ASCII bytes are the challenge), in the server session under
  `staged-webauthn-challenge-<user id or empty>`, 5-minute TTL (lib/discourse_webauthn.rb:18, 78-84, 137-139).
  One slot per session and user; cleared only after a **successful assertion**
  (authentication_service.rb:118-119), not after registration or a failure.
- Registration options. Security key: `attestation: "none"`, `userVerification: "discouraged"`, no
  resident-key option, `excludeCredentials` = the user's 2FA keys
  (frontend/discourse/app/components/modal/second-factor-add-security-key.gjs:84-113). Passkey:
  `requireResidentKey: true`, `userVerification: "required"`, `excludeCredentials` = the user's passkeys only
  (frontend/discourse/app/components/user-preferences/user-passkeys.gjs:36-67). Both: ES256, EdDSA, ES384,
  ES512, PS256/384/512, RS256 (discourse_webauthn.rb:7-16); `user.id` = `secure_identifier`; no
  `authenticatorAttachment`.
- Registration verifies type, challenge, origin (exact match with `Discourse.base_url_no_prefix`), rpIdHash
  (hostname), UP, UV for passkeys, algorithm, `fmt == "none"` only (packed/fido-u2f are listed, then rejected
  by `|| fmt != "none"`), credential id unused (registration_service.rb:12-120). Not checked: AT flag,
  credential-id length, extensions.
- Assertion verifies: credential enabled, its `factor_type` matches the ceremony, owner = identified user or
  `userHandle` = `secure_identifier`, type, challenge, origin, rpIdHash, UP, UV **only for stored passkeys**,
  signature (authentication_service.rb:23-109). Omitted: sign count, BE/BS, extensions, topOrigin.
- **Passkey vs security key**: same table, `factor_type` column; UV policy follows the stored type, not the
  client. **Passkey login skips the second factor** (session_controller.rb:430-458). With
  `allow_passkeys_for_2fa` (default false), the shared server check accepts a passkey as the second factor
  everywhere it runs (login, email login, reset, step-up), but only the step-up page offers one in the UI
  (second_factor_manager.rb:81-94, 156-161, 172-184).
- Conditional UI: yes (frontend/discourse/app/lib/webauthn.js:119-154).
- 50 keys per user; deleting the last passkey is refused without a password or OAuth account
  (users_controller.rb:1790-1804). `passkey_login` is not rate-limited.

## 7. Recovery codes

10 × `SecureRandom.hex(16)` (128 bits), each with its own salt and PBKDF2-SHA256 ×64 000
(second_factor_manager.rb:244-299), so one attempt costs up to 640 000 iterations. Shown once, on
regeneration, which needs a trusted session and deletes the old codes (users_controller.rb:1699-1703).
Single use via `enabled=false`, not atomic (line 286). Excluded from step-up 2FA by default
(lib/second_factor/auth_manager.rb:160-172); not counted for `enforce_second_factor` (second_factor_manager.rb:92-94)
yet still gating login when left as the only factor.

## 8. Re-authentication ("sudo mode")

- **Trusted session** (`confirm_session`): the password **or** a passkey assertion sets
  `server_session["confirmed-session-<uid>"]` for a fixed, never-extended 1 hour (users_controller.rb:2343-2378).
  TOTP and security keys cannot satisfy it; it is bound to the Rails session, not the auth-token row;
  accounts younger than 5 minutes are trusted without it (lines 1901-1903, 2384-2386). Required for all 2FA
  and passkey enrollment/removal (lines 76-88), listing factors, `remove_password`. Not for email change,
  session revocation or passkey renaming.
- **Step-up 2FA** (`SecondFactor::AuthManager`): the action stores its parameters server-side under a random
  nonce (with callback method/path, allowed methods, target user, time); the user completes 2FA at
  `/session/2fa`; the request is re-sent with only `second_factor_nonce`, and the server executes the
  **stored** parameters. 5-minute expiry, deleted on use, one per server session (auth_manager.rb:123-229;
  session_controller.rb:647-718). Used for granting admin, confirming a new email, DiscourseConnect provider.

## 9. Rate limiting / lockout

Redis sliding log per key in atomic Lua, failing open on `Redis::ReadOnlyError` (lib/rate_limiter.rb:80-136).
Login 30/h and 6/min per IP (session_controller.rb:1533-1547); 2FA 6/min per IP and per username; forgot
password 6/h and 3/min per IP, 6/day per account; email login also per user; bad cookies 10/min per IP
(default_current_user_provider.rb:143-171). **No per-account limit on password guesses** and no lockout:
legitimate users are never locked out, but distributed guessing is limited only per IP. An attacker can
exhaust a user's reset quota (6/day). No timing equalization: an unknown user returns before any PBKDF2
(session_controller.rb:383-407), a timing oracle for registered emails.

## 10. Audit log and notifications

- `user_auth_token_logs`: `generate`, `rotate`, `suspicious` always; destroy/miss/seen only in verbose mode;
  pruned after the session max age except `generate`/`suspicious` (user_auth_token.rb:224-235).
- `user_histories`: `change_password` on reset (users_controller.rb:1009-1013), staff disabling 2FA
  (app/services/staff_action_logger.rb:861), impersonation. Absent: failed logins, the user's own factor changes.
- Emails: reset, email login, admin login, suspicious login (staff), "second factor disabled" only when all
  factors are removed at once (users_controller.rb:1857-1869), old-address confirmation/notification on email
  change (lib/email_updater.rb:76-89, 132-139). None for password change, new factor or passkey.

## 11. Verdict

**(a) Best ideas, most valuable first**

1. **Reset and magic-link login demand the existing second factor**, never downgrade it, and remember
   "2FA passed for this token" so a rejected password can be retried without another code
   (users_controller.rb:964-985); plus one model hook that kills all sessions and email tokens on any
   password change (user.rb:2152-2163).
2. **Step-up 2FA with server-stored action parameters**: a generic wrapper (≈250 lines) where the repeated
   request carries only a nonce, so the user cannot alter what they approved.
3. **The email-code record** (`email_login_codes`): keyed hash, atomic attempt counter and consumption,
   short expiry, one live code per purpose, bound to the requesting browser.
4. **One WebAuthn table with `factor_type`**, UV enforced from the stored type, passkey login counted as
   multi-factor, last-credential deletion guard.
5. **No partial-login state**: password and second factor verified together; nothing to bind or expire,
   at the cost of one password hash per 2FA attempt (fine with a bounded argon2 queue).
6. TOTP staged outside the database until verified; the replay guard stores the later of now and the
   matched step.

**(b) Weak, or not to copy**

- Token rotation (§2): complexity and writes without theft detection.
- Login timing oracle; no per-account password limit; 2FA limited per minute only.
- WebAuthn: no sign count/BE/BS/transports/AAGUID stored; registration challenge reusable; one challenge
  slot for all ceremonies.
- Recovery codes cost N PBKDF2 runs per attempt; non-atomic consumption of recovery codes, email tokens
  and TOTP steps.
- Trusted session: re-auth by password or passkey only (not TOTP or security key), keyed by the Rails
  session, 5-minute new-account bypass; email change needs no re-auth and does not expire reset tokens, and
  confirming one rewrites the primary email, even if the second factor then fails.
- `enforce_second_factor` only redirects HTML GETs; JSON/XHR are exempt (application_controller.rb:913-937).
- Sessions destroyed before password validation on reset; plaintext TOTP secrets kept after disabling.

**(c) Size, entanglement, suitability**

Roughly 4 000–4 500 lines of Ruby (≈2 800 in models/lib, ≈1 200 spread through the 1 656-line
SessionController and 2 411-line UsersController), plus front-end ceremony code. Heavily entangled:
ActiveRecord callbacks do security work; Rails' encrypted cookies and session, Redis, SiteSetting toggles,
jobs, MessageBus and plugin hooks appear on nearly every path; SSO, API keys and impersonation share the
same provider and controllers. **Score 2/5**: several flows are worth porting one by one, but the code is
too scattered and has too many gaps (timing, rate limits, WebAuthn state) to be THE reference.
