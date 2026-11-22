# django-allauth: authentication design notes

Read at commit `6e86dee` (2026-11-20) of https://codeberg.org/allauth/django-allauth, on 2026-11-22,
by a Claude Opus 5.5 subagent, for the survey in [README.md](README.md). Paths are relative to the
clone (`~/cloned/django-allauth`). Claims marked "(unverified)" come from documentation or inference
instead of code that was read.

Stack: Python/Django. Sessions, password hashing, the reset-token HMAC and `login()` come from
Django itself (not in the clone, so those claims are marked unverified). WebAuthn uses `fido2`
(`pyproject.toml:56`, `>=1.1.2,<3`); I checked library behaviour against a local fido2 2.2.1.

## 1. Data model

- **Password**: Django's `user.password` (PHC-like hasher string). allauth adds no column.
- **All second factors share one table**: `mfa_authenticator(id, user_id, type, data JSONB,
  created_at, last_used_at)` (`allauth/mfa/models.py:24-50`). `type` is one of `recovery_codes`,
  `totp`, `webauthn`. The only constraint is a partial unique index on `(user, type)` for
  `type IN ('totp','recovery_codes')` (`models.py:39-49`, `migrations/0003`). There is no
  credential-ID column, index or uniqueness constraint.
  - TOTP: `data = {"secret": encrypt(b32secret)}` (`totp/internal/auth.py:96`).
  - Recovery codes: `data = {"seed": encrypt(hex), "used_mask": int}`, optionally with
    `"viewed_at"` and `"migrated_codes"` (`recovery_codes/internal/auth.py:31-34`).
  - WebAuthn: `data = {"name", "credential": <the client's whole RegistrationResponse JSON>}`
    (`webauthn/internal/auth.py:198-201`), re-parsed on every use (`auth.py:215-218`).
- **Encryption**: `DefaultMFAAdapter.encrypt/decrypt` are the identity function ("This hook can be
  used to encrypt those", `mfa/adapter.py:106-116`). So by default the TOTP secrets and the
  recovery seeds are stored **in plain text**. No key management is offered.
- **Email**: `account_emailaddress(user, email, verified, primary)`, unique on `(user, email)`, at
  most one primary per user, optionally a unique *verified* email (`account/models.py:43-61`).
  Verification links are stateless by default (`EMAIL_CONFIRMATION_HMAC=True`,
  `signing.dumps(email_address.pk, salt)`, `models.py:198-218`); the legacy table stores a
  plain-text random key (`models.py:153-169`).
- **Reset tokens / login codes / reset codes**: no table. Tokens are a stateless HMAC (section 3);
  codes sit *in plain text in the session* (`code_verification.py:38-60`), which is server-side only
  because the docs rule out Django's signed-cookie session backend, whose data the client can read
  (`docs/installation/quickstart.rst:218-221`); no code enforces this.
- **Sessions**: Django sessions, plus the optional `usersessions_usersession(user, session_key
  unique, ip, user_agent, created_at, last_seen_at, data)` for "list/end my sessions"
  (`usersessions/models.py:101-125`).
- **Audit log**: absent (only signals, section 10).

## 2. Login state machine

- **Pending login = a serialized `Login` object in the session (server-side, see section 1)**
  under the key `account_login` (`account/internal/stagekit.py:14,65-67`). It holds `user_pk`,
  `email_verification`, `signup`, `redirect_url`, `email`, `phone`, `signal_kwargs`,
  `initiated_at`, and a `state` dict (`account/models.py:287-309`). No password hash, so a password
  change during the window does not kill a pending login.
- **Lifetime**: `LOGIN_TIMEOUT` = 15 min from `initiated_at`, checked on every unstash
  (`stagekit.py:57-59`, `app_settings.py:594-600`). Bound to the browser only by the session cookie.
- **Stages**: an ordered list of classes from `adapter.get_login_stages()`: `LoginByCodeStage`,
  `PhoneVerificationStage`, `EmailVerificationStage`, `mfa.AuthenticateStage`, `mfa.TrustStage`,
  `PasskeySignupStage` (`account/adapter.py:873-887`). `LoginStageController.handle()` runs every
  stage not yet marked handled. Each stage returns `(response, continue)`. A response stashes the
  login and redirects; `continue=False` clears it; `(None, True)` marks the stage handled
  (`account/stages.py:117-144`). State per stage lives in `state["stages"][key] = {handled, data}`
  plus `state["stages"]["current"]` (`stages.py:34-38,81-89`).
- **Anti-skip**: stage views are wrapped in `login_stage_required`, which only admits a request
  when the stashed `current == stage_key` (`stages.py:66-79`, `internal/decorators.py:23-37`).
  `django_login()` is only reached in `resume_login()` after `ctrl.handle()` returns no response
  (`flows/login.py:128-144`), i.e. after every stage has been handled. "First factor OK" is
  therefore only "a Login is stashed in an anonymous session".
- **MFA stage trigger**: the stage runs only if the user has TOTP or WebAuthn (recovery codes
  alone do not count). It is skipped after a passwordless WebAuthn login or when the browser is
  trusted (`mfa/stages.py:28-39`).
- **Choice among factors**: a single page. One `code` field is tried against *every*
  non-WebAuthn authenticator (TOTP and recovery codes), with a WebAuthn button next to it
  (`mfa/base/forms.py:25-45`, `base/views.py:62-90`).
- **"Authentication records"**: a second session list, `account_authentication_methods`, of
  `{method, at, …extras}` (e.g. `{"method":"mfa","type":"totp","id":1,"reauthenticated":true}`),
  keyed to one user id; an entry does *not* mean the user is signed in (`flows/login.py:20-89`).
  It drives reauth recency, "did the user log in with a passkey", and "is login-by-code required"
  (`adapter.py:1000-1018`).
- **Session ID rotation**: `adapter.login()` → `django.contrib.auth.login()` (`adapter.py:591-609`),
  which cycles the session key (Django behaviour, unverified). The key is *not* rotated when the
  first factor succeeds. The records survive the rotation.
- **Trusted browser** (optional, `MFA_TRUST_ENABLED`): a `Signer`-signed cookie holding a list of
  `(fingerprint, at)`. The fingerprint is `salted_hmac(pk | password hash | each authenticator's
  pk, type, seed)` (`mfa/internal/flows/trust.py:21-36,58-78`), so any password or authenticator
  change invalidates every trust. Default age 14 days (`mfa/app_settings.py:153-157`). Nothing is
  stored server-side, so a single trust can't be listed or revoked.

## 3. Forgot password / reset by email

- **Token**: Django's `PasswordResetTokenGenerator`, i.e. HMAC(SECRET_KEY, pk, password hash,
  last_login, timestamp, the user's email field) (unverified). allauth appends the sorted set of all
  the user's email addresses (`account/forms.py:32-42`). The link is `{uid}-{token}`
  (`flows/password_reset.py:101-111`), where `uid` is the pk in base36 for an integer pk, in hex for
  a UUID pk, and as `str(pk)` otherwise (`account/utils.py:257-269`). It is not stored. The expiry
  is Django's `PASSWORD_RESET_TIMEOUT` (default 3 days, unverified).
- **Single use / invalidation**: implicit, through the hashed inputs. The token dies on a password
  change (so after use), on *any* login (`last_login`), and on any change to the email set. Newer
  tokens do **not** invalidate older ones.
- **Referer hygiene**: a valid key is moved from the URL into the session, followed by a redirect
  to `…/set-password/` (`views/_password_reset.py:139-149`).
- **Enumeration**: `PREVENT_ENUMERATION=True` by default (`app_settings.py:44-45`). An unknown
  address gets one "unknown account" email instead of an error (`password_reset.py:96-98`), and a
  known address gets one reset email per matching user (`password_reset.py:100-122`), so both paths
  send one email synchronously unless several accounts share the address (timing equality
  unverified). Limits: `20/m/ip,5/m/key(email)`
  on requests (`views/_password_reset.py:57-64`), `20/m/ip` on the key view.
- **After the reset** (`password_reset.py:40-63`): the `login_failed` limits of all the user's
  addresses are cleared; a signal and a notification email (only if `EMAIL_NOTIFICATIONS`, default
  **False**) are sent. `LOGIN_ON_PASSWORD_RESET` defaults to False; if enabled, the login goes
  through `perform_login()` with the record `method="password_reset"`, so **all stages, including
  MFA, still apply**: a reset does not bypass 2FA, and the authenticators are kept. Other sessions
  die through Django's session-auth-hash check (unverified); the trust cookie dies because its
  fingerprint includes the password hash.
- **Reset by code** (alternative): an 8-letter code (~34.6 bits, alphabet `BCDFGHJKLMNPQRSTVWXZ`,
  `core/internal/cryptokit.py:16-39`), kept in plain text in the session, with 3 attempts and a
  3-minute timeout (`code_verification.py:62-77`, `app_settings.py:531-536`).
  Confirming the code also marks the email as verified (`password_reset_by_code.py:56`).
  **Bug**: the property `PASSWORD_RESET_BY_CODE_FORMAT` reads the setting
  `ACCOUNT_PASSWORD_RESET_BY_CODE_CODE_FORMAT` (`app_settings.py:633-639`), while the docs name it
  `ACCOUNT_PASSWORD_RESET_BY_CODE_FORMAT` (`docs/account/configuration.rst:187`), so a configured
  format is silently ignored.

## 4. Change password (while logged in)

- The current password is required: `user.check_password(oldpassword)` (`account/forms.py:595-599`).
  The limit is `change_password: 5/m/user` (`app_settings.py:302`). *Setting* a first password
  (for social-only or passkey-only accounts) instead requires reauthentication
  (`views/_password_change.py:81-85`).
- Other sessions: `LOGOUT_ON_PASSWORD_CHANGE=False` by default. In that case
  `update_session_auth_hash()` keeps the current session (`flows/password_change.py:45-55`), and the
  other sessions fail Django's hash check (unverified). `usersessions` re-registers the current
  session (`usersessions/signals.py:22-25`).
- A notification email `password_changed` is sent, but only if `EMAIL_NOTIFICATIONS`
  (`password_change.py:23`, `adapter.py:944`).
- Policy: Django `AUTH_PASSWORD_VALIDATORS`. Only if none are configured, a minimum length of 6
  (`app_settings.py:271-280`, `adapter.py:421-432`). There is no HIBP or zxcvbn check (absent).
  Rehash-on-login is Django's `check_password` (unverified).

## 5. TOTP

- **Secret**: 20 random bytes in base32 (`totp/internal/auth.py:25-27`). SHA-1, 6 digits, 30 s
  (`mfa/app_settings.py:66-78`). The algorithm is hand-written (`auth.py:50-65`).
- **Enrollment**: the pending secret is kept in the session (`auth.py:22,30-36`) and regenerated
  on every unbound GET (`totp/forms.py:25`). The user confirms with a code (`forms.py:27-34`);
  then `TOTP.activate()` saves `encrypt(secret)` and auto-creates recovery codes
  (`totp/internal/flows.py:19-43`). Enrollment requires reauth and a verified email
  (`internal/flows/add.py:17-29`). The enrollment code is not marked as used.
- **Window**: `TOTP_TOLERANCE=0` by default, i.e. only the current step (`app_settings.py:102-107`,
  `auth.py:43-47`).
- **Replay**: `cache.add("allauth.mfa.totp.used?user=…&code=…", ttl = period × (2·tol+1))`
  (`auth.py:111-118`). It is keyed on the code value, not the time step, and it lives only in the
  Django cache: with the default per-process `LocMemCache` it doesn't hold across workers
  (`docs/common/rate_limits.rst:64-74`).
- **Attempts**: `check_rate_limit` is the `login_failed` action with key `mfa-auth-user-{pk}`, so
  `5/300s` per user plus `10/m/ip` (`mfa/base/internal/flows.py:68-80`,
  `account/app_settings.py:287-291`).
- Comparison: `secrets.compare_digest` after stripping punctuation/whitespace and lowercasing
  (`core/internal/cryptokit.py:42-65`).

## 6. WebAuthn

- **Library**: `fido2.server.Fido2Server`. RP ID = `request.get_host()` without the port
  (`mfa/adapter.py:149-154`, `webauthn/internal/auth.py:56-63`); a setting can disable the origin
  check (`auth.py:60-61`).
- **Challenge**: generated by fido2 (32 random bytes, local `fido2/server.py:74-82`). It is stored
  in the session under `mfa.webauthn.state`, **one slot shared by registration and
  authentication** (`auth.py:35,44-53`). It is overwritten by each begin and cleared only on
  success (`auth.py:106,182`). There is no expiry other than the session's (fido2 `timeout=None`).
- **Registration options** (`auth.py:73-93`):
  - `user.id` is the user's primary key as a string (`mfa/adapter.py:156-161`), not a random handle.
  - `excludeCredentials` holds the user's existing credentials.
  - For passkeys: `residentKey=required` and `userVerification=required`. For security keys:
    `residentKey=discouraged` and `MFA_WEBAUTHN_USER_VERIFICATION` (default `preferred`).
  - Extension `credProps`; no `authenticatorAttachment`; attestation is fido2's default (none, not
    verified); `pubKeyCredParams` = everything fido2 supports (local `server.py:148-155`).
  - In the HTML flow the server always begins as non-passwordless (`webauthn/views.py:50`); the JS
    rewrites `authenticatorSelection` client-side (`static/mfa/js/webauthn.js:13-22`) and the form
    then enforces the UV flag (`webauthn/forms.py:52-55`).
- **Login verification**: fido2 checks the type, origin (must match the RP ID), challenge, RP ID
  hash and UP, and checks UV only if the state says `required` (local `server.py:347-366`).
  Passkey login extracts `userHandle` → user pk (`auth.py:159-168`), verifies against that user's
  credentials, then requires the UV flag (`forms.py:99-103`). The rate limit is `10/m/ip`, with no
  per-user limit by design: an attacker controls which user is named (`forms.py:90-97`,
  `mfa/app_settings.py:36-40`). **The sign count, BE/BS flags and transports are never updated or
  checked** (no references in `allauth/mfa`); only their registration-time values survive, inside
  the stored registration blob (`auth.py:214-218`). Credential lookup parses every one of the user's
  registration blobs (twice in `get_credentials`, `auth.py:115-118`).
- **Passkey vs security key**: same table, same `type="webauthn"`. The only marker is the
  client-reported `clientExtensionResults.credProps.rk` (`auth.py:220-227`), which is used for
  display only (`templates/mfa/webauthn/authenticator_list.html:31-35`). Any discoverable
  credential that returns a `userHandle` with UV can be used for passwordless login, including one
  registered "as a security key" on a platform that makes discoverable credentials anyway
  (inference).
- **A passkey login skips TOTP**: `post_authentication(..., passwordless=True)` records
  `{method:mfa, type:webauthn, passwordless:true}`, and `AuthenticateStage` skips when it sees
  that record (`webauthn/internal/flows.py:107-120`, `mfa/stages.py:35-36`). The email-verification
  and login-by-code stages still apply.
- **Passkey signup** (`MFA_PASSKEY_SIGNUP_ENABLED`): the user is created with an unusable password
  (`adapter.py:376-379`) and `login.state["passkey_signup"]=True` (`flows/signup.py:114-115`);
  mandatory email verification by code is required (`mfa/checks.py:13-41`); the last stage
  registers the passkey (`webauthn/views.py:228-261`), without recovery codes or email. An
  abandoned signup leaves a user who has no credential.
- **Conditional UI**: absent (button only, `webauthn.js:60-84`).
- **Naming and deletion**: default names "Master key", "Backup key", "Key nr. N"
  (`mfa/adapter.py:135-147`); no count limit. Removal requires reauth, but
  `can_delete_authenticator()` is consulted only for TOTP (`totp/forms.py:45`), and nothing protects
  the last passkey of a passwordless account. Removing the last non-recovery authenticator also
  deletes the recovery codes (`base/internal/flows.py:18-24`).

## 7. Recovery codes

- **One row per user** holding a 40-byte random seed (`token_hex(40)`) and a `used_mask` bitmask
  (`recovery_codes/internal/auth.py:22-42`).
- **Derivation**: one running HMAC-SHA1 keyed by the hex seed. For code *i*, it appends
  `f"{i:3},"`, takes the first 4 bytes of the digest, reduces them mod 10^8, and zero-pads to 8
  digits (`auth.py:50-67`). The default is 10 codes × 8 digits ≈ 26.6 bits each
  (`app_settings.py:48-60`).
- **Single use**: `@transaction.atomic` plus `select_for_update()` on the row, then the bit is set
  (`auth.py:107-123`). This is race-free.
- **Storage is not one-way**: anyone who has the seed (plain text by default) has every code.
- **Viewing**: `RECOVERY_CODES_SHOW_ONCE=False` by default, so the unused codes can be viewed again
  (after reauth) at any time. `viewed_at` is recorded (`recovery_codes/internal/flows.py:61-79`).
- **Lifecycle**: auto-created with the first TOTP or WebAuthn key, without an email
  (`flows.py:82-108`). Regeneration requires reauth, locks the user row, replaces the row, and
  sends an email (`flows.py:26-58`). Recovery codes are accepted in the same field as TOTP
  codes, both for login and for reauth (`base/forms.py:29-41`).

## 8. Re-authentication ("sudo mode")

- **Recency**: the newest session record that has `reauthenticated: true` and a method in
  `ACCOUNT_REAUTHENTICATION_METHODS` must be younger than `REAUTHENTICATION_TIMEOUT` (300 s)
  (`flows/reauthentication.py:119-134`, `app_settings.py:555-557`). **A fresh login does not
  count** (since 65.20.0, `ChangeLog.rst:227-228`).
- **Factors that satisfy it**: a password (if usable), a code sent to any verified email or
  phone, or MFA (TOTP or recovery code via `mfa_reauthenticate`, or any WebAuthn key, with UV not
  required) (`reauthentication.py:137-166`, `adapter.py:889-933`). If no method is available, the
  result is `PermissionDenied` (`reauthentication.py:65-67`).
- **Where it is required**:
  - MFA changes, by default (`MFA_REAUTHENTICATION_REQUIRED=True`): TOTP add/remove, WebAuthn
    add/remove/rename, recovery-code view/regenerate.
  - Email add/remove/primary, phone change, password *set*, and social connect/disconnect only
    when `ACCOUNT_REAUTHENTICATION_REQUIRED` is set (default False, `app_settings.py:563-565`;
    call sites in `manage_email.py:23,59,83`, `phone_verification.py:180`,
    `socialaccount/internal/flows/connect.py:45,111`).
- **Mechanism**: a `ReauthenticationRequired` exception, caught by middleware
  (`account/middleware.py:30-44,75-76`). That middleware serializes the pending POST into the session
  and *replays* it after reauth (`reauthentication.py:75-100`). The limit is
  `reauthenticate: 10/m/user`, and the password path also goes through `login_failed`.

## 9. Rate limiting / lockout

- **Storage**: the Django cache. Each key holds a sliding-window list of timestamps, guarded by a
  `cache.add` spin-lock (`core/internal/ratelimit.py:46-65,184-231`). GET requests are not limited
  unless the caller asks (`ratelimit.py:255-256`).
- **Keys**: per IP (IPv6 truncated to /64, `ratelimit.py:135-147`, `allauth/app_settings.py:79-86`;
  `X-Forwarded-For` is trusted only with `TRUSTED_PROXY_COUNT`, `httpkit.py:198-221`), per user,
  and per key (sha256 of an arbitrary string, `ratelimit.py:171-177`).
- **Defaults** (`account/app_settings.py:300-325`):
  - `login 30/m/ip`, `login_failed 10/m/ip,5/300s/key`.
  - `reset_password 20/m/ip,5/m/key`, `request_login_code 20/m/ip,3/m/key`.
  - `reauthenticate 10/m/user`, `change_password 5/m/user`; and for MFA, `webauthn_login 10/m/ip`.
- **Failed-password accounting**: the attempt is consumed *before* authenticating and **rolled
  back on success** instead of cleared. The comment says that clearing "would allow an attacker to
  insert periodic successful logins during a brute force" (`adapter.py:794-825`). However, a
  successful MFA code (or TOTP enrollment) calls `ratelimit.clear()`, which deletes every rate of
  the `login_failed` action, **including the shared per-IP bucket**
  (`base/internal/flows.py:80`, `ratelimit.py:303-319`). That is exactly the pattern the comment
  warns about.
- **Bug**: the per-account key is `credentials.get("email", credentials.get("username", ""))`
  (`adapter.py:768-773`). A phone+password login (`LOGIN_METHODS` without username) has only
  `phone`, so **all phone logins share one `"{domain}:"` bucket**: 5 failures per 5 minutes lock
  out every phone+password login site-wide.
- **Legitimate user under attack**: 5 failures per 5 minutes on their email lock their password
  login from every IP. Escape routes: login by code (own limits) or a password reset, which wipes
  the bucket (`password_reset.py:44-48`). The per-user MFA bucket is reachable only after the first
  factor. No CAPTCHA, no device-based exemption.

## 10. Audit log and notifications

- **Audit table**: absent; only Django signals (`account/signals.py`, `mfa/signals.py:12-48`,
  e.g. `authentication_step_completed`, `authenticator_used`, `authentication_failed`), plus
  `session_client_changed` when a session's IP or UA changes (`usersessions/models.py:89-98`).
- **Emails** (all gated by `ACCOUNT_EMAIL_NOTIFICATIONS`, default **False**; each includes the
  time, IP and user agent, `adapter.py:935-959`): password changed / set / reset, email changed /
  deleted, TOTP activated / deactivated, WebAuthn added / removed, recovery codes regenerated,
  social account connected / disconnected.
- **Absent**: a new-sign-in email, an email when a recovery code is used, and an email after a
  failed-MFA streak.

## 11. Verdict

**(a) Best ideas to take, most valuable first**

1. **Login as an ordered stage pipeline over one pending-login record.** The record holds the
   user, `initiated_at`, `current`, and per-stage `{handled, data}`. Only the stage named
   `current` is enterable. The real session is created only after the last stage. This is what
   makes email verification, login-by-code, MFA, trust and passkey enrollment composable
   (`account/stages.py`, `stagekit.py`). In Postgres this maps to a `pending_logins` row with an
   expiry; add the password-hash binding that allauth lacks.
2. **A per-session list of authentication events** (`{method, type, at, reauthenticated,
   passwordless}`), effectively an AMR. Reauth recency, "passkey skips TOTP", and policy
   decisions all read from this single source (`flows/login.py:39-84`). A table keyed by session
   fits a system-versioned schema.
3. **Explicit reauth that a login does not satisfy**, with a short TTL, satisfiable by any enrolled
   factor, and required for all factor management (`reauthentication.py:119-166`).
4. **Rate-limit accounting by "consume, then roll back on success"**, per IP and per account, with
   IPv6 /64 truncation (`adapter.py:794-825`, `ratelimit.py:68-147`). Apply it consistently,
   unlike the MFA path.
5. **A trust or derived-token fingerprint over the password hash and the authenticator set**
   (`trust.py:21-36`). The reset token does the same with the email set (`forms.py:32-42`). Each
   token dies automatically, without bookkeeping, when one of its own inputs changes: the trust on a
   password or authenticator change, the reset token on a password change, a login or an email-set
   change. Neither covers every security change.
6. **Recovery codes in one row with a used bitmask under `SELECT … FOR UPDATE`**
   (`recovery_codes/internal/auth.py:107-123`). This is compact and race-free. But store hashes,
   or encrypt the seed, rather than keeping a plain-text seed.

**(b) Weak, bug-prone, or not to copy**

- **Plain-text secrets by default** (TOTP secret, recovery seed; `mfa/adapter.py:106-116`), and
  recovery codes that can be viewed again. Recovery codes should be one-way, and TOTP secrets
  encrypted with a key from outside the database.
- **Security state in a best-effort cache**: TOTP replay markers and every rate limit. With a
  per-process cache they silently fail. Use Postgres rows (or a unique `(authenticator, time_step)`
  record).
- **WebAuthn bookkeeping is thin**:
  - The raw client JSON is stored and re-parsed on every use, with no credential-ID column or
    unique index.
  - No maintained sign count and no maintained BE/BS flags (only their registration-time values,
    inside the blob).
  - `user.id` is the database pk.
  - The RP ID comes from the Host header.
  - Passkeys and security keys are not distinguished server-side.
  - One challenge slot is shared by registration and authentication.
- **Inconsistencies found in the code**:
  - The MFA path clears the shared per-IP `login_failed` bucket.
  - Phone logins share one per-account bucket (`adapter.py:772`).
  - The reset-code format setting name doesn't match the docs (`app_settings.py:638`).
  - `can_delete_authenticator` is ignored for WebAuthn.
- **Indirection**: adapter hooks, signals, and six login stages times dozens of settings make
  flows hard to follow. Replaying the suspended POST after reauth (`serialize_request`) is clever
  but over-complicated; redirecting back is enough.
- **Defaults**: notifications off, `ACCOUNT_REAUTHENTICATION_REQUIRED` off, no audit table.

**(c) Size, entanglement, suitability**

Non-test, non-migration Python: `mfa` 2.8k lines, `account` 9.6k (much of it email, phone,
signup, forms, views), `core` 1.1k, `usersessions` 0.6k, `headless` 4.8k (a JSON mirror of the
same flows). The core stage, reset, reauth and rate-limit modules total about 1.5k. Everything
leans on Django: sessions, forms as validators, signals, the cache, `PasswordResetTokenGenerator`,
`login()`/`update_session_auth_hash`, messages, templates.

**Suitability as THE reference: 2/5.** The flow design (stage pipeline, authentication records,
reauth) and its edge-case handling are excellent to copy as ideas, but the storage choices
(plain-text JSON blobs, cache-only security state, minimal WebAuthn records) and the heavy Django
coupling make it a poor thing to translate line by line into cookied, a small TypeScript + Postgres
library.
