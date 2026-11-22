# rubygems.org: authentication design notes

Read at commit `6f51e32` (2026-11-22) of https://github.com/rubygems/rubygems.org, on 2026-11-22, by a
Claude Opus 5.5 subagent, for the survey in [README.md](README.md). Paths are relative to
the clone (`~/cloned/rubygems.org`). Claims marked "(unverified)" come from documentation or
inference instead of code that was read.

These gems are not vendored, so their behavior is unverified: `clearance` 2.12.0 (password login,
the remember-token cookie, `sign_out`, `find_by_normalized_email`, `generate_remember_token`),
`webauthn` 3.5.1, `rotp` 6.4.0, `bcrypt`, `pwned` (HIBP), and `rack-attack` 6.8.0.

## 1. Data model

There is no `sessions` table. Every column below is on `users` (db/schema.rb:699-747) unless
another table is named.

- **Password:** `encrypted_password` is a bcrypt hash, through Clearance's BCrypt strategy
  (config/initializers/clearance.rb:9). `salt` and `token` are legacy columns (user.rb:15).
- **Login session:** `remember_token` is stored **plaintext**, with a non-unique index
  (schema.rb:744) and an absolute expiry, `remember_token_expires_at` (2 weeks). **There is one
  token per user**: `remember_me!` overwrites it on every sign-in (user.rb:265-270, called from
  clearance.rb:28). The browser holds it in a Rails signed cookie (clearance.rb:14). Transient
  state lives in the Rails **cookie-store** session `_rubygems_session`, which is encrypted,
  JSON-serialized, and `SameSite=Strict` (session_store.rb:10; cookies_serializer.rb:7).
- **TOTP:** `totp_seed` is a plaintext base32 string. The app never uses `encrypts`.
- **Recovery codes:** `mfa_hashed_recovery_codes` is a `string[]` of separate bcrypt hashes
  (user_multifactor_methods.rb:74).
- **MFA policy:** `mfa_level` is an int enum (`disabled`, `ui_only`, `ui_and_api`,
  `ui_and_gem_signin`). A validation keeps it consistent with whether any MFA device exists
  (user_multifactor_methods.rb:12, 101-109).
- **WebAuthn:** `users.webauthn_id` is a random user handle with a unique index (schema.rb:746;
  user_webauthn_methods.rb:10-12). `webauthn_credentials` has `external_id` (unique),
  `public_key`, `nickname`, `sign_count` (bigint), and an FK to `users` (schema.rb:822-832, 887).
  Nickname uniqueness per user is only a model validation (webauthn_credential.rb:8). Absent:
  transports, AAGUID, backup flags, last-used time, and any passkey/security-key flag.
- **CLI WebAuthn handoff:** `webauthn_verifications` has one row per user (unique `user_id`), with
  `path_token` and `otp` stored plaintext, each with an expiry (schema.rb:834-843).
- **Password reset:** `password_reset_token_digest` is a SHA-256 hex digest with a unique index,
  plus `password_reset_token_expires_at` (password_resettable.rb:13-27).
- **Email confirmation:** `email_confirmation_token_digest` (SHA-256, unique index), plus
  `email_confirmation_email`, which binds the token to one target address
  (email_confirmable.rb:18-33, 39-47).
- **Audit:** `events_user_events` has `tag`, `additional` (jsonb), `ip_address_id`,
  `geoip_info_id`, and `trace_id` (schema.rb:231-244). `ip_addresses` stores an `inet` and a
  `hashed_ip_address` (schema.rb:388-396).

## 2. Login state machine

**The "password OK, MFA pending" state lives only in the client-side encrypted session cookie.**
`sessions#create` runs these before_actions in order: `ensure_not_blocked`, `find_user`
(password), `check_password_compromised`, `require_mfa` (sessions_controller.rb:15-18). If MFA is
enabled, `require_mfa` renders the prompt. The render halts the filter chain, so the action that
calls `sign_in` never runs. Before rendering, `initialize_mfa` writes:

```ruby
session[:mfa_expires_at] = 15.minutes.from_now.to_s        # mfa_expiry_methods.rb:8
session[:mfa_user] = user.id                                # require_mfa.rb:17
session[:mfa_flow] = controller_path                        # require_mfa.rb:20
```

`otp_create` and `webauthn_create` proceed only if the expiry has not passed and
`session[:mfa_flow] == controller_path` (sessions_controller.rb:150-155). The flow check exists
because sign-in, password reset, and email confirmation share these session keys
(require_mfa.rb:18-19). In the second-factor WebAuthn step, the credential is looked up only among
the pending user's credentials (webauthn_verifiable.rb:50-53). After success, the keys are deleted
(sessions_controller.rb:22).

The 15-minute expiry is stored as a string and compared with `Time.current` through ActiveSupport
coercion (mfa_expiry_methods.rb:16-20). This works but is fragile.

Consequences of keeping this state in the cookie:
- A wrong OTP "deletes" the pending state (sessions_controller.rb:276-279), but that deletion is
  only a `Set-Cookie`. A client that replays the earlier cookie can keep guessing. The real limits
  are the 15-minute expiry and rack-attack (§9).
- Step 2 does not check that the password is unchanged, so a pending login survives a password
  reset made during those 15 minutes.

**Choosing among second factors:** the prompt shows a WebAuthn button if the user has a
credential, and one text field that accepts a TOTP code or a recovery code
(multifactor_auths/prompt.html.erb:17-35). Any one factor suffices; no preferred factor is stored.

**Rotation:** each sign-in writes a fresh remember token and rotates the CSRF token
(clearance.rb:11). The Rails session is not reset at login (`do_login` has no `reset_session`,
sessions_controller.rb:101-128). `reset_session` is called only in the compromised-password and
password-reset flows (sessions_controller.rb:177, 219; passwords_controller.rb:103, 157). Because
each user has one remember token, **signing in on one device signs out every other device**.
There is no session list.

**Enumeration:** `User.authenticate` runs bcrypt only when the user exists; there is no decoy
hash (user.rb:105-114). This is a timing oracle. Clearance's own `authenticate` has a timing guard
(unverified), but the app overrides it. `ensure_not_blocked` also says "account blocked" before
any password check (sessions_controller.rb:226-233).

## 3. Forgot password / reset by email

- **Token:** `SecureRandom.hex(24)` (192 bits). The DB stores `sha256(token)` with a 3-hour expiry
  (password_resettable.rb:18-27; config/application.rb:95). The mailer issues the token
  (password_mailer.rb:4-6).
- **Invalidation:** a newer token overwrites the single digest column. A successful reset clears
  it under a row lock (password_resettable.rb:47-64). Login does not clear it. **An email change
  does not clear it** (email_confirmable.rb:49-66 clears only confirmation fields), so a link
  already sent to the old address works for up to 3 hours after the change. Conversely,
  requesting a reset cancels any pending email change (password_resettable.rb:20-25), which
  defeats an email change started by a session hijacker.
- **Enumeration:** `passwords#create` returns 202 for every nonblank email (a blank one gets 422)
  and sends mail with `deliver_later`, so SMTP time is not observable (passwords_controller.rb:8,
  31-40, 88-94). A known email still costs a synchronous `UPDATE` and a job enqueue that an
  unknown one skips (timing difference unmeasured).
- **The token leaves the URL:** the first GET validates the token without consuming it, signs out
  any different logged-in user, calls `reset_session`, and stores the token in the session
  (passwords_controller.rb:96-107). Each later step re-validates the session copy (:109-115).
  These responses send `Cache-Control: private, no-store` and no Referer (:78-82).
- **2FA:** if MFA is enabled, a TOTP code, recovery code, or WebAuthn assertion is **required**
  before the new-password form appears. Success opens a 10-minute window
  (passwords_controller.rb:117-138). Exception: a "compromised password" link, which carries a
  `message_verifier`-signed copy of the token (password_resettable.rb:66-79), skips MFA. That
  email is sent only after a login that already passed MFA, or to an account without MFA
  (sessions_controller.rb:172-179, 204-224). A reset never disables 2FA.
- **Afterwards:** `generate_remember_token` replaces the single remember token
  (password_resettable.rb:57; Clearance, unverified), which signs out every session. Optional
  checkboxes also reset the legacy API key or expire all API keys (passwords_controller.rb:45-46).
  **The user is not logged in afterwards** (:50), so the next login asks for MFA again.

## 4. Change password (while logged in)

Absent as a separate flow. The settings page links to the email-reset flow
(app/views/settings/edit.html.erb:93-94). Changing the password therefore needs mailbox access
plus MFA, not the current password.

- **Policy:** at least 10 characters and at most 72 bytes (bcrypt) (user.rb:89-96, 363-366). HIBP
  is checked by the `not_pwned` validator with 3-second timeouts; on error it **fails open** and
  only increments a metric. No zxcvbn.
- **HIBP at login:** the submitted password is also checked (sessions_controller.rb:189-224;
  lib/password_breach_checker.rb:8-17, also fail-open). On a hit, a user without MFA is signed
  out and sent a reset email. A user with MFA first completes MFA, then is signed out and sent a
  reset email (sessions_controller.rb:172-179).
- **Rehash-on-login:** absent in app code.
- **Notification:** no "password changed" email; only a `PASSWORD_CHANGED` event
  (user.rb:23, 412-414).

## 5. TOTP

- **Seed:** `ROTP::Base32.random_base32` (totps_controller.rb:16). The length is the gem default
  (unverified; believed to be 160 bits). During enrollment the seed is held in the session cookie
  for up to 30 minutes, then taken out of it on submit (totps_controller.rb:17-18, 78-81;
  application.rb:106).
- **Enrollment confirmation:** required. A code from the new seed must verify before the expiry
  (user_totp_methods.rb:23-31). The provisioning URI uses the email as label and `request.host`
  as issuer (totps_controller.rb:19, 60-62).
- **Window:** `totp.verify(otp, drift_behind: 30, drift_ahead: 30)` (user_totp_methods.rb:48),
  meaning the previous, current, and next 30-second steps (unverified).
- **Replay prevention: absent.** No `after:` argument is passed and no last-used step is stored.
  The `save!(validate: false)` after a successful verify saves nothing; it looks like a leftover
  (user_totp_methods.rb:50).
- **Attempt limiting:** only rack-attack, 600 guesses per 25 hours per user (§9). With about 3
  accepted codes per guess, an attacker who already knows the password succeeds with about 0.2%
  probability per day, or about 47% after a year of continuous guessing. Failed OTP attempts
  create no event and send no email.
- **Disabling TOTP** needs a current code or a recovery code (totps_controller.rb:42-52).

## 6. WebAuthn

Library: `webauthn` 3.5.1. `allowed_origins` is the site origin. `rp_id` is commented out, so the
gem default applies (config/initializers/webauthn.rb:3-10).

**Challenge:** stored in the cookie session and deleted in an `ensure` block after each attempt
(webauthn_verifiable.rb:12-14, 45; webauthn_credentials_controller.rb:9, 27). **It has no expiry.**
Single use is enforced only client-side, so the cookie-replay caveat of §2 applies. The
passwordless challenge is regenerated on every GET of the sign-in page
(sessions_controller.rb:12, 252-262).

**Registration options** (user_webauthn_methods.rb:15-24):

```ruby
user: { id: webauthn_id, name: display_id },
exclude: webauthn_credentials.pluck(:external_id),
authenticator_selection: { user_verification: "discouraged", resident_key: "preferred" }
```

`attestation`, `pubKeyCredParams`, and `authenticatorAttachment` are not set, so the gem defaults
apply (unverified; attestation is presumably `none`). `user.id` is the random `webauthn_id`, not
the DB id. The nickname is required, at most 64 characters, and unique per user. There is no
limit on the number of credentials.

**Verification:** `credential.verify(challenge, public_key:, sign_count:)`, after which the new
`sign_count` is stored (webauthn_verifiable.rb:25-30). Only then is a present `userHandle`
compared with the owner's `webauthn_id` (:32-35); writing the count first is harmless but
sloppy. **UV is never required:** every ceremony passes `user_verification: "discouraged"`
(user_webauthn_methods.rb:22, 41; sessions_controller.rb:254). Backup flags and transports are
ignored.

**Passkeys vs. security keys: not distinguished at all.** There is one table and one kind of
credential. The sign-in page offers a usernameless `options_for_get` without an allow-list
(sessions_controller.rb:252-262). `webauthn_full_create` finds the user by `userHandle`
(webauthn_verifiable.rb:54) and signs in directly, **skipping the password, the HIBP check, and
TOTP** (sessions_controller.rb:34-46). So any credential that the authenticator made discoverable
(because of `resident_key: "preferred"`) is a complete login by itself, and with UV
"discouraged" that login may prove only possession. Conditional UI / autofill: absent
(app/javascript/src/webauthn.js uses no `mediation`).

**Deletion** needs neither re-auth nor a second factor (webauthn_credentials_controller.rb:30-39).
Deleting the last MFA device silently sets `mfa_level` to `disabled` and wipes the recovery codes
(webauthn_credential.rb:31-35). Creation and removal each send an email (webauthn_credential.rb:18-24).

**CLI ceremony (`gem` command):**
1. `POST /api/v1/webauthn_verification`, authenticated by an API key **or by an HTTP-Basic
   password** (api/v1/webauthn_verifications_controller.rb:39-58), creates the user's single row
   with `path_token = SecureRandom.base58(16)`, valid for 2 minutes (user_webauthn_methods.rb:45-51).
2. Any browser can open `/webauthn_verification/:token` without being logged in. The page says
   `authenticating as <name>` and runs a `get` ceremony with an allow-list
   (webauthn_verifications_controller.rb:13-18).
3. On success the server creates a 2-minute `otp` (base58(16)), expires the path token, and
   redirects to `http://localhost:<port>?code=<otp>`; the CLI can also poll `status`, which
   returns the code (webauthn_verifications_controller.rb:20-35; API controller :24-36).
4. The CLI sends the code in the `OTP` header, where it is accepted once
   (webauthn_verification.rb:25-28, compared with plain `!=`; user_multifactor_methods.rb:63-67).

Critique: the code goes to whoever started the flow with the password. The browser side needs
only the genuine link, so a phisher with the password can send the real rubygems.org URL to the
victim and collect the code by polling `status`.

## 7. Recovery codes

- **Format:** 10 codes, each `SecureRandom.hex(6)` (48 bits), each bcrypt-hashed separately
  (user_multifactor_methods.rb:69-75).
- **Generation:** only when the first MFA device is added. No route regenerates them
  (config/routes.rb:167-172). They are wiped when the last device is removed
  (user_multifactor_methods.rb:77-81).
- **Display:** the plaintext codes are put in the session cookie (totps_controller.rb:33) and
  shown once by `recovery`, which then deletes them (multifactor_auths_controller.rb:31-42).
  Until that page loads, the plaintext codes sit in the browser's cookie.
- **Use:** accepted wherever a TOTP code is (UI and API). A used code's hash is deleted, then the
  user is saved without a row lock (user_multifactor_methods.rb:54-61, 111-115), so two
  concurrent requests could both spend the same code.
- **Cost:** after a failed TOTP check, the input is bcrypt-compared with every stored hash, so
  one wrong guess costs up to 10 bcrypt computations.

## 8. Re-authentication ("sudo mode")

`verify_session_before` redirects to `/session/verify` unless this holds
(session_verifiable.rb:7-12, 36-40):

```ruby
session[:verification] > Time.current && session.fetch(:verified_user, "") == current_user.id
```

- **Window:** 10 minutes, bound to the user id, cleared on sign-out; the original URL is restored
  afterwards (session_verifiable.rb:31-34; application.rb:117; sessions_controller.rb:23, 88-91,
  264-266).
- **Factors:** the current password (sessions_controller.rb:58-67, 93-95) **or** any WebAuthn
  credential (:69-78). **TOTP cannot satisfy it.**
- **Protected:** UI API-key management, gem owners, and the OIDC/trusted-publisher pages
  (owners_controller.rb:7; api_keys_controller.rb:12; oidc/*). Email change and account deletion
  instead need the current password on each request (profiles_controller.rb:11, 74-78). Changing
  `mfa_level` needs a second factor (multifactor_auths_controller.rb:9-14).
- **Not protected:** adding or deleting WebAuthn credentials, and enabling TOTP. A hijacked
  session can therefore enroll its own passkey, which is a complete login (§6).

## 9. Rate limiting / lockout

rack-attack uses fixed windows, with its store presumably Rails.cache, which is memcached in
production (config/environments/production.rb:113; the default store is unverified). Endpoints
are matched by route recognition (rack_attack.rb:88-93).

| Throttle | Key | Limit | Endpoints |
|---|---|---|---|
| `clearance/ip` | IP | 100 / 10 min | sessions#create, #authenticate; passwords#create, #edit; profiles#update, #destroy; email_confirmations#create (:33-42, 120-122) |
| `logins/handle` | `session[who]`, whitespace-stripped | 100 / 10 min | sessions#create (:216-221) |
| `password/email` | submitted email | 10 / 10 min | passwords#create (:236-242) |
| `password/user` | remember-token user | 100 / 10 min | profiles#update, #destroy; sessions#authenticate (:82-86, 231-233) |
| `clearance/ip/{1,2}` | IP | 300 / 300 s and 600 / 25 h | MFA actions: sessions#otp_create, passwords#otp_edit, totps#create, #destroy, multifactor_auths#update, email-confirmation MFA (:44-58, 132-135) |
| `clearance/user/{1,2}` | **subject user read from the session** (`mfa_user`, `password_reset_user`, `email_confirmation_user`; otherwise the remember-token user) | 300 / 300 s and 600 / 25 h | the same MFA actions (:142-159) |
| `api_key/basic_auth` | Basic-auth username | 100 / 10 min | api_keys, profiles#me (:223-229) |

`reverse_dependencies#index` appears in the login group (:41), probably a leftover.

**Not throttled:** all WebAuthn endpoints, `passwords#update`, and **the HTTP-Basic password check
on `/api/v1/webauthn_verification`**, which is an unthrottled password oracle.

**A legitimate user under attack:**
- `logins/handle` blocks password login for that identifier for the rest of the 10-minute window,
  as the code comment admits (:212-215). Email and handle are separate keys, and passkey login is
  unthrottled, so the user still has other ways in.
- An attacker can suppress the user's reset emails, 10 minutes at a time.
- The per-user OTP key is reachable only after a correct password, so an attacker without the
  password cannot lock out the OTP step.
- Account lockout: absent.

## 10. Audit log and notifications

**Events** (events/user_event.rb:8-68): login success (with 2FA method, credential nickname, and
`password` vs `webauthn`), email sent, email added, email verified, account created, API key
created/deleted, password changed, password compromised, policies acknowledged. Each event stores
the IP, GeoIP, parsed user agent, and trace id (recordable.rb:6-23). Every mail to a user is
logged as `EMAIL_SENT` (application_mailer.rb:12-26), which records 2FA changes indirectly
through their notification mails. Users can view their events (profiles_controller.rb:59-62).
**Absent:** failed logins, failed OTP attempts, MFA changes and WebAuthn add/remove as their own
events, logout, reset requests, re-auth.

**Emails sent:** reset link and compromised-password reset link (password_mailer.rb); TOTP
enabled/disabled and WebAuthn credential created/removed (mailer.rb:74-104); on an email change,
a notice to the old address and a confirmation to the new one (email_resettable.rb:7-12); API key
created. **Absent:** password changed, new login, MFA level changed, recovery code used.

## 11. Verdict

**(a) Ideas worth taking, most valuable first**
1. **Bind each pending step to its subject user and to the flow that started it, and throttle on
   that subject** (require_mfa.rb:17-20; rack_attack.rb:142-158). Keep this state server-side,
   though (see b).
2. **Reset-flow hygiene:** the first GET does not consume the token and moves it into the session;
   responses are no-store and no-referrer; MFA is required before setting a new password; all
   sessions end and the user is not logged in; an optional "expire API keys too"; a reset request
   cancels any pending email change.
3. **Email change needs the current password, notifies the old address, and needs a second
   factor at confirmation time** (email_confirmations_controller.rb:106-114), so a session
   hijacker cannot complete it alone.
4. **HIBP at login, not only when setting a password**, handled differently with and without MFA
   (sessions_controller.rb:189-224).
5. **A re-auth window** bound to the user id, satisfiable by password or WebAuthn, returning to
   the original URL.
6. **Typed audit events** with IP/geo/UA, and "every email sent is an event".

**(b) Weak, or not to copy**
- **One plaintext remember token per user:** each login ends the user's other sessions, there is
  no session list, and a DB read plus the Rails `secret_key_base` (which signs the cookie,
  clearance.rb:14, 28) suffices to hijack a session. cookied's current hashed per-session secrets
  are better.
- **All pending state in a client-side cookie** (MFA-pending state, WebAuthn challenges without
  expiry, TOTP seeds, plaintext recovery codes, reset tokens): none of it is revocable
  server-side, and "delete on failure" is advisory.
- **WebAuthn UV "discouraged" even for passwordless login**, with no passkey/security-key
  distinction, so a discoverable credential replaces both the password and TOTP.
- **TOTP without replay protection**; recovery codes bcrypt-hashed one by one (CPU cost on every
  wrong OTP) and spent without a lock.
- **No decoy hash at login.**
- **No re-auth** for enrolling or removing WebAuthn credentials or enabling TOTP; WebAuthn
  deletion needs nothing at all.
- **An unthrottled password check** on the CLI WebAuthn API endpoint.
- **A reset token survives an email change.**
- **Control flow spread across concerns** that call hook methods each controller overrides
  (`login_failure`, `mfa_failure`, `otp_verification_url`, `incorrect_otp`), and across model
  callbacks that send mail and change `mfa_level`. It is hard to audit.

**(c) Size and suitability**
- **Size:** about 2,450 lines in the auth-relevant controllers, concerns, models, initializers,
  and JS, plus about 150 lines of `user.rb`, the views, and the Clearance gem.
- **Entanglement:** heavy; the flow is made of `before_action` chains, the Rails cookie session,
  ActiveRecord callbacks, and rack-attack route recognition.
- **Score: 2/5.** It has several excellent flow-level ideas (a), but its session and
  pending-state storage, WebAuthn policy, and TOTP handling are exactly what cookied, a small
  TypeScript + PostgreSQL library, should do differently. Take its ideas; do not translate it.
