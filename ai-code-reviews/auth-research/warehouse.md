# PyPI Warehouse: authentication design notes

Read at commit `d8c20b4` (2026-11-20) of https://github.com/pypi/warehouse, on 2026-11-22, by
Claude Fable 5.2, for the survey in [README.md](README.md). Paths are relative to the clone
(`~/cloned/warehouse`). Claims marked "(unverified)" come from documentation or inference instead
of code that was read.

Stack: Python, Pyramid, SQLAlchemy on PostgreSQL, Redis for sessions and rate limits.

## 1. Data model

- `users` (`warehouse/accounts/models.py:72`): `password` (passlib hash string, `:97`),
  `password_date` (`:98`), `last_login` (`:114`), `totp_secret` as 20 **plain** bytes (`:132`),
  `last_totp_value` as the last accepted 6-digit string (`:133`), `disabled_for`,
  `prohibit_password_reset`.
- `user_security_keys` (`models.py:426`): `label` (unique per user), `credential_id` (unique),
  `public_key` (unique), `sign_count`. Nothing else: no user-verification flag, no backup flags,
  no transports, no AAGUID, no "discoverable" flag, no last-used time.
- `user_recovery_codes` (`models.py:444`): one row per code; `code` is a password-hasher (passlib)
  hash; `generated`, `burned` (timestamp, NULL until used).
- `user_emails` (`models.py:470`): several per user, `primary`, `verified`, and bounce state.
- `user_unique_logins` (`models.py:556`): one row per (user, IP address) with status
  `pending`/`confirmed`, used for the "confirm this new device by email" step.
- No token tables. Password-reset, email-verification, pending-2FA, remember-device and
  confirm-login tokens are all **stateless**: `itsdangerous.URLSafeTimedSerializer` with a
  per-purpose salt (`warehouse/accounts/services.py:970-991`). They are signed, not encrypted.
- Sessions live in Redis only, not PostgreSQL (`warehouse/sessions.py:232-321`): a random id,
  signed with a timestamp signer, 12-hour lifetime (`sessions.py:235`), data serialized in Redis.
- Audit log: per-user event rows via `user.record_event(tag=..., request=..., additional=...)`
  (tags in `warehouse/events/tags.py:51-90`), which also record the IP address and a parsed
  user agent (`warehouse/events/models.py:74-90`).

## 2. Login state machine

- Password OK and the user has 2FA: **no session is created**. The server signs
  `{"userid", "redirect_to"}` with the `two_factor` token service and redirects to
  `/account/two-factor/?<token>` (`warehouse/accounts/views.py:311-322`). Token lifetime is 300
  seconds (`warehouse/config.py:443-448`).
- Each second-factor view re-reads that token from the query string and rejects it if it was
  issued before the user's `last_login` (`views.py:1241-1262`), so it dies after one successful
  login. It is not bound to the browser: whoever holds the URL within 5 minutes may attempt the
  second factor. It also survives a password reset made within those 5 minutes, because a reset
  changes `password_date` and not `last_login`.
- The second-factor page offers whatever the user has: a TOTP form, a WebAuthn button, a link to
  the recovery-code form (`views.py:367-402`).
- On success `_login_user` (`views.py:1613-1700`) invalidates the old session and makes a new one
  (new session id), rotates the CSRF token, sets `last_login`, records a `LoginSuccess` event
  with the method, and stores two timestamps in the session: the re-authentication time and the
  user's `password_date`.
- **Phishable versus non-phishable factor** (`views.py:114`: `PHISHABLE_METHODS = {"totp",
  "recovery-code"}`): after TOTP or a recovery code from an IP address that the user has not
  confirmed before, the login is not completed; an email with a confirmation link is sent, and
  the login completes only after the link is opened (`services.py:788-886`,
  `views.py:405-427`). A WebAuthn login confirms the IP address at once (`views.py:1687-1707`).
- "Remember this device": a signed cookie holding user id, 2FA method, `password_timestamp` and a
  digest of the 2FA method's state, valid 30 days, scoped to the login path, `SameSite=Strict`
  (`views.py:554-612`). Changing the password or the factor invalidates it.

## 3. Forgot password / reset by email

- Request (`views.py:886-970`): per-IP limit is charged before the user lookup; an unknown user
  gets the same page as a known one; an unverified address gets an explanatory email instead of a
  link; staff-like accounts are not sent a reset link (`models.py:300-310`,
  `can_reset_password`, checked at `views.py:948` when the link is requested and not again when
  a link is used) and get the same generic page.
- Token (`warehouse/email/__init__.py:237-250`): stateless, signed, holding `user.id`,
  `user.last_login`, `user.password_date`. Lifetime `token.password.max_age`, which falls
  back to `token.default.max_age` = 6 hours when unset (`services.py:1048-1051`,
  `config.py:463-468`). Each purpose has its own signing secret and uses its name as the salt.
- Validation (`views.py:980-1050`): rejected if the user has logged in since
  (`last_login` moved) or the password has changed since (`password_date` moved). That is how
  reuse is prevented without a table. It is not atomic: two concurrent submissions of one link
  can both pass the checks before either changes the password. The token is also not bound to an
  email address, so a link that was sent to an address the user has since removed still works
  until it expires.
- After reset: `PasswordReset` event, "password changed" email, redirect to the login page
  (`views.py:1058-1076`). The user is **not** logged in, so 2FA is still demanded at the
  following login: reset does not bypass 2FA and does not ask for it either.
- Other sessions die because each session stores the `password_date` it was created under and
  every request compares it with the user's current one
  (`warehouse/accounts/security_policy.py:98-106`, `sessions.py:139-151`). A session with no
  stored `password_date` (one created before this mechanism existed) is deliberately let through
  (`sessions.py:146-149`).

## 4. Change password

- Form requires the current password plus the new one (`warehouse/manage/forms.py:186`); the new
  one goes through a length check and the HaveIBeenPwned range API
  (`warehouse/accounts/forms.py:271-320`, `services.py:1063-1166`), and a zxcvbn strength
  validator (`warehouse/forms.py`), with a zxcvbn gauge in the browser as well.
- `change_password` (`warehouse/manage/views/__init__.py:510-535`) records an event, sends an
  email, and re-stamps only the **current** session with the new `password_date`; all other
  sessions fail the comparison in section 3 and are dropped.
- Rehash on login: `verify_and_update`, with a special case for bcrypt's 72-byte limit
  (`services.py:272-296`).
- A login with the account's correct password, if that password is in the breach corpus, disables
  the password and forces a reset
  (`DisableReason.CompromisedPassword`, `models.py:66-69`; `accounts/forms.py:646-658`).

## 5. TOTP

- 20 random bytes, SHA-1, 6 digits, 30 s (`warehouse/utils/otp.py:17-52`). Stored unencrypted.
- Enrollment: the candidate secret lives in the session for 15 minutes and is reused across page
  loads so that a scanned QR code stays valid (`sessions.py:78`, `sessions.py:198-219`); it is
  written to the user row only after one valid code (`manage/views/__init__.py:674-726`).
- Verification window: current step and one step either side. A code that is outside
  that window but valid within ten steps raises a distinct "your clock is out of sync" error (`otp.py:66-96`), which is a kind UX touch
  and a small oracle.
- Replay: only the single last accepted **value** is remembered (`services.py:551-554`). A code
  from the previous step is accepted again once a newer code has been used. Remembering the last
  accepted time-step would be strictly better.

## 6. WebAuthn

- Library: `py_webauthn` (Duo Labs), wrapped in `warehouse/utils/webauthn.py`.
- Second factor only. There is **no passkey / usernameless login** in Warehouse.
- Registration options (`utils/webauthn.py:69-88`): `attestation = none`,
  `userVerification = discouraged`, `user.id = str(user.id)` (the account UUID, not a random
  handle), no `residentKey`, no `excludeCredentials`. Verification uses
  `require_user_verification=False` (`:118-124`).
- Authentication (`utils/webauthn.py:129-162`): `allowCredentials` = all of the user's keys,
  `userVerification = discouraged`. The assertion is verified by **looping over every stored
  public key until one verifies**, instead of looking the credential up by the id in the
  response. Sign count is passed to the library (which rejects a counter that went backwards)
  and stored after login (`views.py:505`).
- Challenge: generated lazily, kept in the Redis session, cleared after one verification attempt
  (`sessions.py:221-229`, `views.py:494-499`: cleared at `:499`). No expiry of its own beyond the session's.
- Credential id uniqueness is checked across all users at registration (`services.py:610-620`).
- Cannot remove the last 2FA method (`manage/views/__init__.py:747`, `:892`), because PyPI
  mandates 2FA.

## 7. Recovery codes

- 8 codes, each `secrets.token_hex(8)` = 64 bits (`services.py:80-81`, `:690-702`).
- Stored as password-hasher hashes, so checking one code costs up to 8 slow hash verifications
  (`services.py:481-495`). Single use through `burned` (`:716-726`). A burned code yields a
  distinct error.
- Regeneration deletes all and issues 8 new ones; generation and regeneration need a
  re-authentication no older than **10 seconds** (`manage/views/__init__.py:937`, `:962`).
- Users without codes get a reminder email after a TOTP login or a WebAuthn login
  (`views.py:421-422`, `:511-512`).

## 8. Re-authentication

- A view option, `require_reauth=True | seconds`, handled by one view deriver
  (`warehouse/manage/__init__.py:11-51`): if the session's re-auth timestamp is older than the
  limit (30 minutes by default), the deriver renders the password form in place of the view and
  carries the original route, match dict and query through hidden fields; after success the user
  is redirected back (`views.py:1791-1838`).
- Only the password satisfies it. It is used on about 25 views: email changes, 2FA provisioning,
  recovery codes, API tokens, project deletion, collaborator changes.

## 9. Rate limiting

- The `limits` library with Redis storage (`warehouse/rate_limiting/__init__.py`), named limiters
  registered from settings (`warehouse/accounts/__init__.py:187-215`). Defaults
  (`config.py:540-610`): login 10 per 5 minutes per user, 10 per 5 minutes per IP, 1000 per 5
  minutes global; second factor 5 per 5 minutes + 20 per hour + 50 per day per user, 10 per 5
  minutes + 50 per hour per IP; password-reset requests 5 per day per user and 10 per hour per
  IP.
- Only **failures** are counted for login and 2FA (`services.py:306-311`, `:548-573`).
- The per-user limiter means an attacker can keep a victim's password login refused (10 wrong
  passwords every 5 minutes). There is no exemption for known devices.
- No decoy hash for unknown usernames (`services.py:267-305`): an unknown user returns faster.
  Usernames are public on PyPI, so this is deliberate there, but it is not a pattern to copy.

## 10. Audit log and notifications

- Events: login success/failure/new device, password change/reset/reset request/reset attempt,
  2FA method added/removed, recovery codes generated/regenerated/used, device remembered,
  email changes (`warehouse/events/tags.py:51-90`). Shown to the user as "security history".
- Emails: password changed, password reset link, reset refused because unverified, 2FA added,
  2FA removed, recovery codes generated, recovery code used, recovery-code reminder, new-device
  confirmation, primary email changed (sent to the old address).

## 11. Verdict

Best ideas:

1. **Sessions carry the `password_date` they were created under**, and every request compares
   (section 3). One column gives "password change or reset logs out every other session" with no
   session sweep. As Warehouse does it there is still a gap: the stamp is read when the session
   is created (`views.py:1709-1712`), separately from the password check, so a login that
   verified the old password just before a change can be stamped with the new date. The stamp
   must be the one that belonged to the password which was verified. With sessions already in PostgreSQL the same effect is a
   `DELETE ... WHERE user_id = ... AND id <> current`, but the comparison is a good invariant to
   keep as a backstop.
2. **Phishable versus non-phishable methods**, with an emailed confirmation for a phishable 2FA
   login from an unseen IP address. This is the only project in the survey that turns the
   phishing-resistance of WebAuthn into different treatment at login.
3. **`require_reauth` as a declarative per-route option** with a per-route age (30 minutes
   normally, 10 seconds for showing recovery codes), implemented once.
4. Reset tokens that are invalidated by login and by password change; staff accounts excluded
   from email reset; identical responses for unknown users.
5. Rate limits that count failures only, with separate budgets for the second factor.
6. An event row for every security-relevant action, shown to the user.

Would not copy:

- Stateless signed tokens for password reset. They cannot be listed or revoked, they depend on
  two timestamps to become single-use, and a leaked signing secret forges resets for every
  account. With PostgreSQL at hand, a row holding a hash of a random token is simpler to reason
  about.
- The pending-2FA token in the URL query string (ends up in logs and history; not bound to the
  browser).
- Plain-text TOTP secrets; replay protection by last value instead of last time-step.
- Trying every stored public key instead of looking up the credential id.
- WebAuthn with user verification discouraged everywhere and no flags stored: nothing here helps
  with passkeys.
- Recovery codes behind a slow password hash: 64-bit random codes do not need it, and it makes a
  wrong guess cost 8 argon2 runs on the server.

Size and suitability: about 5,000 lines for accounts (views 2,321, services 1,498, forms 812,
models 698) plus about 800 for the 2FA parts of `manage/views`. It is tied to Pyramid services,
Redis and WTForms, and it has no passkeys. As a single reference to translate: **2 of 5**. It is a
well-tested source of policy decisions (what needs re-auth, what gets an email, what the limits
are), not a model for the data design.
