# Rodauth: authentication design notes

Read at commit `4833bc1` (2026-11-20) of https://github.com/jeremyevans/rodauth, on 2026-11-22, by a
Claude Opus 5.5 subagent, for the survey in [README.md](README.md). Paths are relative to
the clone (`~/cloned/rodauth`). Claims marked "(unverified)" come from documentation or
inference instead of code that was read.

Rodauth is a Roda/Rack plugin made of ~50 opt-in features, with Sequel for SQL. By default the
session is Roda's encrypted cookie, so login state lives in the cookie, not in the database.

## 1. Data model

The schema exists only as example migrations (README.rdoc:506-832). The style is **one table per
feature**, nearly all with `id bigint PRIMARY KEY REFERENCES accounts`. So there is at most one
row per account per token type. Insert races are settled by catching the uniqueness violation and
reusing the row that won (e.g. reset_password.rb:162-173).

- **Password**: `account_password_hashes(id, password_hash)` sits in its own table, owned by a
  second DB role (README:764-778). The hash is bcrypt by default, or optionally argon2id with
  t=2, m=2^16, p=1 (argon2.rb:21-31, 83-85). `account_previous_password_hashes` keeps the last 6
  (disallow_password_reuse.rb:12, 27-43).
- **TOTP**: `account_otp_keys(id, key, num_failures, last_use)`. `key` is the raw base32 secret,
  which is HMAC-derived for the user if `hmac_secret` is set (§5).
- **WebAuthn**: `account_webauthn_user_ids(id, webauthn_id)` holds one random user handle per
  account. `account_webauthn_keys(account_id, webauthn_id, public_key, sign_count, last_use,
  PK(account_id, webauthn_id))` holds the credentials (README:655-666). There is no name,
  created_at, transports, AAGUID, backup flags or passkey flag.
- **Recovery codes**: `account_recovery_codes(id, code, PK(id, code))`, stored as **plaintext**
  (recovery_codes.rb:197).
- **Tokens**: `account_password_reset_keys(id, key, deadline DEFAULT now()+1 day,
  email_last_sent)`. The email_auth and lockout tables have the same shape; the login-change table
  has `login` instead of `email_last_sent`, and the remember (14-day) table has no
  `email_last_sent`. `account_verification_keys` has `requested_at` instead of a deadline
  (README:566-623). `key` is the raw
  `SecureRandom.urlsafe_base64(32)` value (256 bits, base.rb:753-755); users receive an HMAC of
  it (§3).
- **Sessions** (an optional feature): `account_active_session_keys(account_id, session_id,
  created_at, last_use)`, where `session_id` is HMAC-SHA256(hmac_secret, random key)
  (active_sessions.rb:195-201).
- **Audit**: `account_authentication_audit_logs(id, account_id, at, message, metadata jsonb)`,
  indexed on (account_id, at) and on (at).
- **accounts** has `UNIQUE(email) WHERE status_id IN (1,2)`, so the email of a closed account can
  be reused (README:518-532).

### Password hash access via SECURITY DEFINER functions

On PostgreSQL, lib/rodauth/migrations.rb:28-53 creates two plpgsql functions. Both are
`SECURITY DEFINER` with `SET search_path = public, pg_temp`:

- `rodauth_get_salt(acct_id) RETURNS text` returns the bcrypt prefix,
  `substr(password_hash, 0, 30)`. With `argon2: true` it returns the PHC string up to and
  including the salt (:20-26).
- `rodauth_valid_password_hash(acct_id, hash) RETURNS boolean` is
  `SELECT password_hash = hash` (:46).

The `<app>_password` role runs this migration. It revokes everything from PUBLIC. The app role
then gets only `INSERT, UPDATE, DELETE`, `SELECT(id)` and EXECUTE (README:772-778).

Login works like this: the app fetches the salt, computes the hash itself (argon2 parameters are
parsed from the prefix, argon2.rb:57-75), and passes the hash string to the second function
(base.rb:496-504, 690-692, 854-870).

Writes are plain UPDATEs with a compare-and-swap, `WHERE rodauth_get_salt(id) = <salt read at
verification>`. As a result, a rehash cannot overwrite a concurrent password change
(login_password_requirements_base.rb:80-101).

**Threat**: SQL injection, or a leaked app DB credential, cannot bulk-read hashes for offline
cracking. The concern is password reuse on other sites (README:157-166).

It does **not** protect this app. The app role can still:
- overwrite any hash (account takeover);
- read the salts and parameters;
- use `valid_password_hash` as an unthrottled oracle, although each guess still costs the
  attacker an argon2 computation.

Remote code execution also sees plaintext passwords at login.

**Adopting it in cookied is direct**, since the argon2 variant fits the PHC strings that cookied
already stores. Caveats:
1. The **system-versioned history table** needs the same REVOKE.
2. `get_salt` returns NULL for unknown users, so keep the decoy hash in the app.
3. The argon2 binding must accept an explicit salt and reproduce the PHC string exactly. cookied's
   `packages/cookied/lib/password.ts` already does both (`parse_phc`, then `argon2_tag` with the
   parsed salt, then `format_phc`).
4. The SQL `=` is not constant-time (minor).
5. Superuser dumps still contain the hashes.
6. Untrusted roles must not be able to create objects in any schema on the functions'
   `search_path` (`public, pg_temp` by default), or the functions must schema-qualify every name,
   as PostgreSQL's documentation of `SECURITY DEFINER` advises.

## 2. Login state machine

**State** is two session keys: `account_id`, and `authenticated_by`, an array of factor names
(base.rb:65-66, 511-518).

**Login** calls `login_session` → `update_session` → `clear_session`, then sets the id
(base.rb:506-518). Clearing the session is the fixation defence. README:211-227 warns that some
server-side stores also need `renew`.

**Second factor**: `two_factor_update_session` appends the factor type and raises on a duplicate
(two_factor_base.rb:264-268). **Nothing is rotated when 2FA completes**, not even the
active_sessions id (active_sessions.rb:124-128).

**Partial authentication** means `logged_in? && authenticated_by.length < 2 &&
uses_two_factor_authentication?` (two_factor_base.rb:182-188).
- An account "has 2FA" iff `possible_authentication_methods.length >= 2`. This is computed once
  and cached in the session (:190-198).
- The methods counted are password, totp, webauthn, recovery_code, sms, and email_auth (only when
  there is no password): base.rb:584-586, otp.rb:351-355, webauthn.rb:427-431,
  recovery_codes.rb:205-209.
- Quirk: password plus leftover recovery codes still counts as 2FA, because
  `auto_remove_recovery_codes?` is false by default (recovery_codes.rb:37, 259-263).

**Lifetime**: the partial state has no deadline. The only limit is the optional
session_expiration feature (30 min idle, 1 day absolute, session_expiration.rb:8-36), and it works
only if the app calls it. Only the cookie binds the state to a browser.

**Skipping 2FA**: `require_authentication` redirects partial sessions
(two_factor_base.rb:132-135). Rodauth's own routes call it through `require_account`
(base.rb:411-418). `require_login`, however, lets partial sessions through by design
(README:1443-1449), which is a footgun for apps.

**Choice of factor**: /multifactor-auth lists one link per factor in priority order (password 5,
webauthn 10, totp 20, sms 30, recovery 40), and redirects when only one is available
(two_factor_base.rb:82-95).
- Any one factor completes 2FA.
- After a passwordless login, the password can serve as the second factor
  (confirm_password.rb:79-85).
- Any successful second factor resets the TOTP failure count (two_factor_base.rb:243-248).

## 3. Forgot password / reset by email

- **Token**: the link carries `"#{account_id}_#{base64url(HMAC-SHA256(hmac_secret, raw_key))}"`
  (email_base.rb:60-66; base.rb:698-704, 899-906).
  - Verification splits the token at `_`, reads the row by primary key, and runs
    `timing_safe_eql?(provided, hmac(stored))` (email_base.rb:100-112; base.rb:766-769).
  - The old-secret HMAC is accepted during rotation. The raw key is accepted only when
    `hmac_secret` is unset or `allow_raw_email_token?` is true. `hmac_secret` is optional; leaving
    it unset only prints a warning (require_hmac_secret.rb).
  - The id prefix confines brute force to one account per guess (README:174-180).
- **Expiry**: 1 day. Expired rows are deleted lazily when read (reset_password.rb:196-200).
- **No "newer token"**: while a key is unexpired, a re-request re-sends that same key (:162-173).
  Sends are limited to one per 300 s per account (:40, 81-84, 214-216).
- **URL hygiene**: a GET with `?key=` moves the key into the session and redirects to the bare URL
  (:107-111). The POST reads the key only from the session (email_base.rb:68-81). This prevents
  Referer leaks and consumption by link scanners.
- **Single use**: a transaction with `SELECT ... FOR UPDATE` on the key row (:124-129,
  email_base.rb:87-98), then `clear_tokens(:reset_password)` deletes the key (:145, 218-221). The
  concurrency hole was only fixed in 2.47.0 (2026-08, CHANGELOG:41, 61).
- **`clear_tokens(reason)`** (base.rb:371) runs on reset, password change (change_password.rb:67),
  login change (change_login.rb:90), verify, unlock and close.
  - Each token feature deletes or rotates its own state there: email_auth.rb:181,
    lockout.rb:250, remember.rb:182, active_sessions.rb:130, single_session.rb:86,
    verify_login_change.rb:153.
  - So **an email change invalidates reset tokens**.
  - A plain login does *not* delete a pending reset key; it deletes only email-auth keys
    (email_auth.rb:217-227).
- **Enumeration** is deliberately allowed: "no matching login" (reset_password.rb:75-77;
  README:185-198), with no decoy hash.
- **New password**: one equal to the current password is rejected (:135-137).
- **Other sessions** are revoked only by active_sessions (active_sessions.rb:130-133) or
  single_session; remember keys are deleted. With the default cookie sessions, other browsers stay
  logged in.
- **2FA** is untouched. By default the user is not logged in afterwards (:34). With autologin, the
  session gets `authenticated_by=['autologin']`, so 2FA is still required (:149-151,
  base.rb:524-527). A reset neither bypasses 2FA nor removes it.

## 4. Change password (while logged in)

- **Current password**: required (change_password.rb:39-41, 78-80). With password_grace_period, it
  is skipped within 300 s of the last password entry (password_grace_period.rb:5, 12-27).
- **Checks**: a new password equal to the current one is rejected, and the update compare-and-swaps
  the old hash (change_password.rb:42-66).
- **Other sessions**: active_sessions deletes all except the current one. The remember key is
  re-issued (remember.rb:182-186).
- **Notification**: the change_password_notify feature.
- **Policy**: the default minimum is 6 characters, with no byte maximum
  (login_password_requirements_base.rb:14-15).
  - Optional: character-class rules, a top-10,000 common-password list, and no reuse of the last 6.
  - **HIBP and zxcvbn: absent.**
- **Rehash on login**: update_password_hash rehashes on a cost change or argon2 secret rotation
  (update_password_hash.rb:9-37, argon2.rb:111-129). password_pepper does the same with
  `previous_password_peppers` (password_pepper.rb:13-55).
- **Pepper**: a plain suffix, `password + pepper` (:26). Under bcrypt's 72-byte limit, a long
  password truncates the pepper away.

## 5. TOTP

- **Library and secret**: ROTP. The secret comes from `ROTP::Base32.random_base32` (otp.rb:412-415;
  160 bits, unverified). Setup accepts 16 or 32 base32 characters (:400).
- **Storage**: the raw secret.
  - With `hmac_secret`, the user receives a key derived from HMAC-SHA256(hmac_secret, the
    base32-decoded raw secret): for each of the raw secret's N characters, Rodauth's own
    `base32_encode` maps one digest byte to the base32 character at `byte % 32`, which is not
    standard Base32 (:339-345, 391-393, 424-427). **A DB dump alone cannot generate codes.**
  - The price: rotating `hmac_secret` changes every user's secret, hence the old-secret fallback
    (:261).
  - Without `hmac_secret`, setup accepts any well-formed secret the client chooses (:401-409).
- **Enrollment keeps no server state**:
  - The raw secret and the user secret travel in hidden fields (templates/otp-setup.str:3-4).
  - The POST checks `HMAC(raw) == secret`, the password and one code.
  - It then inserts with `last_use` = the matched step, so the setup code cannot be replayed
    (otp.rb:164-195, 443-448).
- **Window**: ±30 s, i.e. the previous, current and next step (:56, 278).
- **Replay**:
  - The row is locked with `FOR UPDATE`.
  - ROTP `verify(..., after: last_use)` returns the matched step.
  - `UPDATE ... SET last_use = step WHERE last_use + interval <= step` must update 1 row
    (:129-136, 299-304).
  - This arrived in 2.47.0 and needed a [SECURITY] fix in 2.50.0 (CHANGELOG:77, 19).
- **Attempts**: after 5 failures TOTP is locked, and the count never decays (:51, 310-320). Ways
  out: another second factor, or otp_unlock.
  - otp_unlock needs 3 consecutive valid codes, at least 120 s apart.
  - A failure imposes a 15 min cooldown, and the whole sequence must finish within 15 min
    (otp_unlock.rb:28-32, 117-201, 246-248).
  - Emails are sent on lockout, unlock and failed unlock (otp_lockout_email.rb).
- **Race**: the lockout check (otp.rb:117) runs before the row lock (:130-139). Concurrent requests
  can therefore each get one guess past the limit (inferred).

## 6. WebAuthn

- **Library**: webauthn-ruby (webauthn.rb:3, 437-444), plus about 120 lines of bundled JS.
- **Challenge**: it travels in a hidden field. Rendering the form stores HMAC(challenge) and a
  timestamp in the session (webauthn.rb:368-371; templates/webauthn-auth.str:5).
  - The submitted challenge must match within 600 s (:77, 385-389, 574-582).
  - It is cleared only on success (:262-266).
  - Every GET overwrites it, so a second tab breaks the first.
- **Registration options** (:268-270, 307-317):
  - `attestation 'none'` and `requireResidentKey false`. webauthn_autofill forces
    `residentKey 'required'` for *all* registrations (webauthn_autofill.rb:29-31).
  - `userVerification 'discouraged'` (webauthn.rb:78), or `'preferred'` with autofill.
  - No `authenticatorAttachment`. `excludeCredentials` lists the account's credentials.
  - `pubKeyCredParams` is the library default (unverified).
  - `user.id` is a random id stored per account (:284-305); `user.name` is the email.
  - Adding or removing a credential requires the password.
- **Verification**:
  - The origin and rpId come from `domain`, which defaults to the Host header with a warning
    (:342-352).
  - User verification is not required.
  - The library checks the sign count. Then `UPDATE ... WHERE sign_count = old AND last_use = old`
    must update 1 row (:390-397); concurrent reuse was a [SECURITY] fix in 2.51.0
    (CHANGELOG:9-11).
  - Backup flags are ignored, and transports are not stored.
- **Passkeys vs security keys: not distinguished**, in one table with no flag.
  - With webauthn_login, any credential can be the first factor once a login has been typed.
  - webauthn_autofill adds conditional mediation (javascript/webauthn_autofill.js:6-15) and
    usernameless lookup by credential id (webauthn_autofill.rb:45-58).
- **Does a passkey login skip TOTP?** Not by default.
  - The login sets `authenticated_by=['webauthn']`. If the account has ≥2 methods it is partial,
    and WebAuthn cannot repeat (two_factor_base.rb:149-156), so TOTP, a recovery code or the
    password must follow.
  - Only `webauthn_login_user_verification_additional_factor?` (default false) plus the UV flag
    adds a second entry, 'webauthn-verification' (webauthn_login.rb:13, 32-37, 72-76).
  - A passwordless account with only WebAuthn needs nothing more.
- **Naming and limits**: absent. **Deleting the last credential** is allowed, even on passwordless
  accounts (webauthn.rb:210-248).
- **Issue (inferred)**:
  - Uniqueness is only `(account_id, webauthn_id)`, but autofill resolves the account with
    `WHERE webauthn_id = ?`.
  - Credential ids are visible to anyone through allowCredentials.
  - With `attestation 'none'`, another account could register a victim's credential id and break
    the victim's usernameless login.
  - Use a global `UNIQUE(credential_id)`. The WebAuthn Level 3 spec says a relying party SHOULD
    reject a credential id that is already registered for any user (Level 2 said: to another user).

## 7. Recovery codes

- **Count**: 16 (recovery_codes.rb:39). Each is a 256-bit `random_key` (:245-247).
- **Storage**: **plaintext** (:197), so the codes can be shown again at any time after 2FA and
  password re-entry (:93-134).
- **Use**: a `timing_safe_eql?` comparison, then `DELETE ... WHERE code = ?` must delete 1 row
  (:162-176). There is no attempt limit, which is moot at 256 bits.
- **Regeneration**: only tops the set up to 16 (:105-118, 182-190). The old set can be invalidated
  only by disabling all 2FA (two_factor_base.rb:97-122). Adding codes automatically on 2FA setup
  is opt-in (:36, 253-257).

## 8. Re-authentication ("sudo mode")

- **Password on the form**: most modifications require the current password on the same form.
  That covers changing the password or login, closing the account, TOTP setup and disable,
  WebAuthn add and remove, viewing recovery codes, and disabling 2FA. The rule is
  `modifications_require_password? = has_password?` (base.rb:580-582; two_factor_base.rb:174-180).
- **Recency**: password_grace_period skips the prompt for 300 s after the last password entry,
  kept as a unix time in the session (password_grace_period.rb:5-31).
- **confirm_password**: a route that moves 'password' to the front of `authenticated_by`, dropping
  autologin, remember and email_auth (confirm_password.rb:63-71). Apps gate their own routes with
  `require_password_authentication` (:51-61).
- **Factors**: only the password counts; WebAuthn or TOTP re-auth is absent. Passwordless accounts
  are never asked.

## 9. Rate limiting / lockout

- **Lockout**: counts failed password logins per account. It locks at 100 for 1 day
  (lockout.rb:33, 42), or until the user follows the emailed unlock link.
  - The count never decays; a successful login clears it (:273-276).
  - The unlock link **logs the user in by default** (:32, 136-138); 2FA still applies.
  - It is enforced only on the password route (login.rb:63; lockout.rb:266-271). Passkey and
    email logins bypass it and clear it.
- **A legitimate user under attack** is locked out of password login for up to a day. They need
  the unlock email (one per 300 s) or another first factor.
- **Other limits**: every email type is throttled to one per 300 s per account. TOTP: §5.
- **Per-IP, global and unknown-username limits: absent**, and the documentation gives no advice.

## 10. Audit log and notifications

- **Audit log**: audit_logging piggybacks on every generated `after_*` hook (and `before_logout`)
  that has an account id (audit_logging.rb:31-40; rodauth.rb:278-286).
  - Events covered: login, login_failure, two_factor_authentication,
    otp/webauthn auth failures, change_password, reset_password_request and reset_password,
    otp and webauthn setup and removal, account_lockout, unlock_account, logout.
  - `message` is the action name. `metadata` defaults to nil, so there is no IP or user agent
    unless configured (:9, 75-82). Unknown-login failures are not logged.
  - The insert uses `RETURNING NULL`, so the app role can be INSERT-only (:86-99).
- **Emails sent**:
  - reset link, reset completed, password changed;
  - TOTP setup, disable, lockout, unlock and failed unlock;
  - WebAuthn credential added and removed;
  - unlock, email login link, verify account, verify login change (to the new address), and
    account closed.
- **Absent**: a notice to the *old* address on email change, new-login or new-device alerts, and
  recovery-code alerts.

## 11. Verdict

**(a) Best ideas:**
1. **`clear_tokens(reason)`**: one hook that every security-relevant change calls, in which each
   feature invalidates its own state (base.rb:371 plus 9 overrides). In SQL this becomes one
   `invalidate_credentials(user_id, reason)` function.
2. **Token hygiene**:
   - `<id>_<secret>` tokens, looked up by primary key and compared in constant time;
   - one row per account per purpose, with a deadline and an `email_last_sent` throttle;
   - the token is moved from the URL into the session, then consumed by a POST under `FOR UPDATE`.
3. **Password-hash isolation** using SECURITY DEFINER functions and a second role. It is directly
   adoptable, provided the history table is protected too and the functions' `search_path` holds
   only trusted schemas.
4. **Conditional-UPDATE invariants**: the TOTP last-used step, the WebAuthn sign count, and a
   compare-and-swap on the password hash. Also, server-secret-derived TOTP keys, so that a DB leak
   is not a 2FA bypass.
5. **`authenticated_by` as a set of distinct factors**: "done" means ≥2 distinct factors;
   "required" means the account has ≥2 methods.
6. **otp_unlock's slow, consecutive-success unlock**.

**(b) Weak, or not to copy:**
- **Enumeration**: allowed, with no decoy hash.
- **Recovery codes**: stored in plaintext; store SHA-256 instead.
- **Raw tokens in the DB**: they rely on an *optional* `hmac_secret`. Storing hash(token), as the
  cookied already does for sessions, needs no secret.
- **Sessions**:
  - they live in the cookie, so there is no revocation unless active_sessions is used and
    `check_active_session` is called on every request;
  - there is no rotation when 2FA completes, and no deadline on the partial state;
  - `require_login` is a footgun.
- **WebAuthn**: no global credential-id uniqueness; no names, transports, backup flags or
  timestamps; no passkey/security-key distinction; no last-credential guard; user verification
  off by default.
- **Lockout**: per account only, threshold 100, no decay, no IP throttle; the unlock link logs the
  user in; the TOTP lockout check is racy.
- **Defaults**: a 6-character minimum, and a concatenated pepper. Re-authentication is
  password-only.
- **History**: the 2026 CHANGELOG fixes single-use races (2.47.0), a webauthn_login account
  takeover (2.46.0), TOTP replay (2.50.0) and WebAuthn reuse (2.51.0). These are subtle even
  here; the ~17,600 lines of specs are a good source of test cases.

**(c) Size and suitability**:
- **Size**: about 4,750 non-blank, non-comment lines for the relevant features, rodauth.rb and
  migrations.rb. On top of that: 121 lines of JS, 64 templates, ~17,600 lines of specs.
- **Entanglement**: tight, with Roda, Rack sessions and flash, and Sequel. The code is a DSL of
  overridable methods chained through `super` across modules: `password_match?` is redefined in 4
  features and `clear_tokens` in 9. Much of the state lives in the cookie.
- **Score: 2/5.** An excellent design reference and test oracle, but a poor target for a
  line-by-line translation.
