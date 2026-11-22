# Ory Kratos: authentication design notes

Read at commit `b86338d` (2026-07-29) of https://github.com/ory/kratos, on 2026-11-22, by a
Claude Opus 5.5 subagent, for the survey in [README.md](README.md). Paths are relative to
the clone (`~/cloned/kratos`). Claims marked "(unverified)" come from documentation or
inference instead of code that was read.

The project is in Go and uses go-webauthn v0.11.2 and pquerna/otp v1.4.0 (`go.mod:35,66`). Only the open-source
edition was read. OIDC/SAML, courier internals, the admin API, the SDKs and the new mobile `deviceauthn`
strategy were skipped. Migrations live in `persistence/sql/migrations/sql/` (abbreviated `migrations/` below).

## 1. Data model

- **Generic credentials table.** `identity_credentials(id, identity_id, identity_credential_type_id, config jsonb, version)`
  is paired with `identity_credential_identifiers(identifier, identity_credential_id, type_id)`, which has
  `UNIQUE (nid, identity_credential_type_id, identifier)`
  (`migrations/20191100000001000003_identities.postgres.up.sql`, `migrations/20210817181232000005_unique_credentials.postgres.up.sql`).
  An identity holds `Credentials map[CredentialsType]Credentials` (`identity/identity.go:70`). So there is one row per
  type per identity, and **all of an identity's WebAuthn keys of one type (`webauthn` or `passkey`) sit in one JSON
  array**, so an identity with both types has two arrays. The types are `password`, `totp`, `lookup_secret`,
  `webauthn`, `passkey`, `code`, … (`identity/credentials.go:91-101`).
- **Password.** Stored as `{"hashed_password": "<PHC>"}` (`identity/credentials_password.go`). The default algorithm is bcrypt with cost 12; argon2id is
  optional (`embedx/config.schema.json:2829-2835,2890-2897`).
- **TOTP.** Stored as `{"totp_url": "otpauth://…?secret=…"}`, **in plaintext** in JSONB (`identity/credentials_totp.go`). The `cipher/`
  package (AES-GCM or XChaCha20, keyed from `secrets.cipher`) is used only by the OIDC strategy: for the stored provider tokens
  (`selfservice/strategy/oidc/strategy.go:980-991`, decrypted for export at `identity/identity.go:505`) and the OAuth `state`
  parameter (`selfservice/strategy/oidc/state.go:81`).
- **WebAuthn and passkeys.** Both use the same struct `CredentialsWebAuthnConfig{credentials[], user_handle}`. Each credential stores id,
  public_key, attestation_type, AAGUID, sign_count, clone_warning, display_name, added_at, `is_passwordless`, the
  UP/UV/BE/BS flags and the transports (`identity/credentials_webauthn.go`).
- **Recovery codes (lookup secrets).** Stored as `{"recovery_codes":[{"code","used_at"}]}`, **in plaintext** (`identity/credentials_lookup.go`).
- **Email reset.** Codes are in `identity_recovery_codes(code VARCHAR(64) -- HMACed, used_at, expires_at,
  selfservice_recovery_flow_id FK, identity_recovery_address_id FK ON DELETE CASCADE, identity_id)`
  (`migrations/20220901123209000000_recovery_code.up.sql`). Links are in `identity_recovery_tokens(token, used, used_at, flow id)`, with a unique
  index on the token. The HMAC is HMAC-SHA512/256 keyed with `secrets.session[0]`. Verification tries every
  configured secret, which allows key rotation (`persistence/sql/persister_hmac.go`, `persister_code.go:86-98`). Login, verification and registration codes are handled the same way.
- **Sessions.** `sessions(id uuid, identity_id, token UNIQUE, logout_token UNIQUE, active, issued_at, expires_at,
  authenticated_at, aal, authentication_methods jsonb)`. The bearer token is `ory_st_` followed by 32 alphanumeric characters (about 190 bits). It is stored **in
  plaintext** and looked up directly (`session/session.go:276-284`, `persistence/sql/persister_session.go:356`).
  `session_devices(session_id, ip_address, user_agent, location)` has UNIQUE(nid, session_id, ip, ua)
  (`migrations/20220907132836000000_add_session_devices_table.up.sql`). The cookie is a gorilla securecookie: the HMAC key is the secret and the AES
  key is sha256(secret). It wraps `{session_token, expires_at, nonce}` (`driver/registry_default.go:591-623`,
  `session/manager_http.go:198-200`).
- **Self-service flows.** Each kind has its own table, e.g. `selfservice_login_flows(id, type browser|api, expires_at, issued_at, request_url, csrf_token, ui
  jsonb, internal_context jsonb, active_method, requested_aal, forced, state, submit_count)`
  (`selfservice/flow/login/flow.go:44-168`).
- `identities.available_aal` caches the highest AAL that the identity can reach (`identity/identity.go:82`).
- **Audit log:** absent (see section 10).

## 2. Login state machine

- **No partial state.** After the first factor, Kratos issues a **fully active session**. It has `aal=aal1` and the AMR
  `[{method: password, aal: aal1}]` (`selfservice/flow/login/hook.go:150,262`, `session/manager_http.go:491-527`).
  It lives for the normal session lifespan (default 24h, `embedx/config.schema.json:3005-3010`).
- **"Second factor pending" is a policy check made when the session is read.** `DoesSessionSatisfy(sess, "highest_available")` returns
  `ErrAALNotSatisfied`, which redirects to `/self-service/login/browser?aal=aal2`, when two things hold: the identity owns an
  MFA credential, and the session is aal1 (`session/manager_http.go:337-436`). `/sessions/whoami` applies
  `session.whoami.required_aal`, whose default is `highest_available` (`session/handler.go:259-265`, `embedx/config.schema.json:942-948`).
  So every consumer must go through whoami or `DoesSessionSatisfy`. **Setting that option to `aal1` silently turns off
  second-factor enforcement.**
- **Computing the AAL.** A session is aal2 only if its AMR contains at least one aal1 entry AND at least one aal2 entry. An OIDC or SAML entry at aal2 counts as both
  (`session/session.go:243-274`). So no single local method (password, TOTP, WebAuthn, code, lookup secret) can produce
  aal2 on its own, but a single OIDC or SAML entry at aal2 (an upstream provider that reported MFA) can.
- **Upgrading to aal2.** An aal2 login flow requires an existing session (`login/handler.go:195-198,937-943`). The second-factor
  strategies take the user from `sess.IdentityID`, never from the request (`totp/login.go:120`, `lookup/login.go:115`). Each
  strategy declines any flow whose requested AAL differs from its own (`login/aal.go:13-18`). On success, the method is appended to the AMR of
  the **same** session (`login/handler.go:961-979`).
- **Choosing among second factors.** The aal2 form gets fields from every `AAL2FormHydrator` strategy: TOTP, lookup, non-passwordless
  WebAuthn, and `code` when `mfa_enabled` is set (`login/handler.go:257-273`). The posted `method` selects the strategy. No preference is remembered.
- **Rotation and fixation.** The session token is **not rotated** on aal1→aal2 or on a refresh. The same row is upserted, and only the
  cookie's `nonce` changes (`manager_http.go:198-200`). Authenticating as a *different* identity forces a new session
  (`login/handler.go:972-976`). The CSRF token is regenerated unless the earlier active session belongs to the same identity
  (`manager_http.go:166-183`). An aal1 login attempt while already logged in returns "already logged in" (`login/handler.go:217-225`). A session counts as
  inactive while its identity is disabled (`session/session.go:316-318`).

## 3. Forgot password / reset by email

- **Code method.** A code is 6 numeric digits (`code/strategy.go:567-571`), stored as an HMAC, expiring after 1h (`config.schema.json:1681-1687`), and bound
  to one recovery flow. It is consumed in a transaction with `UPDATE … SET used_at=? WHERE id=? AND used_at IS NULL` (`persister_code.go:105-117`).
- **Brute force.** The flow's `submit_count` is incremented in a separate statement *before* the comparison, and more than 5 submissions are refused
  (`persister_code.go:57-68,129-175`; the default of 5 is at `config.schema.json:1688-1693`). "Resend" deletes the flow's old codes
  (`code/strategy_recovery.go:780-783`) but never resets the counter (nothing in the code resets it). **However, new flows are unlimited.** Each new flow emails the victim and allows another 5 guesses
  against 10^6 possibilities. No limit exists per address or per IP.
- **Link method.** A token is 32 alphanumeric characters (`link/token_recovery.go:81`), stored as an HMAC, bound to the flow, and consumed with `AND NOT used`
  (`persister_recovery.go:75-115`).
- **Invalidation.** Only a newer code *in the same flow* invalidates an older one. Password change, login and a newer flow do not invalidate anything. Codes are
  deleted by cascade with their recovery-address row (the FK in the migration above). I did not verify whether an email change deletes that row
  or updates it in place.
- **Enumeration.** An unknown address gets the same "code sent" UI (`code/strategy_recovery.go:785-790,803-804`). An optional email can be sent to the unknown address
  (`notify_unknown_recipients`, default false; `code_sender.go:232-260`). The known-address path does an INSERT and enqueues an email; the
  unknown-address path does neither, and nothing equalizes the timing (inferred).
- **After success.** Kratos creates a **new** session with the AMR `[{code_recovery, aal1}]` and `authenticated_at=now`, so the session is privileged for 1h, and it
  issues the cookie (`code/strategy_recovery.go:278-298`). The address is marked as verified (`:380-385`). The browser is redirected to a new
  settings flow that shows "change your password within N minutes" (`:307-345`). Changing the password is **not** enforced: the
  `skip_settings` query parameter skips the settings flow (`recovery/flow.go:254-260`).
- **Second factor.** By default the reset **does not bypass 2FA**. Settings require `highest_available` (`settings/handler.go:664-667`), so an
  identity that has TOTP must step up to aal2 before it can change anything, and whoami also rejects the aal1 recovery session. With
  `settings.required_aal=aal1`, access to the email inbox alone is enough to remove TOTP.
- **Other sessions** stay active unless the operator adds the `revoke_active_sessions` hook to `recovery.after`
  (`selfservice/hook/session_destroyer.go:47-54`; the hook is opt-in, `config.schema.json:48-57`).

## 4. Change password (while logged in)

- **Current password:** not required. Instead, the session must satisfy `authenticated_at + privileged_session_max_age > now`, with a default of 1h
  (`password/settings.go:161-163`; default at `config.schema.json:1294-1298`). This check duplicates `IsPrivileged` but differs from it when max_age ≤ 0
  (`session/manager_http.go:542-545`).
- **New password must differ from the old one**, checked by comparing it against the old hash (`password/settings.go:143-150,189-194`).
- **Policy** (`password/validator.go:185-238`): minimum 8 **bytes** (`len()`); rejected if too similar to the identifier
  (Levenshtein distance < 5, or longest common substring > 50%); HIBP k-anonymity on by default with `max_breaches 0`, but
  `ignore_network_errors` defaults to **true**, so the check fails open (`config.schema.json:1725-1756`); bcrypt rejects more than
  72 bytes (`hash/hasher_bcrypt.go:62-69`). No zxcvbn.
- **Other sessions** are revoked only if the `revoke_active_sessions` settings hook is configured (`session_destroyer.go:56-63`). **No
  password-changed email** exists: there is no template for it in `courier/template/email/`.
- **Rehash on login** happens only when the *algorithm* differs (`password/login.go:114-118`). `Understands` only checks the hash format
  (`hash/hasher_bcrypt.go:75-77`), so a change of bcrypt cost or argon2 parameters never triggers a rehash.

## 5. TOTP

- **Secret and generation.** 160-bit secret, 6 digits, 30 s period, via pquerna/otp (`totp/generator.go:27-39`).
- **Enrollment.** A new key is generated each time a settings flow is rendered and is kept in the flow's `internal_context`
  (`totp/settings.go:278-286`). It is saved only after the user submits a valid code (`:186-207`). The session then gets an aal2 AMR entry (`:219-225`).
- **Time window.** `totp.Validate(code, secret)` (`totp/login.go:135`) uses pquerna/otp's fixed options: period 30 s and skew 1, i.e.
  ±1 time step (pquerna/otp v1.4.0 `totp/totp.go:33-47`, read upstream, not in the clone).
- **Replay prevention:** absent. The config stores only `totp_url`, so no used time step is remembered. **Attempt limiting:** absent in the open-source edition.
- **Removal** requires a privileged session. Nothing prevents removing the last second factor (`totp/settings.go:230-242`).

## 6. WebAuthn

- **Library and challenge.** The library is go-webauthn. The challenge (`SessionData`) is kept in the flow's `internal_context` under `<strategy>.session_data`. It is deleted
  after a success (`webauthn/login.go:90,300-304`) but kept after a failure. It lives as long as the flow (1h), plus whatever timeout the library applies (unverified).
- **Two strategies, two credential types, one JSON struct:**
  - **`webauthn`** (`webauthn/settings.go:348-411`, `driver/config/config.go:1570-1584`): `user.id` = the identity UUID's bytes;
    user name and display name = the RP display name, because this strategy never sets `User.Name` and both getters then fall
    back to the RP display name (`x/webauthnx/user.go:33-39`, `webauthn/settings.go:391`); UV always **`discouraged`**; residentKey,
    attachment and attestation left at library defaults; `excludeCredentials` = all existing keys. The global flag
    `webauthn.passwordless` decides whether newly added keys are first factors (aal1) or second factors (aal2)
    (`webauthn/settings.go:290-320`, `webauthn/strategy.go:128-137`). Passwordless mode asks for the username, then sends
    `allowCredentials` (`webauthn/login.go:194-249`); with UV discouraged, it only proves possession of the key.
  - **`passkey`** (`config.go:1586-1633`): residentKey `required`, UV `preferred` (configurable), attestation `none`, attachment
    unset, timeouts configurable. `user.id` is a **new random 64-character alphanumeric string for each registration**
    (`passkey_settings.go:96-100`); it is added as an extra identifier, and `config.user_handle` is overwritten (`:379-387`). Login
    uses `BeginDiscoverableLogin` and finds the identity through the indexed identifier that equals the userHandle, falling back to a
    JSON query on legacy `webauthn` `user_handle` (`passkey_login.go:239-249`, `persistence/sql/identity/persister_identity.go:324-354`).
    Conditional UI: `autocomplete="username webauthn"` plus `mediation:"conditional"` (`passkey_login.go:82-91`,
    `x/webauthnx/js/webauthn.js:154-190`).
- **Verification on login.** RP ID and origins come from config; Kratos itself never inspects the UV flag. The sign count and clone
  warning are persisted best-effort under a row lock, and the clone warning is **deliberately not acted on**, because synced passkeys
  always report 0 (`x/webauthnx/signcount.go:22-66`). BS is updated on each login. For legacy credentials stored without flags, BE/BS
  are copied from the assertion so that the library accepts them (`PasswordlessOnly` / `ToWebAuthnFiltered` in
  `identity/credentials_webauthn.go`).
- **A passkey login does not skip TOTP.** A passkey login is aal1, and passkeys count as 0 MFA credentials (`passkey/passkey_strategy.go:91-100`). So an identity
  that has TOTP must still enter TOTP after a user-verified passkey.
- **Naming, limits, deletion.**
  - Security keys are named by the user (`webauthn/settings.go:292`). Passkeys get the name from the AAGUID registry.
  - I saw no cap on the number of credentials.
  - Removing a passkey, or a passwordless `webauthn` key, is refused when fewer than 2 first-factor credentials exist
    (`passkey_settings.go:306-313`, `webauthn/settings.go:220-227`). Security keys used as a second factor can be removed freely.

## 7. Recovery codes

- **Count, format, entropy:** 12 codes, each 8 characters from `[a-z0-9]`, about 41 bits each (`lookup/settings.go:45,256-260`).
- **Storage:** plaintext JSON.
- **When shown:** on regeneration, followed by a mandatory confirmation step (`:282-287`). They can also be **revealed again** later from a privileged session (`:216-250`).
- **Login and single use.** The check is a plain `==` loop that sets `used_at`. It is followed by a read-modify-write of the identity **outside a transaction** ("We can't use a
  transaction here", `lookup/login.go:127-160`). So two concurrent submissions of one code can probably both succeed (inferred).
- **AAL side effect.** Confirming new codes adds an aal2 AMR entry to the session (`lookup/settings.go:318-324`).
- **Possible self-lockout.** The identity counts as MFA-capable while any code entry exists, even if every code has been used (`lookup/strategy.go:89-103`).
  If codes are the only second factor, the user can be locked out (inferred).

## 8. Re-authentication ("sudo mode")

- **How recency is tracked.** A session is privileged while `session.authenticated_at` is within `privileged_session_max_age`, default 1h (`session/manager_http.go:529-548`).
- **Which actions require it.** Changes to the password, TOTP, WebAuthn, passkeys and lookup codes. Also, generically, any change to credentials, verifiable
  addresses or recovery addresses (`identity/manager.go:532-534` together with `settings/hook.go:252-264`).
- **Which factors satisfy it.** Re-authentication is a login flow with `refresh=true` at aal1 (`settings/error.go:98-119`), so any first factor is enough. The pending settings request is
  parked in a continuity container and replayed after the login (`totp/settings.go:302-308`).
- **The second factor is never re-checked for sudo.** The AMR is append-only (nothing resets it), so an aal2 session stays aal2 after a refresh with only the password.
  Enrolling any factor also moves `authenticated_at` forward (`manager_http.go:450-453`).

## 9. Rate limiting / lockout

- **Absent** in the open-source edition, apart from the counter of 5 submissions per flow for emailed codes (section 3). The `x-ory-ratelimit-bucket` annotations in the API docs
  (e.g. `session/handler.go:237`) are probably meant for Ory's hosted edge (inferred).
- **Effect on a legitimate user.** No lockout exists, so an attacker can never lock the real user out. On the other hand, guessing of passwords, TOTP codes and lookup codes is unlimited.
- **Timing equalizer is broken.** When the user is unknown, login sleeps for `x.RandomDelay(argon2.expected_duration, argon2.expected_deviation)`
  (`password/login.go:79-81`), even when bcrypt is the configured hasher. `RandomDelay` computes `NormFloat64() * (stddev + base)` and then
  clamps the result to [base−dev, base+dev] (`x/time.go:35-42`). With the default 500 ms / 500 ms, about half of the samples clamp to 0 ms (inferred from the
  arithmetic). So the timing still reveals whether a user exists.

## 10. Audit log and notifications

- **Security events.** No audit table exists. Events are emitted as OpenTelemetry span events: LoginSucceeded/Failed, SessionIssued/Revoked/Changed,
  SettingsSucceeded, RecoverySucceeded, and so on (`x/events/events.go:24-51`; emitted e.g. at `login/hook.go:229-238,272-277`). Logrus logs are written too.
  `session_devices` keeps the IP, user agent and Cloudflare geolocation of each session (`session/session.go:286-309`).
- **Emails:** recovery code or link, verification, login and registration codes; optionally a recovery email to unknown
  addresses; optionally the `notify_previous_addresses` hook when an address changes (`selfservice/hook/notify_previous_addresses.go:52-73`).
- An `authenticator_key_added` template and `SendAuthenticatorKeyAddedNotifications` exist, but nothing in this tree calls them
  (`identity/manager.go:795-802`). No email is sent for a password change or for a new login.

## 11. Verdict

**(a) Best ideas, most valuable first**

1. **Derive the AAL from an AMR list stored on the session.** aal2 requires one aal1 entry and one aal2 entry (or one OIDC or SAML
   entry at aal2, which counts as both). `highest_available` is computed from the identity's
   *current* credentials: when a user enrolls 2FA, the enrolling session gets the new AMR entry, and every other aal1 session must step up
   (`session.go:243-274`, `manager_http.go:337-456`). All of this sits behind one gate function.
2. **Handle one-time codes carefully.** They are HMACed with a list of server secrets (so keys can rotate) and bound to a row that represents the ceremony. They are consumed
   with `UPDATE … WHERE used_at IS NULL`. The attempt counter is incremented atomically *before* the comparison, and a resend never resets it
   (`persistence/sql/persister_code.go`).
3. **Generic write-protection rule:** any change to credentials or addresses requires a privileged session (`identity/manager.go:532-534`).
4. **Recovery yields an aal1 session tagged `code_recovery`.** The normal AAL policy then still demands the second factor.
5. **Separate credential types for passkeys and security keys.** Discoverable login looks up the user handle in an indexed identifiers table. `excludeCredentials` lists all keys.
   The clone warning is recorded but does not block login.
6. **Authenticating as another identity creates a brand-new session.** Sessions of a disabled identity stop working.

**(b) Weak, bug-prone or over-complicated; do not copy**

- **A real session stands in for "second factor pending".** Safety depends on every reader applying the right AAL option. Prefer a separate partial state.
- **Secrets and attempts:** no rate limiting; no TOTP replay protection; TOTP secrets, lookup codes and session tokens are stored in plaintext;
  lookup codes are consumed outside a transaction; the timing equalizer is broken.
- **Session and sudo handling:** the token is not rotated on privilege change; sudo needs only a first factor; the AMR grows without bound.
- **WebAuthn and AAL configuration:** a method's AAL comes from a global flag (`webauthn.passwordless`, `code.mfa_enabled`), not
  from the step in which it was used; "passwordless" WebAuthn runs with UV discouraged; passkey UV is not required by default; each
  passkey registration gets its own user handle.
- **Storage design:** one JSONB document per credential type leads to read-modify-write races, row locks and JSON-path queries.
- **Unsafe defaults:** revoking sessions after a reset or password change is opt-in; HIBP fails open.
- **Flow objects (should cookied have them?).** They exist because Kratos is headless: any UI fetches a flow, renders its
  `ui.nodes` and posts back. The row holds the expiry, the CSRF binding (checked against the CSRF cookie, `login/handler.go:764-766`),
  challenges, pending enrollment secrets, attempt counters and continuation state. For cookied, a SvelteKit library, the UI-node schema, the
  browser/API duality and the continuity containers are over-engineering. Copy only a small ceremony row
  `(id, user_id, purpose, secret_or_challenge, expires_at, attempts, used_at)`, bound to the browser by a cookie.
- **Key reuse:** `secrets.session` serves both cookie encryption and the HMAC of codes.

**(c) Size, entanglement and suitability**

- **Size.** About 40,000 non-test Go lines in the packages I read (session, identity, selfservice/flow, the strategies password, totp,
  webauthn, passkey, lookup, code and link, the hooks, hash, webauthnx, and persistence/sql). The repository has about 103,000 non-SDK Go lines in total.
- **Entanglement.** The code is tightly bound to Ory's registry and dependency injection, `ory/x`, herodot errors, the pop ORM, nosurf, JSON-schema-driven identity
  traits and the UI-node form system.
- **Score: 2/5.** The AAL/AMR model and the handling of one-time codes are worth translating. But the code is too large, too driven by configuration, and has too many
  security gaps (rate limiting, TOTP replay, plaintext secrets) to serve as THE reference.
