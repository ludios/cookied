# Kanidm + webauthn-rs: authentication design notes

Read at commit `fe85960` (2026-11-19) of https://github.com/kanidm/kanidm and at commit `6d8d4d1`
(2026-11-04) of https://github.com/kanidm/webauthn-rs, on 2026-11-22, by a Claude Opus 5.5 subagent,
for the survey in [README.md](README.md). Paths are relative to the clones: unprefixed paths are in
`~/cloned/kanidm`, and paths prefixed `wrs:` are in `~/cloned/webauthn-rs`. Claims marked
"(unverified)" come from documentation or inference instead of code that was read.

Kanidm does not use SQL. Every credential and session is a typed attribute on the person entry in
Kanidm's own replicated entry database. In-progress login state and lockout counters live in
in-memory maps on each server.

## 1. Data model

- **Password + second factors = one "primary credential"**: `Credential { type_, uuid, timestamp }`
  (server/lib/src/credential/mod.rs:82-91), where `CredentialType` is `Password |
  GeneratedPassword | PasswordMfa(Password, HashMap<label, Totp>, HashMap<label, SecurityKey>,
  Option<BackupCodes>) | Webauthn` (mod.rs:98-109). Invariant: a `PasswordMfa` has at least one
  TOTP or security key (mod.rs:878-886). Removing the last second factor downgrades the credential
  to `Password` and drops the backup codes (mod.rs:530-541, 740-742).
- **Password**: argon2id, with parameters calibrated to a time target
  (libs/crypto/src/lib.rs:77-90, 197-260).
- **TOTP secret**: 32 random bytes, stored **plain** with step, algorithm and digit count
  (credential/totp.rs:17, 175-186; server/lib/src/be/dbvalue.rs:108-116).
- **Backup codes**: stored **plain** as a `HashSet<String>` (dbvalue.rs:148-150).
- **Security keys**: serialized webauthn-rs `SecurityKey` values inside the primary credential
  (dbvalue.rs:234-242).
- **Passkeys**: two separate attributes, `passkeys` and `attested_passkeys`, each mapping a Kanidm
  uuid to `(label, Passkey)` (credupdatesession.rs:168-174; account.rs:680-707). Per credential,
  webauthn-rs stores: cred_id, COSE public key, counter, transports, `user_verified`,
  `backup_eligible`, `backup_state`, the UV policy used at registration, extensions, and the
  attestation (wrs:webauthn-rs-core/src/interface.rs:307-352).
- **Sessions**: `user_auth_token_session` maps a session_id to `Session { label, state:
  ExpiresAt|NeverExpires|RevokedAt, issued_at, issued_by, cred_id, scope, type_ }`
  (server/lib/src/value.rs:1201-1211). The bearer token is an ES256-signed JWS
  (authsession/mod.rs:1561-1570); no session secret is stored. A token is valid only if its
  signature verifies and an unrevoked record with the same expiry exists (account.rs:770-831).
  Without a record, a 5-minute grace window applies (proto/src/constants.rs:55; account.rs:833-844),
  because records are written asynchronously (§2).
- **Reset tokens ("intent tokens")**: `credential_update_intent_token` maps the **plain** token to
  `Valid | InProgress | Consumed` (value.rs:141-155; credupdatesession.rs:1162-1175) and is looked
  up by the plain value (credupdatesession.rs:1290-1293).
- **Soft locks**: not persisted; each server keeps credential uuid → `CredSoftLock` in memory
  (server.rs:76-78). An admin clears a lock with the `softlock_expire` attribute
  (server.rs:1345-1352).
- **Constraints**: absent: no check that a WebAuthn credential ID is unique across accounts, though
  webauthn-rs says the RP "MUST assert" it (wrs:webauthn-rs/src/lib.rs:653-654). Low impact,
  because login is username-first.

## 2. Login state machine

- **State**: an in-memory `AuthSession` on one server, keyed by `uuid_from_duration(ct, sid)`, i.e.
  the time plus the server id (server.rs:1205; utils.rs:24-38). The key is guessable, but the
  client only receives it inside a server-signed JWS, as a header or cookie
  (https/v1.rs:2946-2978; https/mod.rs:120-137). Purged after 300 s (constants/mod.rs:173;
  server.rs:1182-1192). Not bound to IP address or user agent.
- **States**: `Init(NonEmpty<CredHandler>) → InProgress(one handler) → Success | Denied`
  (authsession/mod.rs:1073-1083). Init answers `Choose(mechs)` (1266-1270), and the client picks
  one complete mechanism with `Begin` (1469-1518): `PasswordTotp`, `PasswordBackupCode`,
  `PasswordSecurityKey` or `Passkey`. A wrong credential type or step order leads to the terminal
  `Denied` (581-586). Each handler snapshots the credential at Init (1140-1142).
- **Order: second factor first, then password** (`// MFA first`, 509; 603; 704), "to prevent drive
  by bruteforce against the password" (book/src/accounts/authentication_and_credentials.md:29-31).
- **Skipping 2FA**: password-only is offered only when the account has no MFA handler
  (1187-1192). With several TOTPs, any one may match (515-519).
- **On success**: a new random session id (1637) in a newly signed token; the session record is
  *queued* as a `DelayedAction` (1689-1700). The response sets an `HttpOnly`, `SameSite=Lax`,
  `Secure`, domain-wide bearer cookie and removes the auth-session cookie (v1.rs:2988-3000). A
  fresh token per login rules out fixation.
- **Enumeration**: unknown usernames get `InvalidUsername` (server.rs:1222;
  https/views/login.rs:539-546), and `Choose` reveals which credential types an account has.
- **Gaps**: account credential policy (e.g. "MFA required") is **not enforced at login** ("TODO:
  We can't yet fully enforce account policy on auth", 1165-1169), only at credential edits. A
  correct password that was later badlisted is denied at login (460-462); only an admin reset
  recovers the account.

## 3. Forgot password / reset by email

Every reset uses an **intent token**, which opens a credential-update session (§4) instead of
setting a password. An admin can generate one as a link or QR code (credupdatesession.rs:1122-1141)
or have it emailed (1062-1089), and users can request self-service recovery by email (1012-1059),
which is **disabled by default** (server/lib/src/server/mod.rs:148).

- **Entropy**: 4×5 characters from a 31-character alphabet (utils.rs:55-78, 82), about 99 bits (the
  comment's "2^112" is wrong). Stored plain.
- **Expiry**: default 1 h, clamped to [5 min, 1 day] (credupdatesession.rs:43-49, 1153-1157).
- **Lifecycle**: exchange → `InProgress` plus a 15-minute session (1352-1449); exchanging again
  orphans the earlier session (1374-1389); commit → `Consumed` (1592-1629); cancel → `Valid`
  (1767-1811). The email has an unauthenticated revoke link → `Consumed` (1214-1272;
  tools/mail_sender/src/main.rs:99-121).
- **Other invalidation**: none. Newer tokens do not invalidate older ones; only expired ones are
  pruned (1177-1199). Password change, email change and login leave tokens valid.
- **Enumeration and timing**: the POST always shows the same page after a 500 ms deadline
  (views/recover.rs:20, 84-118) and requires an 18-bit HMAC proof-of-work bound to the email and a
  signed nonce cookie, valid 30 s (views/csrf.rs:14-22, 72-141). Exactly one account must match the
  email (credupdatesession.rs:1036-1039).
- **2FA**: the session starts with a copy of all existing credentials (884-907). Setting a password
  keeps the TOTP (credential/mod.rs:686-688), but the same session can remove the TOTP, delete the
  primary credential or add a passkey: whoever controls the mailbox controls every factor, so a
  reset **bypasses 2FA**.
- **Sessions**: the password change revokes sessions issued by the old primary credential; sessions
  issued by a passkey survive (§4).
- **Afterwards**: not logged in; commit issues no token (https/views/reset.rs:333-352). No
  notification.

## 4. Change password (while logged in)

- **Staging**: every credential edit happens in a *credential update session*: an in-memory copy,
  limited to 15 minutes (credupdatesession.rs:43, 979), with a JWE-encrypted handle (988-993).
  Commit applies everything at once, only if `can_commit` passes the policy checks, including "at
  least one credential remains" (217-292, 1554-1576).
- **Current password**: not asked; opening the session requires `AccessScope::ReadWrite`, i.e. a
  recent re-auth (616-622; §8).
- **Policy**: minimum 10 if the account policy requires MFA, 15 if a password can be the only
  factor (accountpolicy.rs:37, 176-182); maximum 128 graphemes; reject passwords containing the
  email, spn, name, display name or RADIUS secret (account.rs:572-586;
  credupdatesession.rs:1918-1934); zxcvbn `Score::Four` required (1937-1940); local admin-managed
  badlist (2054-2060). No HIBP.
- **Other sessions**: every primary-credential edit mints a new uuid ("Rotate the credential id on
  any change to invalidate sessions.", credential/mod.rs:694), and the session plugin revokes
  sessions whose `cred_id` is gone ("Revoking auth session whose issuing credential no longer
  exists", plugins/session.rs:85-86). This includes the current session if it was created with the
  password (unverified, inferred).
- **Rehash on login**: a delayed `PwUpgrade` carries the cleartext through an in-memory channel
  (authsession/mod.rs:410-424; server.rs:2148-2170) and keeps the uuid (credential/mod.rs:458-462).
- **Notification**: none.

## 5. TOTP

- **Secrets**: 32 bytes, HMAC-SHA256, 6 digits, 30 s (totp.rs:17-18, 175-186). Imports may be SHA1
  or SHA512 with 8 digits (totp.rs:34-44, 126-162).
- **Enrollment**: a valid code is required. If it matches only as SHA1 (Google Authenticator and
  Authy ignore the algorithm), the user must explicitly accept the downgrade
  (credupdatesession.rs:2232-2271, 2277-2320). Labels: unique, non-empty (2218-2230).
- **Window**: current and previous step only (totp.rs:246-255).
- **Replay prevention**: **absent**; no used step is remembered.
- **Attempts**: each of the first 2 failures locks for 1 s; from the 3rd failure on, the lock lasts
  until the end of the current TOTP step (30 s by default) (softlock.rs:116-136).

## 6. WebAuthn

**Library**: webauthn-rs (same authors). Its API has one type per use case, each sending different
options:

| Option | `Passkey` | `SecurityKey` | `AttestedPasskey` |
|---|---|---|---|
| attestation | none | none, or direct if a CA list is given | direct; packed/tpm only |
| residentKey | discouraged | discouraged | discouraged |
| userVerification | **required** | preferred | **required** |
| attachment / hints | none / none | caller's choice / security-key | caller's choice / client-device, security-key |
| credProtect | UV-required, not enforced | same | UV-required, enforced; plus minPinLength, hmac-secret |
| backup-eligible (BE flag set, whatever BS says) | allowed; BE false→true allowed later | allowed; may not change | rejected |

Sources: wrs:webauthn-rs/src/lib.rs:537-580, 840-913, 1142-1211 (registration); 677-697, 957-983,
1251-1281 (authentication). All types: ES256, ES384, RS256 (wrs:webauthn-rs-proto/src/cose.rs:45-56);
32-byte challenge (wrs:webauthn-rs-core/src/constants.rs:2); 300 s timeout; `user.id` = RP-supplied
UUID. The table shows the defaults: the builder option `danger_set_user_presence_only_security_keys`
makes `SecurityKey` use userVerification discouraged and no credProtect (lib.rs:383-385, 859-883,
965-969).

**Rationale in the docs**: for a passkey, "You *should* NOT pair this authentication with any other
factor" (lib.rs:481-482); a security key with UV means "a total of three factors"
(lib.rs:733-738); resident keys can "brick many ctap2.0 devices by exhausting their storage" (lib.rs:62-65); "We don't
recommend conditional UI" (feature-gated, lib.rs:156-171); challenge state must stay on the server
(serialization is feature-gated, lib.rs:83-103); UV "preferred" is ambiguous ("This is why
preferred is bad", wrs:designs/authentication-use-cases.md:121), so the library records UV at
registration and enforces it later (wrs:webauthn-rs-core/src/core.rs:850-871).

**What to store**: the whole opaque `Passkey` / `SecurityKey`; after each login call
`update_credential(&AuthenticationResult)` and persist (wrs:webauthn-rs/src/interface.rs:79-100).

**Verification** (core.rs): registration checks type, challenge, origin, cross-origin, rpIdHash,
UP, UV (474-550), a requested algorithm (713-724), optional rejection of backup-eligible (BE)
credentials and rejection of BS-without-BE (726-737), and the exclude list (739-746).
Authentication repeats the base checks, rejects a BE change except the allowed upgrade (878-888),
and verifies the signature. Counter: if either value
is non-zero, it must strictly increase, else `CredentialPossibleCompromise` (1186-1205). Transports
are stored and returned in `allowCredentials` (999-1006). `userHandle` is not checked
(username-first).

**Kanidm**:

- **Enrollment**: only passkeys, and attested passkeys when account policy supplies a CA list
  (credupdatesession.rs:2477-2570, 2599-2649). There is no security-key enrollment path any more;
  security keys exist only in legacy `PasswordMfa` data. Passkeys and security keys are kept apart
  by separate attributes and separate types. Neither is requested as discoverable (residentKey
  `discouraged`, which an authenticator may ignore), and login never relies on discoverability.
- **Options**: `user.id` = account uuid, name = spn (2500-2505). `excludeCredentials` is always
  `None` (`// TODO!!!`, account.rs:764-768), so one authenticator can be registered twice.
- **Challenges**: registration state lives in the update session and is cleared on any finish
  attempt (2537-2540); login state is single-use via `CredVerifyState` (authsession/mod.rs:791-794).
- **Login**: username-first, with all the user's passkeys in `allowCredentials` (1207-1224); no
  conditional UI; a passkey alone completes the login, with no TOTP (819-823); attestation is
  re-verified at every login (871-877); `allow_subdomains(true)` (server.rs:202-203).
- **Management**: labels unchecked (2516-2547); a commit leaving no credential is refused (281-289);
  counter updates are asynchronous (612-624, 805-817; server.rs:2214-2240).

**Likely bug** (inferred from code; not run; no test covers it). Whenever a login result
`needs_update`, `gen_webauthn_counter_mod` writes back `update_webauthn_properties(...)` of the
primary credential (account.rs:668-677). For `PasswordMfa`, that function *always* returns a copy
with `uuid: Uuid::new_v4()`, even when none of its keys matched (credential/mod.rs:580-594), and the
session plugin then revokes every session issued by the old uuid (§4). So a password+security-key
login, whose counter normally changes, would revoke all password-MFA sessions, including the new
one once its 5-minute grace window ends (its record is queued after the counter update,
authsession/mod.rs:615 vs 1689). A login with a counter-bearing passkey would revoke the user's
password+TOTP sessions.

## 7. Recovery codes

- **Format**: 8 codes (utils.rs:51-53), each 20 characters (~99 bits), stored plain; shown once at
  generation (credupdatesession.rs:2385-2409).
- **Use**: only on `PasswordMfa` (credential/mod.rs:806-828); code first, then password
  (authsession/mod.rs:703-780). The code's removal is queued as soon as the code matches, so a
  wrong or abandoned password step still spends it (709-718). Regeneration replaces the set and
  rotates the credential uuid.
- **Single use is not atomic**: removal is a delayed action (709-718; server.rs:2243-2262), and each
  auth session copies the codes at Init (340-357), so a code can be reused by an auth session
  started before removal lands, or on another replica (unverified, inferred).
- **Re-auth after a backup-code login**: the comment says it "fall[s] back to the password"
  (1306-1308), but `build_from_password_only` returns `None` for `PasswordMfa` (391-405), so re-auth
  is denied (unverified, inferred).

## 8. Re-authentication ("sudo mode")

- **Scopes**: person sessions are `PrivilegeCapable`: their token purpose `ReadWrite { expiry:
  None }` acts as read-only, and only a future `ReadWrite { expiry }` grants writes
  (server.rs:782-795). Logging in with `privileged=true` gives read-write capped at 1 h
  (account.rs:407-418).
- **Factors**: `reauth_init` requires a `PrivilegeCapable` session (reauth.rs:60-69) and accepts
  only **the credential id and auth type that created the session** (authsession/mod.rs:1303-1379):
  that one passkey, or password+TOTP, etc. GeneratedPassword, Anonymous and OAuth2 sessions cannot
  re-auth (1719-1722). So a stolen password cannot elevate a passkey session. Soft locks apply
  (reauth.rs:84-134).
- **Result**: the token is re-issued with the same session_id and privilege until now + 600 s by
  default (accountpolicy.rs:89; maximum 3600); the session expiry is unchanged ("We don't want a
  re-auth to extend a time bound session", account.rs:464-474).
- **Weaknesses**: the privilege exists only in the signed token, so it cannot be revoked without
  revoking the session; the session id is not rotated on elevation.
- **Actions**: every write requires `ReadWrite`, including opening a credential update
  (credupdatesession.rs:616-622). Logout is exempt (account.rs:984-987).

## 9. Rate limiting / lockout

- **Mechanism**: per-credential soft lock, in memory, per server (softlock.rs;
  server.rs:1245-1272, 1337-1369, 1392-1445); auth init is serialized by a semaphore
  (server.rs:220, 1245). No per-IP or global limit (searched; none found).
- **Password policy**: after a failure, wait 1 s (under 3 failures), 3 s (under 9), 5 s (under 25),
  10 s (under 100); from 100 failures, locked until the **next UTC midnight**
  (softlock.rs:79-115). Success does not reset the count (softlock.rs:14-15). TOTP: §5.
- **Coverage**: only `Password`, `PasswordTotp` and `PasswordBackupCode`; not `PasswordSecurityKey`
  or passkeys (authsession/mod.rs:1440-1451).
- **Legitimate user under attack**: a password-only account can be locked until midnight in about
  14 minutes (100 failures at the delays above; my arithmetic); a password+TOTP user can be kept
  locked indefinitely with 3 wrong codes per 30 s; passkeys stay usable. Because the password is
  checked after the TOTP, guessing the password requires a valid TOTP. Each extra server multiplies
  the attacker's budget, and a restart clears all locks.

## 10. Audit log and notifications

- **Audit**: only `AuthenticationDenied { source IP, uuid, spn, time }` (server/lib/src/idm/audit.rs),
  written as a JSON log line (server/core/src/lib.rs:1275-1283); otherwise ordinary tracing logs.
  Users and admins can list session records, including revoked ones (account.rs:1118); that is a
  session list, not an event log.
- **Emails**: only the reset link (with a revoke link) and signup (proto/src/v1/message.rs:6-21;
  tools/mail_sender/src/main.rs:93-133). Nothing for password changes, new logins or factor changes.

## 11. Verdict

**(a) Best ideas, most valuable first**

1. **Sessions die with the credential that created them**: each session records its issuing
   credential id; every change to the credential mints a new id; sessions whose id disappeared are
   revoked (credential/mod.rs:694; plugins/session.rs:53-97). In PostgreSQL: a new credential row
   per change, and `sessions.credential_id … ON DELETE CASCADE`.
2. **The password and its second factors form one credential**, and login offers only complete
   mechanisms (password+TOTP, password+backup code, passkey), never "password, then optional 2FA";
   password-only exists only when there is no MFA. This rules out "skip the second factor" bugs by
   construction.
3. **Re-auth only with the credential that created the session**, as a short privilege window
   inside a long session.
4. **Second factor before password**, so password guessing requires the second factor (but spend a
   recovery code only once the password also passes, unlike Kanidm, §7).
5. **Staged credential edits committed atomically** after policy checks; a reset grants a
   time-limited credential-update session rather than a "new password" form.
6. **webauthn-rs policy**: UV required; resident keys discouraged; store UV, BE, BS and the
   registration policy per credential and enforce them later; challenge state only on the server.

Smaller ideas: minimum length 15 for single-factor passwords (10 with MFA); detect SHA1-only
authenticator apps at enrollment; a constant-time, always-positive recovery response; a revoke link
in the reset email.

**(b) Weak points, or things not to copy**

- **Asynchronous "delayed actions" for security state** (backup-code consumption, counter updates,
  session records): single use is not atomic, and session checks need a grace window. With
  PostgreSQL, do these writes in the login transaction.
- The probable uuid-rotation bug (§6), and wrong comments (entropy in §3, backup-code re-auth in §7).
- Plain backup codes and intent tokens; no TOTP replay protection; no notifications.
- No per-IP limiting; locks are in memory and per server; the lock until UTC midnight lets an
  attacker deny service to password-only accounts.
- A reset hands every factor to whoever controls the email. Account policy is not enforced at
  login. `excludeCredentials` is unimplemented.
- Choosing the mechanism before any credential costs a round trip and reveals the account's
  factors.

**(c) Size, entanglement, suitability**

- **Size**: auth-relevant Kanidm code, excluding tests, is ~7,000–8,000 lines of Rust (authsession
  ~1,770, credupdatesession ~2,900, credential/ ~1,500, reauth ~180, auth parts of server.rs and
  account.rs ~1,200, session plugin ~190). webauthn-rs-core is ~9,000 lines including tests and
  attestation formats; webauthn-rs-proto ~1,900.
- **Entanglement**: deep: Kanidm's entry/attribute database, access-control engine, replication,
  plugin pipeline, concurrent in-memory maps and key objects.
- **Kanidm: 2/5.** Excellent ideas, but the asynchronous, replicated consistency model is the
  opposite of one PostgreSQL transaction, so the code would not translate.
- **webauthn-rs: 4/5** as the reference for WebAuthn *policy* (the table, stored fields and
  checks). Port the policy, not the code: in TypeScript, configure an existing library (e.g.
  SimpleWebAuthn) the same way.
