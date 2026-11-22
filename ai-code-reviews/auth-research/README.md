# Authentication reference survey

2026-11-22. Question: cookied is to gain **change password, forgot password / email reset,
security keys, passkeys, and TOTP**. Which open-source projects are worth learning from, and should
one of them be treated as the reference and translated to TypeScript?

Nothing is implemented here; this directory holds reading notes only.

## Answer

**No project should be translated. Keep cookied's own design as the skeleton and take specific
ideas from several projects.**

- Every full project was scored 2 out of 5 by its reader for "suitability as a single reference to
  translate into a small TypeScript + PostgreSQL library". The scores are judgments, not
  measurements. Each project is tied to its framework (Pyramid, Rails, Django, Roda, Go service
  containers) and each has gaps that cookied should not inherit (table below).
- cookied's existing core is already better than most of them. Session secrets are stored hashed
  (Better Auth, Kratos and rubygems.org store them plain). The login runs a decoy hash for an
  unknown user, which equalizes timing against accounts whose hash has the current argon2
  parameters; at least Warehouse, rubygems.org, Discourse, Rodauth and the Lucia example do nothing
  comparable. There is no application secret to leak.
- The work is small enough to own: the Lucia example's server library is about 1,000 lines,
  `phx.gen.auth`'s generated core about 800, Rodauth's relevant features about 4,750, and
  Warehouse's accounts package about 5,000.

What each source is best for:

| Take | From |
|---|---|
| Overall shape with SvelteKit actions and plain SQL: table list, flow list (it runs on SQLite with in-memory state, so its read-then-write sequences must not be copied to PostgreSQL as they are) | Lucia example ([smaller-references.md](smaller-references.md)) |
| Invariants, token hygiene, edge cases, and a test oracle (17,600 lines of specs; the 2026 CHANGELOG) | Rodauth ([rodauth.md](rodauth.md)) |
| WebAuthn policy: record at registration what the credential can do, enforce it at every login; what to store | webauthn-rs ([kanidm-webauthn-rs.md](kanidm-webauthn-rs.md)) |
| WebAuthn verification code | `@simplewebauthn/server` (a dependency, not a reference) |
| Login as a pipeline of stages; re-authentication that a login does not satisfy | django-allauth ([django-allauth.md](django-allauth.md)) |
| Session records the methods used; the level is derived from them | Kratos, Authelia ([kratos.md](kratos.md), [authelia.md](authelia.md)) |
| Policy: which actions need re-auth, which send email, rate-limit budgets, phishable versus non-phishable factors | Warehouse ([warehouse.md](warehouse.md)) |
| Recovery codes, single-use rows with consumed/revoked columns, column encryption bound to its row | Authelia |
| Reset flow hygiene; second factor demanded during reset | rubygems.org, Discourse ([rubygems.org.md](rubygems.org.md), [discourse.md](discourse.md)) |
| Checklist of real bypasses to write tests against | Better Auth's `two-factor.security.test.ts` and changelogs ([better-auth.md](better-auth.md)); Rodauth 2.46 to 2.51 |
| Emailed-token table design; sudo mode in 10 lines | `phx.gen.auth` ([smaller-references.md](smaller-references.md)) |

## How the projects differ on the points that matter

"2FA" below means the second factor that the account already has.

| Project | After the first factor, the pending login is held as | A passkey login skips the 2FA prompt | TOTP replay protection | Recovery codes stored as | Reset kills sessions by default | During email reset, the 2FA is |
|---|---|---|---|---|---|---|
| Warehouse | signed token in the URL; no authenticated session | no passkeys | last code value only | slow password hash per code | yes | not asked; the user is not logged in, so the next login asks |
| Rodauth | session (a cookie by default) holding a list of factors | no; a setting makes a user-verified passkey count as two | yes, last step, conditional UPDATE (since 2.50) | plain text | only with an optional feature | not asked; the user is not logged in by default |
| django-allauth | pending-login record in the Django session | yes; user verification required | in the cache, by code value | plain-text seed | yes (Django behaviour, unverified) | not asked; not logged in by default; with auto-login enabled, the 2FA stage runs |
| rubygems.org | encrypted cookie session | yes, even without user verification | none | bcrypt per code | yes | asked before the new password (not for links sent after a compromised-password login) |
| Kratos | a fully active session at level 1 | no | none | plain text | no | recovery gives a level-1 session; the default policy then demands a step-up before settings can change |
| Better Auth | a real session is created and then deleted; then a signed cookie plus a row | yes; user verification not required by default | none | one encrypted blob | no | not asked; the user is not logged in |
| Kanidm | in-memory login session (the second factor is checked before the password) | yes; user verification required | none | plain text | only that credential's sessions | not asked: the reset session can replace every factor (email self-service is off by default) |
| Discourse | nothing: password and code are sent together | yes; user verification required | yes, matched step (not atomic) | reduced-cost PBKDF2 per code | yes | asked before the new password (not for passkey-only users) |
| Authelia | a one-factor session; level derived | no: the password is asked next (passkey login is off by default; an experimental flag makes a user-verified passkey count as two) | yes, keyed hash of each used step | keyed HMAC-SHA256 | no | not asked; the user is not logged in |
| Lucia example | session row with a flag | yes; user verification required | none | one code, encrypted | yes | asked before the new password |

No column has a consensus. These are decisions, not conventions to look up.

## Lessons that recur across projects

1. **Spending a secret must be atomic, and must commit together with what it authorizes.** Six of
   ten projects have, probably have, or recently had a double-spend race on a token, TOTP step, or
   recovery code: Rodauth (seven token races fixed in August 2026, then TOTP code reuse and
   WebAuthn assertion reuse in November 2026), Better Auth (two sessions from one 2FA challenge;
   fixed), and, by their readers' inference from the code, Kratos (recovery codes), Discourse (TOTP
   steps, backup codes), rubygems.org (recovery codes) and Kanidm (backup codes). The safe forms
   are a conditional statement, `UPDATE ... SET consumed_at = clock_timestamp() WHERE id = $1 AND
   secret_hash = $2 AND consumed_at IS NULL AND expires_at > clock_timestamp() RETURNING ...`,
   checked for exactly one row; or a `SELECT ... FOR UPDATE` on the row. Either must run in the
   same transaction as the change it authorizes. (`now()` is the transaction's start time, so it is
   the wrong clock for an expiry check late in a transaction.) A TOTP step is spent the same way:
   `UPDATE ... SET last_step = $2 WHERE user_id = $1 AND last_step < $2`. cookied's PL/pgSQL
   functions are the natural home.
2. **A half-authenticated login must not be a session.** Where it is (Kratos, Authelia, the Lucia
   example, Rodauth's partial sessions), every reader of the session has to remember to check a
   flag or level, and a missed check fails open. Better Auth creates a real session and then
   deletes it, which has already caused two bypasses. Prefer a separate pending-login row with its
   own cookie and a 5 to 15 minute expiry, and create the session only after the last stage
   (allauth's design, in a table).
3. **Record on the session which methods were used** (Kratos, Authelia, allauth and Rodauth all
   do; allauth and Authelia also record when). "Is two-factor satisfied", "is this recent enough
   for a sensitive action", and "was a phishable factor used" then read from one place.
4. **Email becomes the master key unless designed otherwise.** In Authelia (default settings), and
   in Kanidm once its optional email self-service is enabled, control of the mailbox alone
   replaces every factor. rubygems.org (with one exception), Discourse, the Lucia example and The
   Copenhagen Book demand the existing second factor before a reset is accepted.
5. **Every security-relevant change needs one invalidation hook.** Rodauth's `clear_tokens(reason)`
   is called on password change, reset, login (email) change, account verification, unlock and
   close, and each feature drops its own state there. It is not called when a second factor is
   added or removed; cookied's equivalent should be. Projects without such a hook leak: in
   Warehouse, Discourse and rubygems.org a reset link sent to the old address survives an email
   change; in Better Auth and Kratos sessions survive a reset.
6. **Per-account lockout is a trade, and nobody solved it.** Projects with a per-account limit let
   an attacker lock the user out of password login (Warehouse, allauth, Authelia, Rodauth, Kanidm,
   rubygems.org); projects without one allow distributed guessing (Discourse, Better Auth, Kratos).
   An escalating delay that is reset by a success (the Lucia example's `Throttler`) is milder than
   a ban; Kanidm's delays end in a lock until midnight. A passkey login path that is not subject to
   the password lock gives the real user a way in.
7. **Slow hashes on recovery codes are a mistake.** Warehouse and rubygems.org run 8 to 10
   password-hash computations per wrong guess, and Discourse 10 reduced-cost PBKDF2 computations.
   A code with 128 bits of entropy needs only SHA-256, or a keyed HMAC as in Authelia. (A short
   code is different: it needs an attempt limit, and a slow or keyed hash.)
8. **WebAuthn records are thin almost everywhere.** Only webauthn-rs, Authelia, Kratos and Better
   Auth store the backup-eligible and backup-state flags; Discourse stores no sign count, and
   allauth keeps only the registration response and never updates or checks a counter. No
   application calls the Signal API (which tells the browser that a credential was removed).
   Conditional create (silently adding a passkey after a password login) appears only as an option
   of Better Auth's client. SimpleWebAuthn supports both.

## What this suggests for cookied

- **Tokens**: reuse the session cookie's structure for every emailed or one-time secret: a row id
  plus a random secret, with only a hash of the secret in the row. Links need a URL-safe encoding
  (the cookie's own text form contains a space, `+` and `/`). Rodauth's tokens have the same
  `<id>_<secret>` outline, although Rodauth stores the raw key and sends an HMAC of it. An unkeyed
  hash, and so no server secret, is enough only for secrets of 128 bits or more; a short emailed
  code needs an attempt counter and a keyed hash (Kratos, Discourse). For links: move the token out
  of the URL on the first GET, and send `no-store` and no referrer (rubygems.org, Rodauth).
- **Invalidation**: one function that every change of password, email address or factor calls in
  its own transaction, and that drops what the change makes stale: reset tokens, pending logins,
  WebAuthn challenges, and sessions.
- **Sessions**: add the methods used and the time of the last re-authentication. On a password
  change, delete the user's other sessions in the same transaction; on a reset, delete all of
  them. That alone misses a login that verified the old password before the change committed and
  inserts its session afterwards. So the statement that creates a session (or a pending login)
  must itself check that the credential which was verified is still current. Warehouse's
  `password_date` stamp, Kanidm's credential id on each session, and Rodauth's compare-and-swap on
  the hash are three forms of this. Updating a re-authentication time on the session row elevates
  every holder of that cookie; rotating the session secret on elevation (as Authelia does at every
  level change) limits that.
- **WebAuthn**: one credentials table with a `kind` (passkey or security key), as in Discourse.
  Globally unique credential id (Rodauth lacks this and its reader describes the resulting
  problem). A random per-user handle, not the user id. Store public key, sign count, transports,
  AAGUID, backup-eligible, backup-state, name, created and last-used times; after each login,
  update counter and backup-state with a conditional UPDATE. Passkey: user verification required
  at registration and at login, enforced from the stored kind and not from what the client sends.
  Security key: user verification not required; ask for a non-discoverable credential, which is a
  preference that an authenticator may ignore. Attestation none. Relying-party id and allowed
  origins from configuration, never from the request (Rodauth and allauth default to the Host
  header; Better Auth trusted the request's origin until a fix). Challenges in a server-side row that is typed by ceremony, single use, at
  most 5 minutes, and bound to the browser and to the session or pending login that started it.
  SimpleWebAuthn verifies the assertion against a credential that the application hands it: the
  application must look the credential up by id, and for a usernameless login check that the
  returned user handle belongs to the credential's owner. Refuse to delete the last credential
  that the user can log in with, under a lock on the user row.
- **TOTP**: SHA-1, 6 digits, 30 seconds, 160-bit secret, one step either side. Keep the pending
  secret server-side until one code confirms it, and record that code's step as used. Store the
  last accepted step and advance it with a conditional UPDATE. This is small enough to write on
  `node:crypto`; `otplib` is the dependency alternative and also reports the matched step.
- **Recovery codes**: 10 codes of 128 bits or more each, one hashed row each, consumed atomically,
  shown once, replaced as a whole under a per-user lock so that only one batch is ever valid, email
  on generation and on use (Authelia). They belong with the first second factor, not before it.
- **Re-authentication**: a per-route maximum age (Warehouse). Which factors satisfy it must be
  defined per action from what the account has enrolled (for example: a second factor if one is
  enrolled, otherwise the password), not by comparison with how the session was created.
- **Rate limits**: in PostgreSQL (cookied has no Redis), per account and per IP address, with a
  separate budget for the second factor and one for every action that sends email. Take an attempt
  before verifying and give it back on success (allauth), so that concurrent guesses cannot all
  pass the check before any failure is counted.
- **Events**: a table of security events, shown to the user (Warehouse), plus notification emails.

## Things to settle before implementing

1. **Email is the largest item on the list, and the reset flow depends on it.** cookied has no
   email column. Email reset drags in addresses, verification, an email-change flow (confirm the
   new address, notify the old one), sending, and enumeration defenses. cookied need not own all
   of that: the application could keep the addresses and pass in a verified address and a send
   callback. Suggested order: change password; session methods and re-authentication; TOTP together
   with recovery codes; WebAuthn (both kinds together: one table and one verification path, with
   two sets of options); email and reset last. Alternatives worth weighing: an emailed login link
   plus re-authentication instead of a reset flow (`phx.gen.auth` removed its reset flow this way;
   it has no second factors, so in cookied the link would still have to pass the second-factor
   stage), or operator-issued reset tokens with no email at all (Kanidm).
2. **Does a passkey with user verification satisfy two-factor?** Yes, deliberately and with user
   verification required: allauth, Kanidm, Discourse, the Lucia example. Yes by omission, without
   requiring user verification: rubygems.org, Better Auth. No by default: Kratos, Authelia,
   Rodauth. webauthn-rs argues yes and warns against stacking TOTP on top.
3. **Must passkeys be discoverable?** Usernameless login needs a discoverable credential
   (`residentKey: required`: Discourse, allauth, the Lucia example, Kratos's `passkey` strategy).
   webauthn-rs
   deliberately asks for non-discoverable ones and a username-first login, because discoverable
   credentials use up the limited storage of hardware keys.
4. **Does a reset require the existing second factor, or merely not log the user in?** And what is
   the path for a user who has lost the second factor and the recovery codes: none (support by a
   human, as PyPI does), or something automatic?
5. **TOTP secrets at rest.** Seven of ten store them plain by default (Warehouse, Rodauth,
   allauth, rubygems.org, Kratos, Kanidm, Discourse). Encrypting them introduces cookied's first
   server-side key. Rodauth's optional alternative derives the user's secret by HMAC from a stored
   value, which has the same key requirement.
6. **Session lifetime and existing sessions.** cookied sessions have no server-side expiry today:
   the row holds only `birth_time`, and the cookie is renewed for 400 days on every request.
   Recorded methods and re-authentication times presuppose a lifetime policy. Also: when a user
   enables a second factor, are their other password-only sessions ended, or asked to step up
   (Kratos)? When a factor is removed, do the sessions that it created end (Kanidm)?
7. **System-versioned tables keep secrets.** `users` is system-versioned by the `periods`
   extension, so `users_history` keeps a row version holding each replaced `hashed_password`. The
   same would happen to TOTP secrets and credential rows. Decide which new tables are versioned,
   and whether history of secret columns should be kept at all.
8. **Password-hash isolation** (Rodauth): a second database role and two `SECURITY DEFINER`
   functions so that the application role cannot read hashes. It fits cookied's style and can be
   added independently, but the login query (which selects `hashed_password` today) and
   `users_history` must change with it.
9. **Upgrade path.** cookied is a published library with an installed schema; each new table and
   column needs a migration that existing consumers can apply.

## Method and limits

- Candidates came from Kagi, web search, GitHub topic and code search, and Hacker News (via Scry).
  Eighteen repositories were cloned into `~/cloned/`.
- Warehouse and the smaller references were read by Claude Fable 5.2. The other eight reports were
  each written by a Claude Opus 5.5 subagent working from the same eleven questions.
- Claude Fable 5.2 then re-read the code behind these claims of the eight reports, and all held:
  rubygems.org's usernameless login with user verification discouraged, and its TOTP check without
  replay protection; Rodauth's 2026 CHANGELOG entries, and its usernameless lookup by credential
  id alone; Discourse's passkey login path, its rotation statement, and the absence of a sign
  count; Better Auth's plain session-token column, the hook that deletes the session, and the
  default of `revokeSessionsOnPasswordReset`; allauth's lockout key, identity `encrypt`, and the
  conditions under which the second-factor stage is skipped; Kratos's `RandomDelay` arithmetic and
  level computation; webauthn-rs's passkey registration options; Authelia's elevation defaults and
  level derivation. Other claims in those reports were not re-read.
- The commit that added these files was reviewed by five automated reviewers, three of which
  checked claims against the upstream code. Their corrections that survived a second look have
  been applied here and in the per-project files.
- Nothing was built or run. Several readers report probable upstream bugs found by reading (Kratos
  `x/time.go:35-42`, allauth `account/adapter.py:772`, Kanidm `credential/mod.rs:580-594`,
  Discourse `email_token.rb:58-63`). They are leads, not confirmed defects, and have not been
  reported upstream.
- Considered and not read: Zitadel, Keycloak, Hanko, Pocket ID, Rauthy, Mozilla Accounts (fxa),
  GitLab, Gitea/Forgejo, Mastodon, Sentry, Bitwarden, privacyIDEA. They are either identity
  servers of the Kratos kind or large applications whose auth is as entangled as Discourse's.
