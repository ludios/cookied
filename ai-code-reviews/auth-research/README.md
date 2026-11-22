# Authentication reference survey

2026-11-22. Question: cookied is to gain **change password, forgot password / email reset,
security keys, passkeys, and TOTP**. Which open-source projects are worth learning from, and should
one of them be treated as the reference and translated to TypeScript?

Nothing is implemented here; this directory holds reading notes only.

## Answer

**No project should be translated. Keep cookied's own design as the skeleton and take specific
ideas from several projects.**

- Every full project scored 2 out of 5 as a single reference. Each is tied to its framework
  (Pyramid, Rails, Django, Roda, Go service containers) and each has gaps that cookied should not
  inherit (table below).
- cookied's existing core is already better than most of them: session secrets are stored hashed
  (Better Auth, Kratos and rubygems.org store them plain), the login uses a decoy hash (Warehouse,
  rubygems.org, Discourse, Rodauth and the Lucia example all reveal whether a user exists), and
  there is no application secret to leak.
- The work is small enough to own. The code that matters in the best references is 1,000 to 5,000
  lines.

What each source is best for:

| Take | From |
|---|---|
| Overall shape on the same stack (SvelteKit actions, plain SQL, table list, flow list) | Lucia example ([smaller-references.md](smaller-references.md)) |
| Invariants, token hygiene, edge cases, and a test oracle (17,600 lines of specs; the 2026 CHANGELOG) | Rodauth ([rodauth.md](rodauth.md)) |
| WebAuthn policy: options per credential kind, what to store, what to enforce | webauthn-rs ([kanidm-webauthn-rs.md](kanidm-webauthn-rs.md)) |
| WebAuthn verification code | `@simplewebauthn/server` (a dependency, not a reference) |
| Login as a pipeline of stages; re-authentication that a login does not satisfy | django-allauth ([django-allauth.md](django-allauth.md)) |
| Session records the methods used; level is derived from them | Kratos, Authelia ([kratos.md](kratos.md), [authelia.md](authelia.md)) |
| Policy: which actions need re-auth, which send email, rate-limit budgets, phishable versus non-phishable factors | Warehouse ([warehouse.md](warehouse.md)) |
| Recovery codes, single-use rows with consumed/revoked columns, column encryption bound to its row | Authelia |
| Reset flow hygiene; second factor demanded during reset | rubygems.org, Discourse ([rubygems.org.md](rubygems.org.md), [discourse.md](discourse.md)) |
| Checklist of real bypasses to write tests against | Better Auth's `two-factor.security.test.ts` and changelogs ([better-auth.md](better-auth.md)); Rodauth 2.46 to 2.51 |
| Emailed-token table design; sudo mode in 10 lines | `phx.gen.auth` ([smaller-references.md](smaller-references.md)) |

## How the projects differ on the points that matter

| Project | "Password OK, 2nd factor pending" is held as | Passkey login counts as two factors | TOTP replay protection | Recovery codes stored as | Reset kills sessions by default | Reset demands the 2nd factor |
|---|---|---|---|---|---|---|
| Warehouse | signed token in the URL; no session | no passkeys | last code value only | slow password hash per code | yes | no; user is not logged in |
| Rodauth | cookie session with a list of factors | off by default | yes, last step, conditional UPDATE (since 2.50) | plain text | only with an optional feature | no; user is not logged in |
| django-allauth | pending-login record in the server session | yes | in the cache, by code value | plain-text seed | yes (unverified) | 2nd factor still applies if logged in |
| rubygems.org | encrypted cookie session | yes, even without user verification | none | bcrypt per code | yes | yes |
| Kratos | a fully active session at level 1 | no | none | plain text | no | yes, through the level policy |
| Better Auth | session created, then deleted; cookie plus row | yes (2FA is skipped) | none | one encrypted blob | no | no; user is not logged in |
| Kanidm | in-memory login session | yes | none | plain text | only that credential's sessions | no: a reset can replace every factor |
| Discourse | nothing: password and code are sent together | yes | yes, matched step (not atomic) | PBKDF2 per code | yes | yes |
| Authelia | a one-factor session; level derived | no (experimental flag) | yes, keyed hash of each used step | keyed HMAC-SHA256 | no | no; user is not logged in |
| Lucia example | session row with a flag | yes | none | one code, encrypted | yes | yes |

No column has a consensus. These are decisions, not conventions to look up.

## Lessons that recur across projects

1. **Single use must be one SQL statement.** Six of ten projects have, probably have, or
   recently had a double-spend race on a token, TOTP step, or recovery code. Rodauth fixed seven
   single-use token races in August 2026, then TOTP code reuse and WebAuthn assertion reuse in
   November 2026; Better Auth minted two sessions from one 2FA challenge. `UPDATE ... SET consumed_at = now() WHERE id = $1 AND consumed_at IS NULL AND
   expires_at > now() RETURNING ...`, checked for exactly one row, removes the class. cookied's
   PL/pgSQL functions are the natural home.
2. **A half-authenticated login must not be a session.** Where it is (Kratos, Authelia, the Lucia
   example, Better Auth), every reader of the session has to remember to check a flag or level,
   and a missed check fails open. Prefer a separate pending-login row with its own cookie and a
   5 to 15 minute expiry, and create the session only after the last stage (allauth's design, in a
   table).
3. **Record on the session which methods were used and when** (Kratos, Authelia, allauth, Rodauth
   all converge on this). "Is two-factor satisfied", "is this recent enough for a sensitive
   action", and "was a phishable factor used" then read from one place.
4. **Email becomes the master key unless designed otherwise.** In Authelia (default settings) and
   Kanidm, control of the mailbox alone replaces every factor. rubygems.org, Discourse, the Lucia
   example and The Copenhagen Book demand the existing second factor before a reset is accepted.
5. **Every security-relevant change needs one invalidation hook.** Rodauth's `clear_tokens(reason)`
   is called on password change, reset, and email change, and each feature drops its own state
   there. Projects without it leak: in Discourse and rubygems.org a reset link sent to the old
   address survives an email change; in Better Auth and Kratos sessions survive a reset.
6. **Per-account lockout is a trade, and nobody solved it.** Projects with a per-account limit let
   an attacker lock the user out of password login (Warehouse, allauth, Authelia, Rodauth, Kanidm,
   rubygems.org); projects without one allow distributed guessing (Discourse, Better Auth, Kratos).
   Escalating delays (Kanidm, the Lucia example) are milder than hard bans, and a passkey login
   path that is not subject to the password lock gives the real user a way in.
7. **Slow hashes on recovery codes are a mistake.** Warehouse, rubygems.org and Discourse run 8 to
   10 password-hash computations per wrong guess. Codes with 128 bits of entropy need only
   SHA-256, or a keyed HMAC as in Authelia.
8. **WebAuthn records are thin almost everywhere.** Only webauthn-rs, Authelia, Kratos and Better
   Auth store the backup-eligible and backup-state flags; Discourse and allauth store no sign
   count. No application uses the newer browser APIs (the Signal API for removed credentials,
   conditional create); only SimpleWebAuthn supports them.

## What this suggests for cookied

- **Tokens**: reuse the session cookie's own format, `<row id> <secret>` with a hash in the row,
  for every emailed or one-time secret (Rodauth uses the same shape). It needs no server secret.
- **Sessions**: add the methods used, `authenticated_at`, and a re-authentication time. On any
  password change or reset, delete the user's other sessions in the same transaction.
- **WebAuthn**: one credentials table with a `kind` (passkey or security key), as in Discourse.
  Globally unique credential id (Rodauth lacks this and its reader describes the resulting
  problem). A random per-user handle, not the user id. Store public key, sign count, transports,
  AAGUID, backup-eligible, backup-state, name, created and last-used times. Passkey: user
  verification required at registration and at login, enforced from the stored kind. Security key:
  user verification discouraged, not discoverable. Attestation none. Challenges in a server-side
  row, typed by ceremony, single use, at most 5 minutes. Refuse to delete the last usable
  credential.
- **TOTP**: SHA-1, 6 digits, 30 seconds, 160-bit secret, one step either side. Keep the pending
  secret server-side until one code confirms it. Store the last accepted step and advance it with
  a conditional UPDATE. Written on `node:crypto`, it is about 30 lines.
- **Recovery codes**: 10 codes, 128 bits or more, one hashed row each, consumed atomically, shown
  once, regenerated as a whole in one transaction, email on generation and on use (Authelia).
- **Re-authentication**: a per-route maximum age (Warehouse), satisfied only by a factor at least
  as strong as the login.
- **Rate limits**: in PostgreSQL (cookied has no Redis), counting failures only, per account and
  per IP address, with a separate budget for the second factor.
- **Events**: a table of security events, shown to the user (Warehouse), plus notification emails.

## Things to settle before implementing

1. **Email is the largest item on the list and it is a prerequisite, not a feature.** cookied has
   no email column. Email reset drags in addresses, verification, an email-change flow (confirm
   the new address, notify the old one), sending, and enumeration defenses. Suggested order:
   change password; session methods and re-authentication; recovery codes; TOTP; WebAuthn (both
   kinds together, since they share one table and one ceremony); email and reset last. Alternatives
   worth weighing: an emailed login link plus re-authentication instead of a reset flow
   (`phx.gen.auth` removed its reset flow this way), or operator-issued reset tokens with no email
   at all (Kanidm).
2. **Does a passkey with user verification satisfy two-factor?** Six references let it stand alone
   (rubygems.org and Better Auth by omission more than by design), three do not. webauthn-rs
   argues yes and warns against stacking TOTP on top.
3. **Does a reset require the existing second factor, or merely not log the user in?**
4. **TOTP secrets at rest.** Six of ten store them plain by default. Encrypting them introduces
   cookied's first server-side key. Rodauth's alternative derives the user's secret by HMAC from a stored
   value, which has the same key requirement.
5. **System-versioned tables keep secrets.** `users` already has history, so every old
   `hashed_password` is retained. The same would happen to TOTP secrets and credential rows. Decide
   which new tables are versioned, and whether history of secret columns should be kept at all.
6. **Password-hash isolation** (Rodauth): a second database role and two `SECURITY DEFINER`
   functions so that the application role cannot read hashes. It fits cookied's style and can be
   added independently.

## Method and limits

- Candidates came from Kagi, web search, GitHub topic and code search, and Hacker News (via Scry).
  Eighteen repositories were cloned into `~/cloned/`.
- Warehouse and the smaller references were read by Claude Fable 5.2. The other eight reports were
  each written by a Claude Opus 5.5 subagent working from the same eleven questions. For each of
  those, two to four of the strongest claims were checked against the code afterwards and all
  held.
- Nothing was built or run. Several readers report probable upstream bugs found by reading (Kratos
  `x/time.go:35-42`, allauth `account/adapter.py:772`, Kanidm `credential/mod.rs:580-594`,
  Discourse `email_token.rb:58-63`). They are leads, not confirmed defects, and have not been
  reported upstream.
- Considered and not read: Zitadel, Keycloak, Hanko, Pocket ID, Rauthy, Mozilla Accounts (fxa),
  GitLab, Gitea/Forgejo, Mastodon, Sentry, Bitwarden, privacyIDEA. They are either identity
  servers of the Kratos kind or large applications whose auth is as entangled as Discourse's.
