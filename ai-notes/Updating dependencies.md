# Updating dependencies

Learned while updating everything on 2026-12-12 (commits `61a6b192b784` through `8ed4c6dd08dd`).

- Commit one package per commit, as `Update NAME to VERSION`. An update of a package that no manifest names (a transitive dependency, or an auto-installed peer) says so: `... in pnpm-lock.yaml`. An update of postgres is `Update postgres to ludios/postgres@SHA12`, and its body summarizes the fork's changes that affect cookied's pool (reviewers ask for this).
- `vitest` is pinned to an exact version (`"5.1.2"`, not `"^5.1.2"`) and has been since the suite moved to vitest; update it with `pnpm add -D -E`.
- cookied takes `@logtape/logtape` as a peer, which pnpm installs automatically, so updating the demo's copy leaves cookied's copy behind. Follow it with `pnpm --filter cookied update @logtape/logtape`.
- `pnpm -r update` also raises the lower bound of cookied's peer ranges (e.g. `^2.2.1` to `^2.4.3`). Don't commit that: it narrows what cookied's users may install. Restore `packages/cookied/package.json`, then run `pnpm install`.
- `pnpm dedupe` also moves `postgres` (the `github:ludios/postgres#prime` dependency) to prime's newest commit. Update postgres in a commit of its own with `pnpm --filter cookied --filter demo update postgres`, and read the fork's commits since the locked one.
- After each update, look for packages that the lockfile now has in two versions, e.g. by comparing the keys of its `packages:` section. Two majors (e.g. `magic-string` 0.30 and 1.4) can be forced by upstream ranges; two minors usually go away with `pnpm dedupe`.
- `pnpm outdated` doesn't offer a release published less than about a day ago (pnpm's supply-chain policy). Check `pnpm view PKG time` if a version seems missing.
- TypeScript 7: SvelteKit 3.5 and svelte-check 4.8 accept only `^7.1.0` from the 7 line, so stay on 6.x until 7.1 is out.
- The demo's `vite build` needs the variables that `packages/demo/dev/serve` sets; a fake `DATABASE_URI` is enough, because nothing connects during the build:

		SESSION_COOKIE_NAME=s SESSION_COOKIE_PATH=/ SESSION_COOKIE_SECURE=0 DATABASE_URI=postgres://localhost/x pnpm build

- `pnpm -r test` runs cookied's vitest suite (whose session tests start a pg_tmp database), tsc, and oxlint. oxlint prints nothing when it finds nothing.
