# Web search from this machine

These recipes work on xclank, where the paths below exist; a sandboxed session (e.g. a `review-commits` reviewer) can't see the paths. They were last checked on 2026-12-04. Kagi and GitHub change their pages, so check a recipe again if it fails.

## Kagi

- Prefer `noapi kagi search QUERY`. It loads the page in a headless Chrome, logged in with the account in `~/.cache/cookies/kagi/`, and prints the results, the news, and the related searches as JSON; `--help` describes each field. A search takes about 20 seconds, and two searches can run at the same time. `~/bin/noapi` links to a debug build; if the link is broken, run `cargo build` in `~/code/system/noapi`.
- Without noapi, use `curl_chrome152`; plain `curl` gets a "Verifying you're human" page.
	- `~/.cache/passwords/kagi` holds a URL with a session token, in which `%s` stands for the query. Keep the token out of the transcript: never read the file, and pass the URL as `"$(sed 's/%s/test/' ~/.cache/passwords/kagi)"`.
	- Make a cookie jar with `JAR=$(mktemp)`, and delete it afterwards. Request the token URL once with `-sS -L -c "$JAR" -b "$JAR"`, to put the session into the jar.
	- Then search with `curl_chrome152 -sS -L -c "$JAR" -b "$JAR" -G --data-urlencode 'q=QUERY' https://kagi.com/html/search`. This page has the results in its HTML, whereas `/search` loads them with JavaScript. Each result starts at `<a class="__sri_title_link ...">`, and its snippet is in `class="_0_DESC __sri-desc"`. This page can lack some blocks, e.g. the "News" strip.

## GitHub search

- `curl_chrome152 -sS -L -G -H 'Accept: application/json' -H 'X-Requested-With: XMLHttpRequest' --data-urlencode 'q=QUERY' --data-urlencode 'type=code' https://github.com/search` returns JSON. Use `type=repositories` to search repositories; that search works without cookies.
- Code search needs a logged-in session. On 2026-11-22, for the survey of authentication code, the user offered the jars in `~/.cache/cookies/github/<account>/cookies.txt` (Netscape format). Pass a jar with `-b JAR` only (never with `-c`), so that curl doesn't rewrite the user's cookie file, and make only GET requests.
- `.payload.blackbirdSearchRoute.logged_in` is false if GitHub didn't accept the cookies (on 2026-12-04, one of the two jars had expired). Code search then returns an empty `results`, which looks like a search that matched nothing.
- `.payload.blackbirdSearchRoute.results` holds one page of results; `result_count` and `page_count` are beside it, and `-d p=2` gets the second page. Each code result has `repo_nwo`, `path`, and `language_name`. Each repository result has `repo.repository.owner_login`, `repo.repository.name`, `followers` (the stars), and `hl_trunc_description` (HTML, or null).
- Regex code search works, e.g. `/sign_count|signature_count/ /totp/ language:SQL`.

## Other sources

For finding which codebases do something well, Scry's Hacker News relation (`hackernews.items`) was of little use; Kagi with `site:` filters, and GitHub's topic and code search, found most candidates.
