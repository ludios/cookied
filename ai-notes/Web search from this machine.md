# Web search from this machine

The curl recipes were checked on 2026-11-22, and `noapi` on 2026-12-04. Both sites change, so check a recipe again before relying on it.

## Kagi

- Prefer `noapi kagi search QUERY` (source in `~/code/system/noapi`). It loads the page in a headless Chrome with the logged-in account in `~/.cache/cookies/kagi/`, and prints the results, news, and related searches as JSON; `--help` describes each field. A search takes about 20 seconds.
- Without noapi: plain `curl` gets a "Verifying you're human" page, so use `curl_chrome152` with a cookie jar (`-c JAR -b JAR -L`). First request the URL in `~/.cache/passwords/kagi` once, to put the session into the jar. Then fetch `https://kagi.com/html/search?q=QUERY` with the same jar, because `/search?q=` loads its results with JavaScript. Each result starts at `<a class="__sri_title_link ...">`, and its snippet is in `class="_0_DESC __sri-desc"`. This page can lack some blocks, e.g. the "News" strip.

## GitHub search with the user's cookies

The user offered the cookie jars in `~/.cache/cookies/github/<account>/cookies.txt` (Netscape format) for searching repositories and code.

- `curl_chrome152 -sL -b JAR -H 'Accept: application/json' -H 'X-Requested-With: XMLHttpRequest' 'https://github.com/search?q=QUERY&type=code'` (or `type=repositories`) returns JSON.
- The results are in `.payload.blackbirdSearchRoute.results`, and `.logged_in` shows whether the cookies work. A code result has `repo_nwo`, `path`, and `language_name`; a repository result has `repo.repository.owner_login`, `.name`, `followers` (the stars), and `hl_trunc_description`.
- Regex code search works, e.g. `/sign_count|signature_count/ /totp/ language:SQL`.
- Pass the jar with `-b` only (never with `-c`), so that curl doesn't rewrite the user's cookie file. Make only GET requests.

## Other sources

For finding which codebases do something well, Scry's Hacker News relation (`hackernews.items`) was of little use; Kagi with `site:` filters, and GitHub's topic search, found the candidates.
