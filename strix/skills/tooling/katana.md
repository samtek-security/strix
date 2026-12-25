---
name: katana
description: Katana crawler syntax, depth/js/known-files behavior, and stable concurrency controls.
---
<!-- Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE. -->

# Katana CLI Playbook

Official docs:
- https://docs.projectdiscovery.io/opensource/katana/usage
- https://docs.projectdiscovery.io/opensource/katana/running
- https://github.com/projectdiscovery/katana

Canonical syntax:
`katana [flags]`

High-signal flags:
- `-u, -list <url|file>` target URL(s)
- `-d, -depth <n>` crawl depth
- `-jc, -js-crawl` parse JavaScript-discovered endpoints
- `-jsl, -jsluice` deeper JS parsing (memory intensive)
- `-kf, -known-files <all|robotstxt|sitemapxml>` known-file crawling mode
- `-proxy <http|socks5 proxy>` explicit proxy setting
- `-c, -concurrency <n>` concurrent fetchers
- `-p, -parallelism <n>` concurrent input targets
- `-rl, -rate-limit <n>` requests a second: the signed rate, 5 unless the rules sign another
- `-timeout <seconds>` request timeout
- `-ct, -crawl-duration <s|m|h|d>` maximum time to crawl the target
- `-retry <n>` retry count
- `-mdp, -max-domain-pages <n>` cap pages crawled per domain (default: unlimited)
- `-fsu, -filter-similar` collapse similar URLs (e.g. /users/123 and /users/456)
- `-fs, -field-scope <dn|rdn|fqdn|regex>` crawl scope (default `rdn` = root domain + ALL subdomains)
- `-f, -field <url|path|...>` emit only one field (e.g. `-f url` for a plain URL list)
- `-or, -omit-raw` omit raw request/response from JSONL output
- `-ob, -omit-body` omit response body from JSONL output
- `-mrs, -max-response-size <bytes>` cap per-response bytes read (default 4194304)
- `-cos, -crawl-out-scope <regex>` addresses never to request; REQUIRED on every crawl (see below)
- `-ef, -extension-filter <list>` extension exclusions
- `-hl, -headless`, `-hh, -hybrid`, `-cwu, -chrome-ws-url <url>`, `-aff, -automatic-form-fill` —
  FORBIDDEN (see below)
- `-xhr, -xhr-extraction` include XHR endpoints in JSONL output
- `-silent`, `-j, -jsonl`, `-o <file>` output controls

Agent-safe baseline for automation:
`mkdir -p crawl && katana -u https://target.tld -cos '(?i)delete|remove|destroy|cancel|log-?out|sign-?out|unsubscribe' -d 3 -ct 10m -mdp 2000 -fsu -jc -kf robotstxt -c 5 -p 1 -rl 5 -timeout 10 -retry 1 -ef png,jpg,jpeg,gif,svg,css,woff,woff2,ttf,eot,map -silent -j -o crawl/katana.jsonl`

Common patterns:
- Fast crawl baseline:
  `katana -u https://target.tld -cos '(?i)delete|remove|destroy|cancel|log-?out|sign-?out|unsubscribe' -d 3 -jc -rl 5 -silent`
- Deeper JS-aware crawl (narrowed target; keep it time-bounded):
  `katana -u https://target.tld -cos '(?i)delete|remove|destroy|cancel|log-?out|sign-?out|unsubscribe' -d 5 -ct 15m -jc -jsl -kf all -c 5 -p 1 -rl 5 -o katana_urls.txt`
- Multi-target run with JSONL output:
  `katana -list urls.txt -cos '(?i)delete|remove|destroy|cancel|log-?out|sign-?out|unsubscribe' -d 3 -jc -rl 5 -silent -j -o katana.jsonl`

Never use these flags, each of which can change data on the target:
- `-hl`/`-headless` and `-hh`/`-hybrid` drive a real browser that clicks buttons and submits forms,
  and katana cannot tell a click that reads from one that writes.
- `-cwu`/`-chrome-ws-url` attaches to a running browser and does the same.
- `-aff`/`-automatic-form-fill` fills in every form it finds and sends it, POST forms included.
Without them katana only follows links with GET. Use `-jc`/`-jsl` to find what a browser would have.

A link can still act: some sites delete, cancel or sign out on a plain GET, and a crawler requests
every link it finds. So every crawl carries the `-cos` pattern above. Add the target's own words for
such actions when you know them. The pattern catches known words only: if the crawl output shows an
address that looks like an action, stop, add it to the pattern and start again.

A crawl that a limit cut short is not a full one. When `-ct` or `-mdp` ended it, or `-cos` skipped
addresses, record what was left out as not tested, with the limit as the reason: `-cos` also skips
harmless pages such as `/docs/remove-user`.

Critical correctness rules:
- `-kf` must be followed by one of `all`, `robotstxt`, or `sitemapxml`.
- `-proxy` expects a single proxy URL string (for example `http://127.0.0.1:8080`).
- For `-kf`, keep depth at least `-d 3` so known files are fully covered.
- If writing to a file, ensure parent directory exists before `-o`.

Keeping output small (katana has NO default page cap, so plan for volume):
- Bound scope and volume: `-fs fqdn` (or `-cs`/`-cos` regex) so the crawl doesn't wander across every subdomain, `-mdp <n>` to cap pages per domain, `-fsu` to collapse near-identical URLs, and `-ct`/`-d` to bound time and depth.
- Shrink each record: default JSONL is verbose. If you only need endpoints, emit a plain URL list with `-f url` instead of `-j`. If you need JSONL, drop the heavy parts with `-or` (omit raw) and `-ob` (omit body), and lower `-mrs` to cap per-response bytes.
- Reserve `-jsl` / `-kf all` / higher `-d` for a specific narrowed target — they multiply output fast on large sites.
- Reduce, then delete: once the crawl finishes, extract just what you need (e.g. `katana ... -f url -o urls.txt` or `sort -u` a URL list, or a short note of interesting paths) and remove the raw crawl file/dir. Don't keep large raw crawls around after you've distilled them.
- Sanity-check size (`du -sh <out>`); if it's outsized for the scope, tighten `-fs`/`-mdp`/`-fsu`/`-d`/`-ct` and re-run rather than keeping it.

Usage rules:
- Keep `-d`, `-c`, `-p`, and `-rl` explicit for reproducible runs.
- Use `-ef` early to reduce static-file noise before fuzzing.
- Prefer `-proxy` over environment proxy variables when proxying only Katana traffic.
- Do not use `-h`/`--help` for routine runs unless absolutely necessary.

Failure recovery:
- If crawl runs too long, lower `-d` and optionally add `-ct`.
- If memory spikes, disable `-jsl` and lower `-c/-p`.
- If output is noisy, tighten scope and add `-ef` filters.

If uncertain, query web_search with:
`site:docs.projectdiscovery.io katana <flag> usage`

Complementary crawlers / JS endpoint extractors in the sandbox:
- `gospider -s https://target.tld -d 3 -c 5 -t 1 --blacklist '(?i)delete|remove|destroy|cancel|log-?out|sign-?out|unsubscribe'`
  — alternate crawler; picks up things Katana misses on weird sites; use it as a second pass when
  Katana output looks thin. It prints a link and requests it in the same step, so there is no list to
  check first: `--blacklist` is what keeps it off addresses that act, and every run needs it.
- Do not run `~/tools/JS-Snooper/js_snooper.sh` or `~/tools/jsniper.sh/jsniper.sh` against a target.
  Both start their own katana crawl without `-cos`. Crawl with the `-jc` command above instead,
  download the JS files it lists, put their paths in `js-files.txt`, and run
  `nuclei -file -t file/js -t file/keys -l js-files.txt -ni -silent`.
