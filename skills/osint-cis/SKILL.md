---
name: osint-cis
description: "Invoke this skill when a task needs passive OSINT on an authorized target: subdomain enumeration from public sources, username and email-to-accounts discovery, breach and credential-leak hunting, archived content, or domain-to-infrastructure intelligence. Uses theHarvester, sherlock-project, maigret, holehe, h8mail, sublist3r (all passive, installed in the image) plus bbot passive modules, under strict third-party-intel gates."
---

# osint-cis: passive OSINT under third-party-intel gates

This is the **passive-first** skill: every tool below queries public or
third-party sources *about* an in-scope identity. **None of them touch
the target** — no port scans, no HTTP requests to the target, no
credential testing. That makes them safe for engagements where active
scanning is banned, but they still need hard rules for scope and
intel handling.

Tools are installed in the sandboxed worker image (`Dockerfile.worker`)
and in the panel image: `theHarvester` (pinned GitHub tag 4.7.1),
`sherlock-project`, `maigret`, `holehe`, `h8mail`, `sublist3r`.
`bbot` (see `bbot-recon` skill) covers crt.sh, certspotter,
dnsdumpster, urlscan, wayback, shodan_idb and the email family —
prefer bbot for breadth, use the single tools when you need one
specific source.

## Hard gates (read before running anything)

1. **Passive only, always.** If any tool appears to contact the
   target, stop: these tools must not. Third-party sources are queried
   *about* the target, never at it.
2. **Authorization**: the seed (domain, username, email) must be an
   in-scope identity of the task. OSINT tools never need the target's
   network — but the *identity* still has to be authorized.
3. **Third-party intel is never auto-scope**: results (subdomains,
   accounts, emails, breaches, IPs) are recorded with
   `source=third_party_intel`. Never call `add_task_scope` or
   `insert_assets` with OSINT results — verify them against the
   task scope first. An out-of-scope subdomain found in a search
   engine is intel, not a new scope.
4. **API keys by vault only**: keyless by default. If the task vault
   provides a key for a permitted source, pass it via env or config
   and never echo it into Bash output, facts, or logs.
5. **Rate-limit yourself** on third-party sites: sherlock/maigret hit
   thousands of sites — use their own `-t`/`--timeout`/connection
   caps, do not hammer one site, and respect robots/ToS where they
   apply. This is politeness to third parties, not target noise (the
   noise profile does not apply here).
6. **No findings from OSINT alone**: an account found on a social
   network is a fact, not a finding. Verify and only then
   `add_finding` under the program's finding rules.

## Decision table: which tool, when

| Seed / goal | Tool | Notes |
|---|---|---|
| Domain → subdomains, certs, emails | `theHarvester` | many sources, one command |
| Domain → subdomains (2nd pass) | `sublist3r` | search engines; `-p` is ACTIVE, avoid |
| Username → accounts on sites | `sherlock` | lighter pass |
| Username → deep dossier | `maigret` | thousands of sites, richer |
| Email → accounts using it | `holehe` | `--only-used`, never recover passwords |
| Email → breaches/leaks | `h8mail` | counts only; secrets stay in file |
| Domain → infra/archived breadth | `bbot` passive | crt/urlscan/wayback/shodan |

## Tool chain (run from your working directory)

Keep output files in the working directory (this intent's default
CWD); ingest or summarize them — never read raw bulk output into
context.

0. Sanity: `theHarvester --help >/dev/null 2>&1 && sherlock --help >/dev/null 2>&1 && maigret --help >/dev/null 2>&1 && holehe --help >/dev/null 2>&1 && h8mail --help >/dev/null 2>&1 && sublist3r -h >/dev/null 2>&1 && echo ok`

1. **Subdomains & certificates (domain seeds)**:
   `theHarvester -d example.com -l 500 -b all -f harvest.json -o harvest.txt`
   Read the JSON summary only; record counts + in-scope names as
   `third_party_intel` facts. Confirm out-of-scope subdomains stay
   intel — verify with scope before any probe.
   `sublist3r -d example.com -t 10 -o sublist3r.txt` for a second
   passive pass (engines: baidu, yahoo, google, bing, ask).

2. **Username → accounts (username seeds)**:
   `sherlock username --folderoutput sherlock-out/ --csv`
   `maigret username --output-dir maigret-out/ -n 10`
   Record found platforms + URLs as intel facts.

3. **Email → accounts & breaches (email seeds)**:
   `holehe email@example.com --only-used`
   `h8mail email@example.com -o h8mail.json`

4. **Domain-to-infrastructure enrichment** (use bbot passive):
   `bbot -s example.com -m crt,urlscan,wayback,asn,shodan_idb --no-deps`
   `ingest_bbot(path="bbot.json")` — events with `scope_distance > 0`
   come back as `third_party_intel` facts, never auto-scoped.

## Flag reference (use exactly as shown)

### theHarvester
`-d DOMAIN` target. `-l LIMIT` result cap (default 500 — keep it
bounded, do not run unlimited). `-S START` start from result N
(pagination). `-b SOURCE` pick sources (`all` or a specific one:
crtsh, bing, duckduckgo, hackertarget, certspotter, urlscan,
virustotal, hunter, otx, github-code, …). `-f FILENAME` write XML+JSON
output (use it — summarize, never bulk-read). `-o FILE` text output.
`-r [DNS_RESOLVE]` DNS-resolve found subdomains (adds DNS queries —
passive, fine). `-n` DNS server lookup. `-c` DNS brute-force (a form
of active DNS guessing — only when the program allows it). `-t`
take-over check (passive check of dangling records). `-v` virtual
host verification. `-s` Shodan enrichment (needs a Shodan key in the
vault). `--screenshot DIR` screenshot resolved domains (heavy; only
when approved). `-e DNS_SERVER` custom resolver. `-p` use proxies
from proxies.yaml. Prefer `-b all` + bounded `-l` for one pass; avoid
`-c` unless explicitly allowed.

### sherlock
`USERNAME` positional (one or many; `{?}` expands to
`_`, `-`, `.` variants). `-fo/--folderoutput DIR` write results for
multiple usernames. `-o FILE` write single-username result.
`--csv`/`--xlsx` structured output. `--json FILE` load/save site data.
`--site NAME` restrict to specific sites (repeatable). `--timeout
SEC` per-request timeout (default 60 — lower it, e.g. 20–30, to
avoid hanging on dead sites). `--print-found`/`--print-all` control
console verbosity. `--proxy URL` route through the egress proxy
(socks5://…). `--dump-response` debugging only. `--ignore-exclusions`
search all sites (more noise — avoid). Prefer `--folderoutput` +
`--csv` so you summarize files, not console.

### maigret
`USERNAME` positional (one or many; `--input-file FILE` reads a list,
one id per line, with optional `type:value`). `-n/--max-connections
CONN` concurrency (default 100 — lower it, e.g. 10–20, for politeness).
`--timeout SEC` per-request timeout (default 30). `--retries N`
retry failed requests. `--dns-resolver {async,threaded}` (use
`threaded` if DNS errors on every site). `--no-recursion` disable
recursive extraction. `--no-extracting` skip page-content extraction.
`--enrich` enrich results (more requests). `--id-type TYPE` restrict
to id types (username, vk_id, ok_id, …). `--site NAME` restrict to
sites (repeatable). `--tags`/`--exclude-tags` filter site tags.
`--with-domains` include domains. Output: `-T` txt, `-C` csv, `-H`
html, `-M` markdown, `-G` graph, `-J simple|ndjson` JSON, `--neo4j`.
`--folderoutput PATH` write reports to a folder. `--print-not-found`/
`--print-errors` verbosity. `--no-progressbar` for logs. `--proxy`/
`--tor-proxy`/`--i2p-proxy`. `--no-autoupdate` skip update checks.
`--self-check` + `--auto-disable` to drop failing sites. Prefer
`--folderoutput` + `-C`/`-M` and summarize. Lower `-n` and `--timeout`
for politeness.

### holehe
`EMAIL` positional (one or more). `--only-used` show only sites where
the email is actually used (recommended — less noise). `-T TIMEOUT`
per-request timeout (default 10). `-C/--csv` write CSV output.
`-NP/--no-password-recovery` **do not attempt password recovery**
(default behavior for safety — keep it on unless the program
explicitly allows recovery). `--no-color`, `--no-clear` for clean
logs. Record found platforms only, never any recovered secrets.

### h8mail
`-t EMAIL[,EMAIL...]` target emails (or files). `-u URL[,...]` parse
emails from URLs (needs http/https). `-q QUERY` custom breach query.
`-o FILE` write plain output. `-j FILE` write JSON (preferred —
summarize counts, keep secrets in the file). `-k APIKEY` API keys
(vault only). `-lb FILE`/`-gz FILE` use a local breach source.
`-c CONFIG` config file. `--chase LIMIT`/`--power-chase` chase
related targets (more requests). `--loose` looser matching. Record
only "N breaches found, M credentials" as a fact; never paste
passwords/hashes into facts or logs.

### sublist3r
`-d DOMAIN` target. `-t THREADS` threads (use modest values, e.g.
10). `-e ENGINES` comma-separated engines (baidu, yahoo, google,
bing, ask). `-o FILE` write results to a text file. `-v` verbose
(real-time results). `-n` no color. `-p PORTS` **ACTIVE** — scans
found subdomains against TCP ports; this contacts the target, so it
is NOT passive. Never use `-p` under the passive-only rule. Prefer
the search-engine enumeration alone for pure OSINT.

## Ingest / handling reference

| Tool | Output | Handling |
|---|---|---|
| `theHarvester -f file.json -o file.txt` | JSON + text | record counts and in-scope hits as intel facts; never bulk read into context |
| `sublist3r -o file.txt` | text subdomain list | verify against scope, intel facts only |
| `sherlock --folderoutput dir/` | text + csv | platform/URL facts, intel only |
| `maigret -o out/` | text report | dossier facts, intel only |
| `holehe --only-used` | text | platforms fact, intel only |
| `h8mail -o file.json` | JSON breaches | counts fact only; secrets stay in the file |
| `bbot --no-deps` | JSON | `ingest_bbot` → third_party_intel facts |

## Failure handling

- **theHarvester "0 results" / empty**: record the zero count; try a
  single source with `-b crtsh` to see if any source responds; do not
  loop.
- **sherlock/maigret "site not reachable"/timeouts**: lower
  `--timeout`/`-n`; many sites are simply down or geo-blocked — record
  the count, don't hammer retries.
- **maigret DNS errors on every site**: switch `--dns-resolver` to
  `threaded`.
- **holehe "no results"**: the email may not be used anywhere, or the
  site check was blocked — record the zero count.
- **h8mail "could not check for updates"**: expected offline/no-net;
  continue with `-t`/`-j`.
- **sublist3r finds subdomains**: they are intel — verify each
  against the task scope before any probe; never `-p` under
  passive-only.

## Slow / local link mode

OSINT tools contact many third-party sites, so a slow or metered link turns
each site into a stall. Shape the run to spend the fewest, cheapest calls:

- **Prefer bbot passive for breadth**: one bbot passive run batches crt.sh,
  certspotter, wayback, shodan_idb and the email family into a single graph,
  which is far fewer requests than running each single tool separately.
- **Narrow the source set**: query only the sources that answer the question
  (e.g. `-b crtsh` for subdomains) instead of every source at once.
- **Lower concurrency, raise timeouts**: drop `-t`/`-n` to the floor and give
  each site a longer timeout; a slow site that would have answered is better
  than a fast timeout that reports "not reachable".
- **Don't retry a dead site**: on timeout/geo-block, record the count and move
  on. Retrying the same site at the same rate just burns the link.
- **Offline caches first**: bbot's local caches and already-fetched results are
  free — check them before making new calls.

## Definition of done

- Every run stays passive: no tool contacts the target.
- All results recorded as `third_party_intel` facts; no
  `add_task_scope` / `insert_assets` from OSINT output without scope
  verification.
- API keys only from the vault, never echoed.
- No secrets (passwords, hashes, tokens) in facts, findings, or logs.
- Findings only after verification under the program's finding rules.
