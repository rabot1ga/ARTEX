---
name: password-audit
description: "Invoke this skill when a task needs credential testing or offline password cracking on an authorized target: online login brute force with hydra, offline hash cracking with john or hashcat, or validating leaked credentials. Uses hydra, john, hashcat and the baked pinned rockyou.txt under strict scope, egress and approval gates."
---

# password-audit: credential testing and offline cracking under approval gates

Credential attacks are the loudest, most abuse-prone tool category in
the arsenal. This skill is for **authorized** engagements only, and the
program policy decides how far you may go. Tools are installed in the
sandboxed worker image (`Dockerfile.worker`): `hydra`, `john`,
`hashcat` and the pinned `/usr/share/wordlists/rockyou.txt` (~14.3M
entries, SHA-256 verified at build time).

## Hard gates (read before running anything)

1. **Authorization**: only test login endpoints, services and accounts
   that are inside the task's authorized scope. Third-party credential
   lists are intel, not a license to attack anything they mention.
2. **Program policy first**: read the program rules and pick the mode:
   - No credential testing / no brute force: **do not run hydra at
     all**. Cracking captured hashes offline (john/hashcat) is passive
     and is the only form allowed in that case.
   - Online testing with a small, approved candidate list: hydra with
     the rate profile flags, one host at a time.
   - Spraying a large wordlist, or testing many hosts: **explicit
     operator approval** (`ask_operator`) required first.
3. **Credentials are secrets**: never paste passwords, cracked
   secrets, or hash strings into facts, findings, logs, or chat. Save
   work artifacts to files inside the working directory and reference
   them by path. Record only counts and boolean outcomes ("2 valid
   creds found, saved to file").
4. **Credentials store**: valid credentials go through
   `save_task_credential` (never written into Bash output or facts).
   Use `list_task_credentials` to recall the account name, never the
   secret.
5. **Scope**: the login endpoint host must be in the task's
   operator-approved scope, or the sandbox egress proxy refuses the
   connection. If hydra reports connection refused/timeout, check scope
   first — do not bypass the proxy.
6. **Rate**: always use the noise profile flags (below). No parallel
   hydra runs against the same service; offline tools run one target
   at a time.

## Decision table: online vs offline

| Situation | Mode | Tool |
|---|---|---|
| No brute-force permission | Offline only | john/hashcat on hashes you already hold |
| Small approved candidate list, one host | Online, bounded | hydra with rate flags, `-f` |
| Large wordlist / many hosts | Online, **operator approval** | hydra, sliced lists, `-L`/`-P` |
| Cracked a hash offline | Save cred | `save_task_credential` |
| Leak dump (3rd party) | Offline only | john/hashcat — never re-test online |

## Online testing with hydra

Run from your working directory. One service per intent, named after
it (`hydra-ssh`, `hydra-login`). Output to a file so it never floods
the context:

0. Sanity: `hydra -h >/dev/null 2>&1 && john --list=formats >/dev/null 2>&1 && hashcat --help >/dev/null 2>&1 && wc -l /usr/share/wordlists/rockyou.txt`

1. **Candidate list first**: build a small, targeted list in the
   working directory (e.g. `cand.txt`) from the target's known
   usernames, scope keywords, or a task-approved subset of rockyou —
   not the whole 14.3M list by default. When a large list is
   approved, slice it:
   `head -n 10000 /usr/share/wordlists/rockyou.txt > cand.txt`.

2. **hydra with rate flags** (the noise profile supplies the numbers):
   `hydra -L users.txt -P cand.txt -f -l user -p pass -s 22 -rate-limit <rl> -threads 1 -o hydra-ssh.txt ssh://target.example.com`

3. **Save what matters**: for every valid credential, call
   `save_task_credential`. Then record a fact: "hydra: N valid
   credentials on <service>, saved to task credentials" — no password
   in the fact.

**Slow / local link**: online hydra sends one request per candidate, so a
slow link makes a large list a marathon. Slice the candidate list smaller
than usual, keep `-threads 1` and the noise-profile `--rate-limit`, and raise
`-timeout`. When you already hold hashes, **prefer offline cracking** (john/
hashcat) — it spends no link at all and is the right default on a poor
connection. On connection refused/timeout, stop that service, record the
block, and verify scope/egress before retrying; do not widen to a larger
list or parallel services competing for the same link.

### hydra flag reference

- `-l USER` fixed single login; `-L FILE` login list (one per line).
- `-p PASS` fixed single password; `-P FILE` password list.
- `-s PORT` override the default port for the protocol.
- `-f` **stop on the first valid credential** — always use it for a
  bounded, authorized test so you don't spray the whole list.
- `-o FILE` write all valid credentials to a file; read only the
  summary, never the raw file into context.
- `-t THREADS` parallel tasks (use `-threads 1` or the noise-profile
  max-per-host; never the default on one host).
- `-rate-limit N` max requests per second (noise profile supplies N).
- `-l`/`-L` with `-f` gives a clean "found it, stop" bounded test.
- `-I` ignore restore files; `-R` restore a session; `-w`/`-W`
  wordlist/wait tuning. Prefer the simple, bounded form above; avoid
  `-t` values that hammer the service.

## Offline cracking with john / hashcat

Offline cracking is passive: it never touches the target. Use it for
hashes captured during this task (or operator-provided dumps) — never
for hashes exfiltrated from a target you are not authorized to
process.

1. **john** (simple, single-hash or small lists):
   `john --wordlist=/usr/share/wordlists/rockyou.txt hashes.txt`
   `john --show hashes.txt`
   Write hashes to `hashes.txt` inside the working directory. Never
   echo hashes into facts or logs. Record: "john: M of N hashes
   cracked" and save valid credentials with `save_task_credential`.

2. **hashcat** (larger jobs, GPU):
   `hashcat -m 0 -a 0 hashes.txt /usr/share/wordlists/rockyou.txt --force -o cracked.txt`
   `--force` is required in the container (no OpenCL runtime); that is
   expected, not an error. One target file at a time. Read
   `cracked.txt` only to save credentials, never to facts.

### john flag reference

- `--wordlist=FILE` crack using a wordlist (rockyou.txt here).
- `--show FILE` print cracked credentials from a john pot; the output
  is the secret — save to a file, never into a fact.
- `--format=NAME` select the hash format (e.g. `nt`, `md5`, `sha512`).
- `--rules=WORDLIST` apply mangling rules to the wordlist.
- `--incremental` brute-force by length (loud/slow — only with
  approval). `--mask` for pattern attacks.
- `--pot=FILE`/`--pot-restore` manage the password pot. Keep the pot
  inside the working directory.

### hashcat flag reference

- `-m MODE` hash type (0 = MD5, 1000 = NTLM, 1800 = SHA-512, 25600 =
  Azure AD, etc. — must match the hash).
- `-a MODE` attack mode (0 = dictionary, 1 = mask, 3 = brute-force,
  6 = hybrid). Use `-a 0` with rockyou.
- `-o FILE` write cracked passwords to a file (secrets — save to
  task credentials, never to a fact).
- `--force` required in the container (no OpenCL); expected, not an
  error.
- `--status`/`--status-timer` show progress; `-w 3` workload (GPU
  load). One target file at a time.

### Format notes

hashcat `-m` must match the hash type (0 = MD5, 1000 = NTLM, 1800 =
SHA-512, etc.); john uses `--format`. Mismatched formats produce zero
cracks — record that as a fact, do not loop over formats blindly.

## Ingest reference

| Tool | Output | Handling |
|---|---|---|
| `hydra -o file.txt` | text results file | read summary only; facts carry counts, secrets go to `save_task_credential` |
| `john --show` | text | save credentials, record counts |
| `hashcat -o cracked.txt` | text | save credentials, record counts |
| `rockyou.txt` | wordlist | baked at `/usr/share/wordlists/rockyou.txt`, pinned SHA-256 |

## Failure handling

- **hydra connection refused/timeout**: check the target host is in
  operator-approved scope first. Do not bypass the egress proxy.
- **hydra "no valid credentials"**: a valid negative result — record
  the count. Do not re-run the whole list at a higher rate.
- **john/hashcat zero cracks**: verify the hash format matches
  (`-m`/`--format`); a format mismatch is a common cause. Record it;
  do not loop blindly over formats.
- **hashcat "no OpenCL devices"**: expected in the container — always
  add `--force`. Not an error to fix.
- **hydra locked the account (too many attempts)**: stop, record the
  lockout as a fact, and do not resume against that account without
  explicit permission.

## Definition of done

- Every run uses the noise profile rate flags; one host/service at a
  time; no parallel hydra.
- All valid credentials saved via `save_task_credential`.
- Facts record only counts/outcomes — never passwords, hashes, or
  cracked secrets.
- No hydra without program-policy permission; large wordlists and
  multi-host runs have explicit operator approval.
- Offline cracking stays offline: target hashes only from this task's
  authorized scope.
