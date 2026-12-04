---
name: ad-recon
description: "Invoke this skill when a task needs Active Directory reconnaissance on an authorized target: LDAP/SMB enumeration, Kerberoasting, AS-REP Roasting, BloodHound collection, NetExec spraying, or WinRM access. Uses impacket-scripts, bloodhound-python, netexec (nxc), enum4linux-ng, ldap-utils, smbclient, smbmap and evil-winrm (all installed in the worker image) under strict scope, egress and approval gates."
---

# ad-recon: Active Directory reconnaissance under approval gates

AD tools are loud, stateful, and often destructive. This skill is for
**authorized** engagements only. Every recipe below assumes the domain
controller (DC) is in the task's operator-approved scope — without that,
the sandbox egress proxy will block SMB/LDAP/Kerberos traffic.

Tools are installed in the sandboxed worker image (`Dockerfile.worker`):
`impacket-scripts` (GetUserSPNs, GetNPUsers, secretsdump, smbexec, ...),
`bloodhound-python`, `netexec` (`nxc`), `enum4linux-ng`, `ldap-utils`
(`ldapsearch`, `ldapwhoami`), `smbclient`, `smbmap`, `evil-winrm`.
`samba-common-bin` supplies the `nmblookup`/`net` that enum4linux-ng
wraps. `responder` is **not** installed — see the Responder section.

## Hard gates (read before running anything)

1. **Authorization**: DCs, member servers, and shares must be inside the
   task's authorized scope. Third-party AD data is intel only.
2. **Egress**: SMB (445), LDAP (389/636), Kerberos (88), WinRM
   (5985/5986) require the DC IP/domain in `task_scope_egress`
   (operator-approved). If a tool fails with connection refused/timeout,
   check scope first — do not retry with different ports or hosts.
3. **Program policy first**: read the program rules, then pick the mode.
   - No automated scanning / no password attacks: **passive only** —
     unauthenticated `ldapsearch`, `nxc ldap --rid-brute` without creds,
     `bloodhound-python` with `--nav` (no LDAP writes).
   - Active enumeration allowed: full chain below.
   - Password spraying, Kerberoasting, AS-REP Roasting, `secretsdump`,
     `evil-winrm` shell: **explicit permission + task credentials only**.
4. **Credentials**: use only task credentials (`save_task_credential` /
   `list_task_credentials`) or operator-provided test accounts. Never
   guess, never brute-force without permission, never echo passwords
   into Bash output, facts, or logs. Record only success/failure and the
   account name (redacted if sensitive).
5. **One host at a time**: AD enumeration is noisy. Run one tool against
   one DC at a time; never run `nxc`, `bloodhound-python`, and
   `enum4linux-ng` in parallel against the same DC.
6. **No findings from scanners**: enumeration output is facts, not
   findings. Verify before `add_finding`. Kerberoast hashes are secrets —
   never paste them into facts or findings.
7. **Responder is forbidden in the shared worker**: it poisons
   LLMNR/NBT-NS and captures hashes from the whole segment. Run it only
   in an isolated lab network with explicit operator approval, never via
   ARTEX tasks.

## Decision table: which tool, when

| Goal | Tool | Notes |
|---|---|---|
| LDAP schema / users list | `ldapsearch` | passive, no auth (unauthenticated bind) |
| SMB shares/users | `smbclient` / `smbmap` | passive listing; smbmap optional |
| Full SMB enum | `enum4linux-ng -A` | wraps nmblookup/net/rpcclient/smbclient |
| RID brute / user enum | `nxc ldap --rid-brute` | no creds needed; louder |
| Authenticated enum | `nxc smb -u -p` | needs creds + permission |
| AD graph / attack paths | `bloodhound-python` | authenticated; yields facts only |
| Kerberoast | `GetUserSPNs.py -request` | creds + permission; hashes secret |
| AS-REP Roast | `GetNPUsers.py -request` | creds + permission; hashes secret |
| Interactive shell | `evil-winrm` | creds + operator approval |
| Credential dump | `secretsdump` | explicit permission only; NTDS secrets |

## Tool chain (one DC, in order)

Run from your working directory (this intent's work directory, the
default CWD). Keep `-o` paths relative: the output must land inside
that directory, because `ingest_scan_output` refuses any path outside
it. One scan per intent, named after it (`ldap-dc`, `bloodhound-dc`,
`nxc-dc`).

0. Sanity first: `GetUserSPNs.py --help >/dev/null 2>&1 && bloodhound-python --help >/dev/null 2>&1 && nxc --help >/dev/null 2>&1 && enum4linux-ng --help >/dev/null 2>&1 && ldapsearch -x -H ldap://127.0.0.1 -b "" -s base namingContexts 2>&1 | head -3; echo ok`

1. **LDAP discovery** (passive, no auth):
   `ldapsearch -x -H ldap://dc.example.local -b "" -s base namingContexts`
   `ldapsearch -x -H ldap://dc.example.local -b "DC=example,DC=local" "(objectClass=user)" sAMAccountName userPrincipalName`
   Record via `record_fact` (no ingest format for ldapsearch).

2. **SMB enumeration** (passive):
   `smbclient -L //dc.example.local -N`
   `smbmap -H dc.example.local -u null -p 445`
   `enum4linux-ng -A dc.example.local -oA enum4linux`
   Record via `record_fact`. Do not read the raw file into context —
   summarize shares/users in the fact.

3. **NetExec discovery** (passive, no creds):
   `nxc ldap dc.example.local --rid-brute --timeout 5`
   `nxc smb dc.example.local --shares --timeout 5`
   Record via `record_fact`. With task creds (explicit permission only):
   `nxc smb dc.example.local -u USER -p PASS --shares --timeout 5`
   Never echo PASS; pass it via env var or task credential file.

4. **BloodHound collection** (authenticated, explicit permission):
   `bloodhound-python -u USER -p PASS -d example.local -ns dc.example.local --zipfile -o bloodhound`
   Then unzip and ingest each JSON file:
   `unzip -o bloodhound.zip -d bloodhound/`
   `ingest_scan_output(format="bloodhound-json", path="bloodhound/01_ObjectIdentifier.json")`
   (repeat for each `*.json` in `bloodhound/`). BloodHound yields facts
   only — counts by principal type plus high-value principals. Names
   stay in the quoted detail.

5. **Kerberoasting / AS-REP Roasting** (explicit permission + creds):
   `GetUserSPNs.py example.local/USER:PASS -dc-ip dc.example.local -request`
   `GetNPUsers.py example.local/ -dc-ip dc.example.local -usersfile users.txt -format hashcat -outputfile asrep.hashcat`
   Hashes are secrets: never paste them into facts, findings, or logs.
   Record only "N SPNs requested, M hashes captured" in the fact.

6. **WinRM** (explicit permission + creds, approval required):
   `evil-winrm -i dc.example.local -u USER -p PASS`
   Interactive shell — use `ask_operator` for approval and keep the
   session short. Never run `evil-winrm` without task credentials.

## Flag reference (use exactly as shown; substitute noise-profile numbers)

### ldapsearch (ldap-utils)
Passive unauthenticated queries. `-x` simple (unauthenticated) bind;
`-H ldap://host` or `ldaps://host:636`; `-b "DC=...,DC=..."` base DN;
`-s base|one|sub` scope; `-L` line-formatted output; `-n` no
paging; `-Q` quiet. For authenticated reads use `-D "cn=user,..." -w`
only with task creds. Record results via `record_fact` (no ingest
format).

### smbclient (samba smbclient package)
`-L //host` list shares (add `-N` for no password); `-U user` auth
(with task creds); `-p 445` port; `-C` check share; `-M` list
message names; `-I host` remote info. Passive listing is safe; any
`-U`/auth needs task creds and permission.

### smbmap
`-H host` target; `-u`/`-p` credentials (task creds + permission);
`-L` list shares; `-S` list shares with permissions; `-P` prompt per
share; `-M` map a share. Unauthenticated `-u null` is a safe listing.

### enum4linux-ng
Wraps the Samba client tools (nmblookup/net/rpcclient/smbclient —
supplied by `smbclient` + `samba-common-bin`). Key flags: `-A` all
simple enumeration (default; includes `-U -G -S -P -O -N -I -L`);
`-As` all short (no NetBIOS names); `-U` users via RPC; `-G`/`-Gm`
groups (with members); `-S` shares; `-C` services; `-P` password
policy; `-O` OS info; `-L` domain info via LDAP (DC only); `-I`
printers; `-R [BULK]` users via RID cycling; `-N` NetBIOS names
lookup; `-w DOMAIN` workgroup; `-u`/`-p` credentials (task creds +
permission); `-K TICKET` Kerberos auth; `-H NTHASH` NT hash auth;
`--local-auth` local auth; `-d` detailed users/groups; `-k USERS`
sid lookups; `-r RANGES` RID ranges; `-s SHARES_FILE` share brute;
`-t TIMEOUT` connection timeout; `-v` verbose (shows the underlying
samba commands); `--keep` keep the generated samba config; `-oJ`/`-oY`/
`-oA` write JSON/YAML/both for record. Unauthenticated `-A` is the
safe passive default; anything with `-u`/`-p`/`-H`/`-K` needs creds.

### nxc (netexec)
Protocol-driven: `nxc <protocol> <target> ...`. Generic flags: `-t
THREADS` concurrency (use the noise profile's max-per-host — default
256 is far too loud for one host); `--jitter INTERVAL` random delay
between auths; `--timeout` (deprecated — use per-protocol
`--smb-timeout`/`--ldap-timeout`); `--exclude-hosts`; `--no-progress`;
`--log FILE`; `--verbose`/`--debug`. Auth: `-u USER` / `-p PASS` (or
files); `-k` Kerberos; `--use-kcache` (needs `KRB5CCNAME`);
`--aesKey`; `--kdcHost`; `--no-bruteforce` (no spray, pair user1→pass1);
`--continue-on-success`; `--gfail-limit`/`--ufail-limit`/`--fail-limit`
caps. Modules: `-M MODULE`, `-o OPTS`; `-L` list modules. Per-protocol
enumeration: `nxc smb <host> --shares [read,write]` (share listing +
permissions); `nxc ldap <host> --rid-brute` (RID user enumeration);
`nxc smb <host> -u -p --shares` authenticated. Pass the DC via target;
never parallelize against one DC. Always lower `-t` for AD (one host,
low concurrency) and prefer the noise-profile flags.

### bloodhound-python
Collection ingestor. `-u`/`-p` creds (task creds + permission); `-d
DOMAIN`; `-ns` nameserver (DC); `-c Default|DCOnly|All|...` collection
method (default = Default; `DCOnly` for DC-only, `All` for everything
— loudest); `-dc HOST`/`-gc HOST` override DC/GC; `-w WORKERS`
(computer enum workers; keep low for one DC); `--zip` zip the JSON
output; `-o PREFIX` output prefix; `--use-ldaps` LDAPS on 636;
`--ldap-channel-binding`; `--exclude-dcs` skip DCs in computer
enumeration; `-k` use Kerberos ccache. Run one DC at a time; ingest
each unzipped `*.json` with `bloodhound-json` (facts only).

### impacket-scripts (GetUserSPNs / GetNPUsers)
`GetUserSPNs.py domain/user:pass -dc-ip DC -request` Kerberoast (the
`-request` flag is what requests the TGS-REP hashes — explicit
permission only). `-usersfile` enumerate SPNs for many users; `-save`
save output. `GetNPUsers.py domain/ -dc-ip DC -usersfile users.txt
-format hashcat|john -outputfile FILE -request` AS-REP Roast
(`-request` requests the TGT hashes — explicit permission only).
`-hashes LM:NT` or `-k`/`-aesKey` for auth. Hashes never go into
facts — write to a file and record only counts.

### evil-winrm
`-i host -u user -p pass` (task creds + operator approval). Interactive
— keep sessions short, use `ask_operator` for the approval gate.

## Responder (lab only, never via ARTEX)

`responder` is not installed in the worker image by design. If the
engagement explicitly requires it:
- Run it in an isolated lab network (no production segment, no shared
  worker container).
- Capture hashes to a file, then crack offline with `hashcat`/`john`
  (see password-audit skill when available).
- Never run Responder against a live bounty target.

## Egress notes

- AD traffic uses SOCKS5 via the per-task egress proxy. The DC must be
  in the operator-approved task scope (`task_scope_egress`), otherwise
  connections are refused by design.
- If `nxc`/`bloodhound-python` fail with timeouts, verify scope first.
  Do not bypass the proxy with direct connections.
- `bloodhound-python` needs LDAP (389) + SMB (445) + Kerberos (88).
  All three must be reachable through the same egress allowlist entry.
- **Slow / local link**: AD tools are stateful and loud, and a slow link
  turns every enumeration into a stall. Keep one host at a time, raise
  per-request timeouts, and narrow the scope of each call (e.g. a single
  `ldapsearch` base rather than a full `nxc --rid-brute` sweep). Prefer the
  cheapest read-only probes first (`ldapsearch`, `smbclient` listing) before
  heavier collections. On timeout, stop that direction and verify scope/egress
  before retrying — do not retry at the same rate or widen to a parallel
  sweep that competes for the same slow link.

## Ingest reference

| Tool | Output | Ingest |
|---|---|---|
| `bloodhound-python` | `bloodhound.zip` → unzipped `*.json` | `bloodhound-json` per file |
| `ldapsearch`, `smbclient`, `smbmap`, `enum4linux-ng`, `nxc`, `GetUserSPNs`, `GetNPUsers`, `evil-winrm` | text | `record_fact` (summarize, never paste secrets/hashes) |

## Failure handling

- **Connection refused / timeout on 445/389/88**: check
  `task_scope_egress` first — the DC is likely not operator-approved.
  Do not retry with other ports or bypass the proxy.
- **nxc "unable to connect"**: lower `-t`, verify the DC hostname/IP,
  confirm Kerberos (`-k`) vs NTLM needs; record the error as a fact.
- **bloodhound-python errors**: verify LDAP/SMB/Kerberos are all in
  egress; try `--use-ldaps` or `--disable-autogc` only after recording
  the first error; keep `-c Default` unless deeper collection is
  approved.
- **enum4linux-ng "dependend tools are missing"**: the image must
  have `smbclient` + `samba-common-bin` (both baked); if missing,
  record it and fall back to `nxc smb`/`smbclient`.
- **Kerberoast/AS-REP produced no hashes**: record the zero count;
  do not loop — likely no SPN/`DoNotReqPreauth` users, not a failure
  of the tool.

## Definition of done

- Each tool's output summarized via `record_fact` or
  `ingest_scan_output` (never read raw into context).
- Facts recorded for every step; findings only after manual verification.
- No passwords, hashes, or JWTs in facts, findings, or logs.
- One host at a time; noise profile respected; Responder never run via
  ARTEX.
