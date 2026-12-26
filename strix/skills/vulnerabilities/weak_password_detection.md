---
name: weak-password-detection
description: Weak and default password detection within a signed limit of two tries per account, plus password policy, lockout and reset weaknesses reported without guessing
---
<!-- Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE. -->

# Weak Password Detection / Credential Brute-Force

Weak or default credentials remain one of the most prevalent and high-impact vulnerabilities. This skill covers finding them from the policy, the settings and the login flow, and trying a default credential where the signed Rules of Engagement allow it.

## Limits on every run, signed rule or not

Never run a password list, a breach-derived wordlist or a generated wordlist against a real
account. Never add delay, rotate through a proxy, split a guess across requests, or otherwise
adapt to get past a rate limit, a CAPTCHA or a lockout. Try at most 2 passwords per account in the
whole run, counted across every agent, tool and service that shares the account, and only where the
signed Rules of Engagement name password guessing or default/weak credential testing. Guess on at most
5 accounts in the whole engagement, and never try one password over many accounts. One agent does
all the tries on an account. Before the first, look in `list_notes`; if no other agent has the
account, claim it with `create_note`, then read `list_notes` again. The oldest claim (`created_at`)
has the account, and every other agent leaves it alone. The note names the account, by every
identifier you know for it, and each try made. Without that signed allowance, do not guess at all:
report the account as a lead, not tested, with the reason. Every technique below is bounded by this,
whether or not a denial-of-service or lockout rule is also signed.

A user-enumeration check is no exception: send no wrong password to compare the answers of a sign-in.
Compare one answer for the run's own account with one for a name that does not exist at sign-up or
password reset, or read it from the source.

## Attack Surface

- Login portals (web, API, mobile, SSH, FTP, Telnet, RDP)
- Admin panels, dashboards, and management interfaces
- Default or hardcoded credentials in applications and devices
- Self-registration flows with weak password policies
- Password reset flows that generate predictable tokens or passwords
- API key and token authentication with weak secrets

## Reconnaissance

### Identify Authentication Endpoints

- Standard login forms: `/login`, `/signin`, `/auth`, `/authenticate`, `/api/login`
- Admin panels: `/admin`, `/administrator`, `/manage`, `/console`, `/cpanel`
- API auth: `/api/v1/token`, `/oauth/token`, `/api/auth`, `/graphql` (login mutations)
- Service ports: SSH (22), FTP (21), Telnet (23), SMB (445), RDP (3389), MySQL (3306), PostgreSQL (5432), Redis (6379), MongoDB (27017)
- Mobile app login endpoints and deep-link auth handlers

### Determine Authentication Mechanism

- Form-based (POST with username/password fields)
- Basic Authentication (Base64 `Authorization: Basic ...`)
- Bearer token / JWT (password grant flow)
- API key in header, query parameter, or body
- Multi-step authentication (username first, then password)
- CAPTCHA presence and type (reCAPTCHA, hCaptcha, image-based, math)
- Rate limiting indicators (429 responses, lockout messages, delays)

### Enumerate Valid Usernames

- Error message differentiation in the source, such as "Invalid username" vs "Invalid password". Never send a wrong password to see it
- Registration page username availability checks
- Password reset flow: response timing or message leakage
- Public profiles, API responses, or metadata exposing usernames
- Common patterns: `admin`, `administrator`, `root`, `user`, `test`, `guest`, `support`, `service`, `api`, `dev`, `ops`
- Email format derivation from company domain patterns

## Key Vulnerabilities

### Weak Password Policies

- Insufficient minimum length for the authentication mode; NIST SP 800-63B-4 requires 15 characters for single-factor passwords and permits a minimum of eight when the password is only used as part of MFA
- Allowing common passwords: `password`, `123456`, `qwerty`, `admin`, `letmein`
- Not checking against breached password databases (Have I Been Pwned)
- Case-insensitive password storage
- Forced periodic changes without compromise evidence, which encourage predictable password changes
- Excessively short maximum length (indicates plaintext or weak hashing)

NIST SP 800-63B-4 recommends allowing a maximum of at least 64 characters and requires screening against common/compromised passwords and checking the entire password without truncation. Missing character-class rules is not a weakness: the standard prohibits mandatory composition rules and periodic resets without evidence of compromise. Apply these requirements when that standard is the target's policy baseline ([NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html#passwordver)).

### Default and Hardcoded Credentials

- Vendor defaults: `admin/admin`, `admin/password`, `root/root`, `guest/guest`
- Application frameworks: `django/admin`, `tomcat/tomcat`, `weblogic/weblogic`
- IoT devices, routers, cameras: manufacturer-specific defaults
- Database defaults: `postgres/postgres`, `sa/sa`, `root/(empty)`
- Cloud defaults: AWS instance metadata, Azure default service principals
- Hardcoded in source code, configuration files, or documentation

### Credential Stuffing

- Users reuse passwords across services
- Breached credential lists (COMB, Collection #1-5, etc.) enable mass account takeover
- No multi-factor authentication allows direct access with valid credentials
- Missing breach detection or forced password rotation after known leaks

### Predictable System-Generated Passwords

- Sequential or pattern-based: `Password1`, `Welcome2025!`, `CompanyName123`
- Time-based generation: passwords derived from registration timestamp
- Weak randomness: predictable PRNG seeds in password generators
- Reset tokens that double as temporary passwords with short expiration

### Brute-Force Vulnerabilities

- No rate limiting on login attempts: a finding to report, not an invitation to send more
- Absent or ineffective account lockout (client-side only, easily bypassed): report it; do not
  prove it by bursting attempts past the per-account limit above
- IP-based blocking without session/user correlation: a finding to report, never a reason to
  rotate through a proxy
- CAPTCHA bypassable or only triggered after excessive attempts
- Parallel login attempts not tracked (race conditions on attempt counters)
- Verbose error messages revealing valid usernames

## Advanced Techniques

Everything in this section is still bounded by the per-account limit and the signed allowance
above. A technique that needs more than that to show anything (a wordlist run, credential stuffing
against breach data, password spraying across many users) is out of scope; report the surface as a
lead instead.

### Targeted Password Lists

Under the signed allowance only: the 2 passwords tried come from vendor defaults or company-name
patterns, picked by hand. Do not generate or download a wordlist, and do not scrape the site to build
one.

### Credential Stuffing Workflows

Credential stuffing needs many password attempts (and often many accounts) to show anything; it
does not fit the per-account limit. Report the exposure (reused passwords,
missing breach checks) as a lead and name why it was not run, rather than testing it.

### Multi-Step Authentication Bypass

- Username enumeration → password brute-force on second step
- Session fixation between steps: manipulate step identifiers
- Skip steps via direct URL access to later stages
- Response manipulation to bypass verification checks

### API and Mobile-Specific

- GraphQL login mutations: a batched array input still counts every credential it carries against
  the per-account limit; never use batching to get more tries past that limit or a rate limit
- A mobile API that lacks the web frontend's rate limiting is a finding to report, not a wider
  allowance for this skill's own limit
- JWT password grant and OAuth2 `grant_type=password`: the same 2 tries, same signed allowance

### Service-Level Brute-Force

The tools below are built to run exhaustively; nothing here lifts the per-account limit. Each
named service needs the signed allowance before even one try against it:

- HTTP login endpoints: `ffuf` or custom scripts (see Tooling), at most 2 requests per account
- SSH, FTP, Telnet: only the NSE scripts listed under Tooling, with `passdb` holding the 2 passwords
  picked and the `brute.*` limits shown there, never the script's defaults
- SMB: one single login for each password picked, sent by hand. Never `smb-brute` (see Tooling)
- Databases (MySQL, PostgreSQL, MongoDB, Redis): the matching NSE brute script
  (`mysql-brute`, `pgsql-brute`, `mongodb-brute`, `redis-brute`), same limit
- Any protocol lacking a ready script: custom Python, same limit

## Tooling

### ffuf (primary for web logins)

- Under the signed allowance, one account and one of its 2 passwords in each run, at the signed rate:
  `ffuf -w password.txt:PASS -u https://target.com/login -X POST -H "Content-Type: application/x-www-form-urlencoded" -d "username=<account>&password=PASS" -fr "Invalid" -t 1 -rate <signed rate>`
- ffuf sends a request again by itself after a network error, and the first one may have arrived. So a
  run that reports an error, or no answer, has used both tries of the account: leave out the second
  password. That is why `password.txt` holds one password and not both
- JSON body / custom headers via `-H` and a JSON `-d` payload
- Filter by response size, status code, or regex to identify successes
- A 429, a lockout message, or a ban stops the run; it is the finding, not something to adapt
  the delay or the rate around

### nmap NSE (service brute-force)

- By default a `*-brute` script also tries each username as its own password, sets no limit per
  account and sends an unclear try up to 2 more times, so always pass all three limits:
  `nmap -p 21 --script ftp-brute --script-args userdb=users.txt,passdb=passwords.txt,brute.useraspass=false,brute.guesses=2,brute.retries=0 target.com`
- `users.txt` holds the one account claimed for this run, `passwords.txt` the 2 passwords picked for it
- These keep to those limits: `ftp-brute`, `telnet-brute`, `mysql-brute`, `mongodb-brute`, `redis-brute`, `http-brute`
- `ssh-brute` sends each password twice when the server offers both password and keyboard-interactive
  sign-in, as many do. Always run it with `brute.guesses=1`: that one password uses both tries
- `mongodb-brute` knows only the sign-in method that MongoDB 4.0 dropped. Its failure on a newer
  server shows nothing: report the account as not tested
- `pgsql-brute` reads none of them and tries each password in `passdb` once, so the 2 lines there are its only limit
- `redis-brute` guesses the one password of the whole server: that is one account
- Never run `smb-brute`: it ignores these limits. It adds an empty password, the username and the
  username reversed, and always tries Administrator. Log in once for each password picked instead, with
  `curl -u '<account>:<password>' smb://<host>/<share>/` where `curl --version` lists smb. It speaks
  SMB 1 with an old sign-in method that many servers refuse, and calls that a denied login too. So a
  denied login does not show that the password is wrong: report the account as a lead, not tested
- Never run `http-form-brute`: it sends a random try of its own first. Use `ffuf` as above
- Any other `*-brute` script: only after its source shows that it uses nmap's `brute` library and sends
  each password once

### Custom Python Scripts

- `requests`, one attempt at a time, at the signed rate
- Never jitter, delay-adapt or rotate through a proxy to get past a rate limit or a lockout; a
  limit reached is the finding
- Parse CSRF tokens dynamically between requests where the form needs one

### Wordlists

The sandbox reaches only the in-scope target, so nothing can be downloaded at runtime and every attempt to reach another host counts toward the engagement's automatic stop. A pinned SecLists subset ships in `/home/pentester/tools/wordlists`:
- `Passwords/Default-Credentials/default-passwords.csv` (vendor defaults): look up the product here and pick at most 2 by hand
- `Passwords/Common-Credentials/10k-most-common.txt` and `top-passwords-shortlist.txt`: never send these to a login; they are for offline work, such as testing a hash or a token secret the run already holds
- `Usernames/top-usernames-shortlist.txt` and `Usernames/Names/names.txt`
- `Discovery/Web-Content/common.txt`, `raft-small-words.txt` and `api/api-endpoints.txt`
- `Fuzzing/LFI/LFI-Jhaddix.txt`

## Validation

1. Confirm successful login with captured credentials (session token, cookie, or JWT)
2. Verify account access level: admin vs user privileges
3. Check if MFA is enforced post-login or can be bypassed
4. Report that the password may be reused elsewhere as a lead; do not try it on another service or account
5. Document password policy weaknesses that allowed the breach

## False Positives

- Honey accounts or honeypot responses designed to mislead attackers
- Temporary lockouts that resolve quickly (distinguish from permanent bans)
- Different error messages that don't actually indicate valid username enumeration
- CAPTCHA or WAF blocking that appears as a failed login
- Rate limiting that returns 429 instead of 401: read it as the limit, not as a signal to retry at a different rate

## Impact

- Complete account takeover for affected users
- Administrative access leading to full system compromise
- Lateral movement via reused credentials across services
- Data exfiltration, privilege escalation, and persistence
- Reputational damage and compliance violations (GDPR, PCI-DSS)

## Pro Tips

1. Within the signed allowance and the per-account limit, try default credentials and
   vendor-specific guesses before anything more targeted
2. Enumerate usernames first; a password guess against an unconfirmed username spends tries from
   the same small budget for nothing
3. Without the signed allowance, stop at reporting the policy and report the account as not tested
4. A 429, a lockout message or a ban is the limit, found; stop and report it, never adapt the
   delay or the rate to get past it
5. Password spraying needs many accounts to mean anything; report the exposure instead of running it
6. Check for concurrent session limits; successful logins may kick out legitimate users
7. Document the password policy and recommend minimum standards (length appropriate to single-factor/MFA use, breach checking, and resistance to online guessing)
8. For web logins prefer `ffuf`; for other services use the `nmap` NSE scripts listed under Tooling or custom scripts with equivalent logic, all at the per-account limit
9. Combine with MFA testing: weak passwords plus missing MFA is a critical finding

## Summary

Weak password detection requires systematic enumeration of authentication surfaces, but at most 2 tries per account, and only under the signed allowance for password guessing or default-credential testing. Without that allowance, report the surface as a lead and move on; the highest-impact findings are usually a policy gap or an exposed default credential, not an exhaustive run. Always validate a finding with a confirmed login and assess the full scope of account compromise.
