---
name: active_directory
description: Active Directory / Kerberos domain testing covering roasting, delegation abuse, AD CS (ESC1-ESC17), NTLM coercion+relay, DACL abuse, and credential dumping
---
<!-- Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE. -->

# Active Directory

Active Directory compromise usually comes from misconfiguration, not memory-corruption bugs: a roastable service account, a delegation flag, a vulnerable certificate template, or an over-permissive ACL turns a single low-priv domain user into Domain Admin. Almost every step needs valid domain credentials (or a foothold to coerce them), and almost every path ends at DCSync or a forged ticket. Test the identity layer — Kerberos, LDAP, NTLM, SMB, AD CS — not the marketing website in front of it.

## Attack Surface

**Core services (per domain controller)**
- Kerberos (88/tcp+udp), LDAP/LDAPS (389/636), Global Catalog (3268/3269)
- SMB (445), RPC/DCE endpoint mapper (135) + high dynamic ports, NetBIOS (137-139)
- DNS (53) — AD-integrated, often allows dynamic updates (ADIDNS)
- WinRM (5985/5986), RDP (3389), MSSQL (1433) on member servers
- AD CS: Certificate Authority + web enrollment (`/certsrv`, `/ADPolicyProvider_CEP_*`, ES/CES)

**Principals & objects**
- Users, computers (`$` accounts), gMSA/sMSA, groups, GPOs, OUs, trusts
- `servicePrincipalName`, `userAccountControl` flags, `msDS-AllowedToDelegateTo`, `msDS-AllowedToActOnBehalfOfOtherIdentity`, `msDS-KeyCredentialLink`
- DACLs on objects (GenericAll/GenericWrite/WriteDacl/WriteOwner/AddSelf)

**Trust boundaries**
- Intra-forest (parent/child), inter-forest, external, SID history
- `MachineAccountQuota` (default 10 → any user can join computer accounts)

## Reconnaissance

**Anonymous / pre-auth (no creds)**
```
# Domain + naming context from LDAP rootDSE
nmap -Pn -p 389 --script ldap-rootdse <DC>
# SMB null session / signing / OS
nmap -Pn -p445 --script "smb-os-discovery,smb2-security-mode" <DC>
enum4linux-ng -A <DC>
```

**Authenticated enumeration (any valid user)**
```
nxc ldap <DC> -u <USER> -p <PASS>                       # confirm creds + domain info
nxc smb <SUBNET> -u <USER> -p <PASS> --shares           # readable/writable shares
nxc ldap <DC> -u <USER> -p <PASS> --users --groups --pass-pol
ldapdomaindump ldap://<DC> -u '<DOMAIN>\<USER>' -p <PASS>
```

**BloodHound graph (the single most valuable step)**
```
bloodhound-ce-python -d <DOMAIN> -u <USER> -p <PASS> -c All -ns <DC_IP> --zip
# or, remote SharpHound-equivalent collector:
nxc ldap <DC> -u <USER> -p <PASS> --bloodhound --collection-method All --dns-server <DC_IP>
```
Import into BloodHound (CE) and run the built-in "Shortest paths to Domain Admins" / "Owned principals" queries before touching anything else.

## Key Vulnerabilities

**A step that changes the directory** (an SPN, an ACL, a group, a computer, a key credential, a password, a GPO, a DNS
record) goes only to an object the run created or was given, when the signed rules name the step, and is undone. For
any other object, show the edge with a tool that reads, and stop. Never relay or coerce another user's sign-in.

### Kerberos Roasting

Crack only when the signed rules name it: the result is a real person's or service's password. Otherwise the SPN, the RC4
ticket type and the age of the password are the finding. Keep the hash and the password out of it.

**Kerberoasting** — any authenticated user can request a service ticket (RC4/`$krb5tgs$23$`) for any account with an SPN and crack it offline. Human-set service-account passwords are the target; machine accounts are usually uncrackable.
```
GetUserSPNs.py -dc-ip <DC_IP> <DOMAIN>/<USER>:<PASS>   # lists account, SPN and password age, asks for no ticket
# Only when the signed rules name cracking, since each of these saves a hash:
nxc ldap <DC> -u <USER> -p <PASS> --kerberoasting kerb.txt
GetUserSPNs.py -request -dc-ip <DC_IP> <DOMAIN>/<USER>:<PASS> -outputfile kerb.txt
hashcat -m 13100 kerb.txt wordlist.txt
```

**AS-REP Roasting** — accounts with `DONT_REQ_PREAUTH` yield a crackable `$krb5asrep$23$` blob with *no* creds needed if the username is known.
```
GetNPUsers.py <DOMAIN>/ -usersfile users.txt -no-pass -dc-ip <DC_IP>
hashcat -m 18200 asrep.txt wordlist.txt
```

**Targeted Kerberoasting** — GenericAll/GenericWrite over a user would allow an added SPN and a roast. Report the edge.

### Delegation Abuse

- **Unconstrained** (`TRUSTED_FOR_DELEGATION`) — whoever holds the host can take the TGT of a DC/DA that signs in to it. Report the flag and who can reach the host.
- **Constrained** (`msDS-AllowedToDelegateTo`) — S4U2Self+S4U2Proxy to impersonate any user to the listed SPN; swap the SPN service class (`cifs`/`host`/`ldap`) for broader access.
- **RBCD** (`msDS-AllowedToActOnBehalfOfOtherIdentity`) — with write access over a computer object + `MachineAccountQuota>0`, a new computer could act as an admin on that host. Show both conditions:
```
nxc ldap <DC> -u <USER> -p <PASS> -M maq
dacledit.py -action read -principal <USER> -target-dn '<COMPUTER_DN>' <DOMAIN>/<USER>:<PASS>   # may this account write it? Repeat for its groups
rbcd.py -delegate-to TARGET$ -action read <DOMAIN>/<USER>:<PASS>                              # who may act on it already
```

### AD Certificate Services (ESC1-ESC17)

AD CS is the highest-yield modern path — one misconfigured template promotes a low-priv user to DA and survives password resets. Enumerate first, everything else follows:
```
certipy find -u <USER>@<DOMAIN> -p <PASS> -dc-ip <DC_IP> -vulnerable -stdout
```
- **ESC1** — template allows enrollee-supplied SAN + client-auth EKU → request a cert as the run's own second account, never as an administrator. The run cannot take the certificate back, so delete the file and give the customer its serial number to revoke. Say in the finding that a privileged name was not tried:
  ```
  certipy req -u <USER>@<DOMAIN> -p <PASS> -ca <CA> -template <T> -upn <SECOND_USER>@<DOMAIN>
  certipy auth -pfx <SECOND_USER>.pfx -dc-ip <DC_IP>
  ```
- **ESC8** — web enrollment at `/certsrv` that takes NTLM without EPA: a relayed DC sign-in would get a DC certificate, then DCSync. Show the endpoint's settings and stop; coerce and relay nothing.
- **ESC others** — ESC2/3 (any-purpose/enrollment-agent), ESC4 (writable template DACL; never edit the template), ESC6 (`EDITF_ATTRIBUTESUBJECTALTNAME2` on the CA), ESC7 (CA officer rights), ESC9/10 (weak cert mapping), ESC11 (RPC relay), ESC13 (issuance-policy→group), ESC15 (app-policy on v1 templates). `certipy find -vulnerable` flags each.

**Strong certificate mapping:** establish the DC patch level, mapping policy, and vendor backports; consult Microsoft's current enforcement guidance before assuming Compatibility mode is available. Inspect template SID extensions, explicit mappings, and the principal selected at authentication. A requested privileged UPN alone does not establish a working ESC chain ([KB5014754](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers)).

### Windows Server 2025 dMSA / BadSuccessor

- **CVE-2025-53779:** on unpatched Server 2025 DCs, control sufficient to create/modify a delegated Managed Service Account can establish a one-way migration link to another principal and obtain its authority/keys through the KDC. Enumerate dMSA creation rights, object ACLs, and migration attributes rather than limiting discovery to conventional service accounts and delegation flags.
- **Patched behavior:** the KDC requires mutual dMSA↔target linkage. Writing the dMSA-side attribute still succeeds, so LDAP write success is not proof of exploitation. Determine whether the tester also controls the target object's reciprocal link and whether the KDC actually issues the relevant ticket. Post-patch abuse is a different prerequisite chain from the original low-privilege OU-control escalation ([researchers' patch analysis](https://www.akamai.com/blog/security-research/badsuccessor-is-dead-analyzing-badsuccessor-patch)).

### NTLM Coercion & Relay

A privileged machine that can be made to sign in to an attacker, plus a service without signing/EPA (LDAP, AD CS, SMB), gives a relay. Show both halves and relay nothing:
```
nxc smb <TARGETS> -u <USER> -p <PASS> --gen-relay-list relay.txt   # hosts without SMB signing
rpcdump.py <DOMAIN>/<USER>:<PASS>@<TARGET>                        # MS-EFSR / MS-RPRN reachable
```
LLMNR/NBT-NS/mDNS: `responder -A` only listens. Never answer: poisoning breaks name lookups for real users.

### DACL / Object Abuse

From BloodHound edges, what each would allow:
- **GenericAll/GenericWrite** on a user → targeted Kerberoast or Shadow Credentials (`msDS-KeyCredentialLink` via Certipy/pywhisker → PKINIT → NT hash).
- **WriteDacl/WriteOwner** → grant yourself GenericAll, then DCSync rights on the domain object.
- **ForceChangePassword** → reset a target's password.
- **AddMember** on a privileged group → self-add.
- **GPO edit rights** → push an immediate scheduled task / local admin to linked OUs.
```
# What this account may write, without writing it
bloodyAD -u <USER> -p <PASS> -d <DOMAIN> --host <DC> get writable --detail
```

### Credential Access & Domain Dominance

- **DCSync** — an account with the replication rights (`DS-Replication-Get-Changes*`) can read every password hash of the
  organization. The right is the finding: show that the account holds it, and report that. Read a hash only when the
  signed rules allow DCSync by name, only of the one account the run was given for it, never `krbtgt` or the whole
  directory, and keep the hash out of the finding:
  ```
  dacledit.py -action read -principal <USER> -target-dn <DOMAIN_DN> <DOMAIN>/<USER>:<PASS>
  secretsdump.py <DOMAIN>/<USER>:<PASS>@<DC> -just-dc-user <GIVEN_USER>   # only as above
  ```
- **Golden ticket** (`krbtgt` hash) / **Silver ticket** (service acct hash) / **Diamond ticket** — what the hash would allow; forge none.
- **Pass-the-Hash / OverPass-the-Hash / Pass-the-Ticket** — reuse NT hashes or Kerberos tickets without the plaintext.
- **LAPS / gMSA** — show the read right on one host, and keep the password out of the finding: readable `ms-Mcs-AdmPwd` or `msDS-ManagedPassword` grants local admin / service creds.

### Known unauthenticated CVEs (patch-dependent)

- **ZeroLogon** (CVE-2020-1472) — resets the DC machine account to null, instant DA on unpatched DCs.
- **noPac** (CVE-2021-42278/42287) — sAMAccountName spoofing → impersonate DC.
- **PrintNightmare** (CVE-2021-1675/34527), **PetitPotam** (unauth MS-EFSR pre-KB5005413).
Prove these from the version/patch level only and never fire them: ZeroLogon breaks the DC's own account.

## Advanced Techniques

- **UnPAC-the-hash** — recover a user's NT hash from a PKINIT/cert auth (Certipy `auth` prints it).
- **sAMAccountName spoofing** chain (noPac) when `MachineAccountQuota>0` and DCs unpatched.
- **SID history injection** across trusts for cross-domain/forest escalation.
- **ADIDNS** — authenticated users may add records by default; show the zone's ACL and add none.
- **Timeroast** — roast computer-account passwords via NTP if the DC exposes MS-SNTP.

## Testing Methodology

1. **Foothold check** — Confirm creds work (`nxc ldap/smb`) and note privileges; note `MachineAccountQuota` and password policy.
2. **BloodHound first** — Collect + graph before manual work; mark the foothold principal as owned and read the DA paths.
3. **Exposed credentials** — list accounts open to AS-REP roasting or with an SPN, and who may read LAPS, gMSA or GPP passwords. Read no password.
4. **AD CS sweep** — `certipy find -vulnerable`; it is often the shortest path and independent of the BloodHound graph.
5. **DACL edges** — Walk each BloodHound edge from owned → high value; show the right with a tool that reads; reset nothing, add nothing.
6. **Delegation** — Enumerate unconstrained/constrained/RBCD; say where coercion would complete the chain.
7. **Coercion + relay** — Report where signing/EPA is off and which relay target (LDAP/AD CS) that opens.
8. **Prove domain dominance** — Show that the account holds the DCSync right, then stop. Never persist (golden ticket).

## Validation

1. Show the exact misconfiguration (SPN, `userAccountControl` flag, template flags, ACE, missing patch) with the enumerating tool's raw output.
2. Demonstrate the privilege gained — an RC4 ticket for an SPN whose password is old, a certificate issued for the run's own second account, or the access entry that gives the DCSync right.
3. Provide the full chain: owned principal → edge/misconfig → escalation step → resulting access, with commands and evidence at each hop.
4. Tie the impact to a concrete identity (e.g. "user `svc-sql` → Domain Admins") rather than a generic "AD is misconfigured".
5. For coercion/relay, show the missing signing/EPA and the reachable method; relay nothing.

## False Positives

- Kerberoastable SPN on a **machine account** — password is 120-char random, effectively uncrackable; not a finding on its own.
- `certipy find` lists a template as ESC-vulnerable but enrollment rights exclude your principal (check the `Enrollment Rights` / `Requires Manager Approval` fields).
- Delegation flags present but the account is disabled or the target SPN is unreachable.
- Relay target enforces SMB/LDAP signing or channel binding (EPA) — the relay will fail; not exploitable.
- DCs fully patched — ZeroLogon/noPac/PetitPotam checks report "not vulnerable".
- "Writable" share that only exposes a redirected/quarantined path with no useful content.

## Impact

- Full domain (and often forest) compromise: read/modify all objects, all credentials, all data.
- Persistent, patch-surviving access via golden tickets, forged certificates, or SID history.
- Lateral movement to every domain-joined host (file servers, databases, hypervisors).
- Ransomware blast radius — DA is the standard pivot for domain-wide deployment.

## Pro Tips

1. BloodHound before brute force — the graph turns hours of guessing into a named path; always mark owned nodes.
2. Prefer AS-REP roasting and `certipy find` early — both are quiet and one needs no creds.
3. A write right is the finding. Using it on somebody's account can lock them out, so report it and stop.
4. Fix clock skew before Kerberos work with `faketime` (the sandbox has no root to set the clock) — `KRB_AP_ERR_SKEW` kills ticket ops.
5. Use FQDNs and set `/etc/resolv.conf` to the DC (or `--dns-server`); Kerberos and LDAP referrals break on bare IPs.
6. `nxc` (NetExec) is the CrackMapExec successor — CME is unmaintained; use `nxc` and its `--gen-relay-list`, `--bloodhound`, `-M` modules.
7. Pair with `nmap` (service/port discovery) and `authentication_jwt` skills where the domain fronts web SSO (ADFS/SAML).

## Tooling

**None of the AD tools below ship in the sandbox by default** (the image is Kali-rolling but installs only web-focused tooling). Install what the task needs — the sandbox has `pipx`, `pip` and `git`, but no root and no Go toolchain, so apt packages and `go install` are unavailable. AD testing also requires **network reachability to the target DC/subnet**, which the default web-target sandbox usually lacks; confirm connectivity first.

```
# Python identity toolkit (impacket = GetUserSPNs/GetNPUsers/rpcdump, dacledit/rbcd to read; the rest changes accounts or relays)
pipx install impacket
pipx install netexec            # nxc — CME successor: ldap/smb/winrm enum, roasting, bloodhound, ntds
pipx install certipy-ad         # AD CS enum + ESC1-ESC17 abuse, shadow credentials
pipx install bloodhound-ce      # bloodhound-ce-python collector (BloodHound CE ingestor)
pipx install coercer            # multi-protocol coercion (MS-EFSR/RPRN/DFSNM/FSRVP)
pipx install bloodyAD           # DACL / LDAP object edits over LDAP
pipx install ldapdomaindump     # LDAP dumper (bloodhound.py author)

```

- **NetExec (`nxc`)** — swiss-army enum/exec across smb/ldap/winrm/mssql; use for creds validation, share hunting, `--kerberoasting`, `--bloodhound`.
- **impacket** — scripts for roasting and for reading rights; use one that writes or relays only where a section above allows it.
- **Certipy** — AD CS: `find -vulnerable`, `req`, `auth`, `shadow`, relay; covers the full ESC1-ESC17 set.
- **BloodHound CE + collector** — attack-path graphing; the first thing to run with any valid credential.
- **Responder / ntlmrelayx / Coercer / PetitPotam** — the poisoning→coercion→relay chain. Only `responder -A`, which listens, is ever run.
- **hashcat / john** — offline cracking of roasted `$krb5tgs$`/`$krb5asrep$` blobs (modes `13100` / `18200`).

Humans often use GUI BloodHound and Windows-side C# tooling (SharpHound, Rubeus, Certify, PowerView); in-sandbox prefer the Python/Linux equivalents above (`bloodhound-ce-python`, impacket, Certipy, `nxc`).

## Summary

AD compromise is a graph problem: start from a valid credential, map paths with BloodHound, and chain misconfigurations — roastable accounts, delegation flags, vulnerable certificate templates, coercion+relay, and permissive DACLs — until you can show the right that gives the whole domain. The identity plane (Kerberos/LDAP/NTLM/SMB/AD CS), not the perimeter, is where domains fall.
