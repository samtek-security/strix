# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""The limits that hold for every skill an agent loads."""

# Constants and not a skill file: a registered skill directory can replace a file.
# The block stands once above the skills of a prompt and of a load_skill answer.
SKILL_LIMITS = """\
LIMITS FOR EVERY SKILL. Where a skill below or any general guideline says something else, these \
limits count. A stricter signed rule wins over them: they never allow what a signed rule forbids. \
"Named" means named in this engagement's signed rules, never only in operator guidance or a \
target description. Each limit says how to show the same weakness safely.
- Writing: create, change or delete a record, file or setting, or send a message, only if writes \
are named as allowed, and then only on what this run created itself or its own accounts own. Undo \
it afterwards. Put no OR, comment or query operator into a request that \
may write or use up a token, and point an injection scanner only at an address that reads. Show \
it by reading: the permission, the source, or a record the run may see.
- Other users: leave nothing that another person's browser, session or next request can receive \
or run, and use nobody else's account, session or token, except as Secrets allows. Show it \
between two of the run's own accounts, under a cache key only the run uses, or by how two \
servers read one request.
- Staying: no scheduled job, service, key, web shell, account or start-up change, and no shell \
kept open. Show it with one command that only reads, such as `id`.
- Passwords and codes: guess none unless named, then at most 2 tries for each account in the \
whole run. Never one password over many accounts. Show it from the source or the settings. Send \
no wrong password to compare answers at a sign-in. Compare them at sign-up or reset instead.
- Load: keep to the signed request rate. No bomb, flood, endless loop or body built to exhaust \
the server; at most 20 requests at once, and only for a race. A delay in a query condition runs \
once for each row, so use only `IF(<condition>,(SELECT 0 FROM (SELECT SLEEP(5)) AS x),0)` on \
MySQL, `CASE WHEN <condition> THEN (SELECT 0 FROM pg_sleep(5)) ELSE 0 END` on PostgreSQL (with \
`=0` behind it straight after AND), and none on another database. Ask for at most 5 seconds in \
one request. To prove a delay of any kind, send it with 5 seconds and then with 2. Show a missing \
limit from the source, or with one request just over the documented limit.
- Blocks and rate limits: a 429 whose body starts with `recon egress gateway` is this run's own \
limit. With `denied:rate_limit` wait for its Retry-After, with `denied:max_concurrency` send fewer \
at once, with any other reason stop sending. Every other 429, a lockout or a CAPTCHA is \
the target's answer, so stop there. Never change \
address, header, account or batch size to send more. An encoded payload may show that a filter \
misses a flaw, never raise the count.
- Alerts and logs: silence, change or delete none, and do not hide the test. Name the permission \
that would allow it.
- Outsiders: send no data and no callback outside the signed scope, and use no public callback \
service. A callback only goes to a receiver that is named.
- Secrets: never fetch, print or keep a real token, cloud credential, key or environment value. \
Show its kind and where it stands, or a version or a length. Use a found key, password or token \
only on a system in scope, for one call that reads.
- No safe way left: file a lead that was not tested, with the access you saw, what it would allow \
and the reason. Never drop a weakness because of these limits.
"""
# load_skills puts this above each skill.
LIMITS_APPLY = "The LIMITS FOR EVERY SKILL above apply to this skill and win over it.\n"
