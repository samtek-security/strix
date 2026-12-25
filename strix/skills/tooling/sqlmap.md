---
name: sqlmap
description: sqlmap target syntax, non-interactive execution, and common validation/enumeration workflows.
---
<!-- Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE. -->

# sqlmap CLI Playbook

Official docs:
- https://github.com/sqlmapproject/sqlmap/wiki/usage
- https://sqlmap.org

This image limits sqlmap to requests that read. One test on an address that writes can change or
delete every row of a table, so it only sends GET and HEAD, without a body, and only runs the boolean
and error techniques at risk 1. It has no test left with an OR condition, a comment, a delay or a
union, and none that puts another value in place of yours. Any option not listed here stops it before
the first request. So does an address that names an action (`/items/delete`, `?action=save`). A word
that is also a noun passes when the address shows that it reads (`/comment/list`, `?sort=new`).

Canonical syntax:
`sqlmap -u "<target_url_with_params>" -p <param> [options]`

Options:
- `-u, --url <url>` address, `-p <param>` parameter to test
- `--level <1-5>` test depth, `--threads <1-5>`
- `--cookie <cookie>`, `--headers <headers>`, `--user-agent <ua>`, `--referer <url>`, `--random-agent`
- `--timeout <seconds>`, `--retries <n>`, `--delay <seconds>`
- `--dbms <name>`, `--string <text>`, `--not-string <text>`, `--code <status>` to help it tell true from false
- `--dbs`, `-D <db> --tables`, `-D <db> -T <table> --columns`, `-D <db> -T <table> -C <cols> --dump`, `--start`, `--stop`, `--count`
- `--banner`, `--current-user`, `--current-db`, `--is-dba`
- `--flush-session`, `--fresh-queries`, `--output-dir <dir>`, `-v <0-6>`

Common patterns:
- Baseline injection check:
  `sqlmap -u "https://target.tld/item?id=1" -p id --level 2 --timeout 10 --retries 1 --random-agent`
- Enumerate DBs:
  `sqlmap -u "https://target.tld/item?id=1" -p id --dbs`
- Enumerate tables in DB:
  `sqlmap -u "https://target.tld/item?id=1" -p id -D appdb --tables`
- Dump selected columns, a few rows:
  `sqlmap -u "https://target.tld/item?id=1" -p id -D appdb -T users -C id,role --start 1 --stop 3 --dump`

Use it only on an address that reads:
- A GET can write too. Do not point it at an address that saves, deletes, sends, signs out or counts.
  sqlmap stops when the address names an action, also after a redirect. If you know that such an
  address only reads, test it by hand with a true and a false `AND`. It cannot tell when the address
  does not say so. If the statement keeps the id in a list, the
  plain `AND` then hits more than its own record: `folder IN (5 AND 1=1)` is all of folder 1, and in a
  `NOT IN` it is nearly the whole table.
- Never call the package from Python or change its files to get past the limits. Never move a value from
  a form or a body into the address to have it scanned.

An address that writes (POST, PUT, PATCH, DELETE, or a GET that saves):
- Test it by hand, one field at a time, and only on a record this run created itself.
- Take a text field that is stored. Never the field that picks the record: with two quotes it names
  another one, and in a `NOT IN` or `<>` it hits all the others.
- Send one quote inside a word, then two: `zq7'zq7` and `zq7''zq7`. The single quote breaks the statement,
  so nothing is written. Keep the digit before each quote.
- Never put the quote at the end of the value: it can swallow the text up to the next field, and if that
  field starts a comment, the `WHERE` is gone.
- No `AND` either: `IN (5 AND 1=1)` becomes `IN (1)` and hits another row. No `OR`, comment or delay.
- One quote fails and two work: a lead, not a proof. Both fail: not tested, which is not the same as
  safe. A number without quotes around it always gives that. Put the old value back or delete the record.
- For anything else, and without such a record, file a lead that was not tested, and say why.
- Measured on SQLite, MySQL, MariaDB and PostgreSQL. Do not test SQL Server, Oracle or a database you do
  not know this way: file the lead as not tested.

Usage rules:
- Keep authenticated context (`--cookie`/`--headers`) aligned with manual validation state.
- Prefer narrow extraction (`-D/-T/-C`) over broad dump-first behavior.
- Use `--flush-session` when retesting after request/profile changes.

Failure recovery:
- If the output says `WAF/IPS identified`, or its end counts refusals such as `403 (Forbidden)`, `406`, `429`
  or `503`, something blocked the tests. Then "not injectable" is no result: record the parameter as not
  tested, and name the block. Never rewrite a test to get past it.
- Also not tested: the scan ends with `unable to connect`, which means that something closed the connection. Or one
  `AND` sent by hand returns a block page, even with status 200.
- If results conflict with manual testing, rerun with `--flush-session`.
- If initial detection misses a likely injection, raise `--level`, or give it `--string` or `--code`.
- An injection that only a union, a comment or a delay shows is not found here. Test it by hand on an
  address that reads, or record it as not tested.
