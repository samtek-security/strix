"""Added by Samtek: the options sqlmap takes in this image. Any other stops before a request.

checked() reads the command line and returns sqlmap's own fields. sqlmap never reads the text
again: its parser takes some values, such as "-v--suffix=x", as options of their own.
"""
# ruff: noqa: INP001  (copied into the installed sqlmap, not a package module)

import argparse
import os


USAGE = """sqlmap -u "https://target/item?id=1" -p id [options]
Only GET requests to an address that reads. The boolean and error techniques, risk 1 and --batch are
fixed. """
HAND_TEST = """Test an address that writes by hand: one text field at a time, on a record this run
created, one quote inside a word (zq7'zq7) against two (zq7''zq7). Never the field that picks the
record. No quote at the end, no AND, no OR, no comment, no delay. Not on SQL Server, Oracle or a
database you do not know. One quote fails and two work: a lead, not a proof. Both fail: not tested,
not safe. For anything else file a lead that was not tested, with the reason."""
FIXED = {"batch": True, "technique": "BE", "risk": 1, "answers": "extending=N"}
# What sqlmap's own parser gets to see. checked() replaces the address.
ARGUMENTS = ["--url=http://replaced.invalid/", "--batch"]
FLAGS = {
    "--random-agent": "randomAgent",
    "--flush-session": "flushSession",
    "--fresh-queries": "freshQueries",
    "--parse-errors": "parseErrors",
    "--banner": "getBanner",
    "--current-user": "getCurrentUser",
    "--current-db": "getCurrentDb",
    "--hostname": "getHostname",
    "--is-dba": "isDba",
    "--users": "getUsers",
    "--privileges": "getPrivileges",
    "--roles": "getRoles",
    "--dbs": "getDbs",
    "--tables": "getTables",
    "--columns": "getColumns",
    "--schema": "getSchema",
    "--count": "getCount",
    "--dump": "dumpTable",
    "--exclude-sysdbs": "excludeSysDbs",
}


def _text(value):
    if not value.strip():
        raise argparse.ArgumentTypeError("needs a value")
    return value


def _fixed(only):
    def check(value):
        if value != only:
            raise argparse.ArgumentTypeError(f"is always {only} in this image, leave it out")
        return value

    return check


VALUES = {
    "-p": ("testParameter", _text),
    "-D": ("db", _text),
    "-T": ("tbl", _text),
    "-C": ("col", _text),
    "--cookie": ("cookie", _text),
    "--headers": ("headers", _text),
    "--user-agent": ("agent", _text),
    "--referer": ("referer", _text),
    "--dbms": ("dbms", _text),
    "--string": ("string", _text),
    "--not-string": ("notString", _text),
    "--output-dir": ("outputDir", _text),
    "--timeout": ("timeout", float),
    "--delay": ("delay", float),
    "--retries": ("retries", int),
    "--code": ("code", int),
    "--start": ("limitStart", int),
    "--stop": ("limitStop", int),
}


def checked(arguments):
    # An option can also come from the environment.
    for name in [name for name in os.environ if name.upper().startswith("SQLMAP")]:
        del os.environ[name]
    parser = argparse.ArgumentParser(prog="sqlmap", usage=USAGE + HAND_TEST, allow_abbrev=False)
    parser.add_argument("-u", "--url", required=True)
    parser.add_argument("-v", dest="verbose", type=int, choices=range(7))
    parser.add_argument("--level", type=int, choices=range(1, 6), default=1)
    parser.add_argument("--threads", type=int, choices=range(1, 6), default=1)
    parser.add_argument("--batch", action="store_true")
    for option in ("technique", "risk", "answers"):
        parser.add_argument("--" + option, type=_fixed(str(FIXED[option])))
    for option, field in FLAGS.items():
        parser.add_argument(option, dest=field, action="store_true", default=None)
    for option, (field, kind) in VALUES.items():
        parser.add_argument(option, dest=field, type=kind)
    given = vars(parser.parse_args(arguments))
    if not given["url"].lower().startswith(("http://", "https://")):
        parser.error("-u needs an http or https address")
    return {field: value for field, value in given.items() if value is not None} | FIXED
