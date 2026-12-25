"""Added by Samtek: the options sqlmap takes in this image. Any other stops before a request."""
# ruff: noqa: INP001  (copied into the installed sqlmap, not a package module)

import argparse
import os


USAGE = """sqlmap -u "https://target/item?id=1" -p id [options]
Only GET requests. The boolean and error techniques, risk 1 and --batch are fixed. An address that
writes is tested by hand, on a record this run created: zq7'zq7 against zq7''zq7, nothing else."""
FIXED = ["--batch", "--technique=BE", "--risk=1", "--answers=extending=N"]
FLAGS = (
    "--random-agent",
    "--flush-session",
    "--fresh-queries",
    "--parse-errors",
    "--banner",
    "--current-user",
    "--current-db",
    "--hostname",
    "--is-dba",
    "--users",
    "--privileges",
    "--roles",
    "--dbs",
    "--tables",
    "--columns",
    "--schema",
    "--count",
    "--dump",
    "--exclude-sysdbs",
)
VALUES = (
    "--cookie",
    "--headers",
    "--user-agent",
    "--referer",
    "--dbms",
    "--timeout",
    "--retries",
    "--delay",
    "--string",
    "--not-string",
    "--code",
    "--start",
    "--stop",
    "--output-dir",
)
SHORT = ("-p", "-D", "-T", "-C", "-v")


def checked(arguments):
    if arguments == ["--version"]:
        return arguments
    # An option can also come from the environment.
    for name in [name for name in os.environ if name.upper().startswith("SQLMAP")]:
        del os.environ[name]
    parser = argparse.ArgumentParser(prog="sqlmap", usage=USAGE, allow_abbrev=False)
    parser.add_argument("-u", "--url", required=True)
    parser.add_argument("--level", type=int, choices=range(1, 6), default=1)
    parser.add_argument("--threads", type=int, choices=range(1, 6), default=1)
    parser.add_argument("--batch", action="store_true")
    parser.add_argument("--risk", choices=["1"])
    parser.add_argument("--technique", choices=["B", "E", "BE", "EB"])
    parser.add_argument("--answers", choices=["extending=N"])
    for flag in FLAGS:
        parser.add_argument(flag, dest=flag, action="store_true")
    for name in VALUES + SHORT:
        parser.add_argument(name, dest=name)
    given = vars(parser.parse_args(arguments))
    if not given["url"].lower().startswith(("http://", "https://")):
        parser.error("-u needs an http or https address")
    values = [f"{name}={given[name]}" for name in VALUES if given[name] is not None]
    for name in SHORT:
        values += [name, given[name]] if given[name] is not None else []
    return [
        f"--url={given['url']}",
        f"--level={given['level']}",
        f"--threads={given['threads']}",
        *(flag for flag in FLAGS if given[flag]),
        *values,
        *FIXED,
    ]
