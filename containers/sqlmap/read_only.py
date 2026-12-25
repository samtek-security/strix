"""Added by Samtek: sqlmap may only send requests that read. Called where it sends one."""
# ruff: noqa: INP001  (copied into the installed sqlmap, not a package module)

import os
import sys


REFUSED = """
[!] sqlmap in this image only sends GET and HEAD, without a body: its tests can change or delete
every row of a table. For an address that writes, send a few requests by hand, on a record this run
created: a condition that only narrows (AND), or an error. No OR, no comment, no delay. Without such
a record, file it as a lead that was not tested.
Refused: {why}
"""


def require_read(headers, bodies, *methods):
    writing = [
        str(method) for method in methods if method and str(method).upper() not in ("GET", "HEAD")
    ]
    names = [
        name.decode("latin-1") if isinstance(name, bytes) else str(name) for name in headers or ()
    ]
    override = [name for name in names if "method" in name.lower()]
    if any(body is not None for body in bodies):
        stop("a request with a body")
    if writing or override:
        stop("the method " + writing[0] if writing else "the header " + override[0])


def stop(why):
    # Not an exception: sqlmap catches those, retries and carries on in its other threads.
    sys.stderr.write(REFUSED.format(why=why))
    sys.stderr.flush()
    sys.stdout.flush()
    os._exit(2)
