"""Added by Samtek: sqlmap may only send requests that read. Called where it sends one."""
# ruff: noqa: INP001  (copied into the installed sqlmap, not a package module)

import os
import re
import sys
from urllib.parse import parse_qsl, unquote, urlsplit

from allowed_options import HAND_TEST


REFUSED = (
    """
[!] sqlmap in this image only sends GET and HEAD, without a body, to an address that reads: its
tests can change or delete rows. """
    + HAND_TEST
    + "\nRefused: {why}\n"
)
# The words that keep Recon's own injection step off a GET (_DESTRUCTIVE_VERBS in injection.py).
# A test in Recon compares the two.
WRITE_WORDS = frozenset(
    """
    accept ack acknowledge activate add adjust allocate apply approve archive assign attach
    authorize ban block book bookmark cancel capture change charge chargeback checkout claim
    clear clone close comment commit complete confirm connect create credit deactivate debit
    decline decrement delete deliver demote deny deposit deprovision destroy detach disable
    disburse discard disconnect dismiss dispatch downgrade downvote drop duplicate edit email
    enable enqueue enroll escalate evict exec execute expire export extend finalize flag flush
    follow fulfill generate grant hide impersonate import increment insert invite issue join
    kill leave like link load lock logout mark merge migrate modify mute new notify pay perform
    persist pin post process promote provision prune publish purchase purge put rate react
    reboot rebuild reconcile redeem refresh refund register reject remind remit remove renew
    reopen report resend reserve reset resolve restart restore resume retry reverse revoke
    rollback rotate run save schedule seed send set settle share ship signout signup sms snooze
    soft star store submit subscribe suspend sync tag terminate toggle touch transfer trigger
    truncate unassign unblock unenroll unfollow unhide unlike unlink unlock unmute unpin
    unpublish unstar unsubscribe untag update upgrade upload upsert upvote verify void vote wipe
    wire withdraw write
    """.split()  # noqa: SIM905  (191 words read better than 191 strings)
)


def require_read(url, headers, bodies, *methods):
    writing = [
        str(method) for method in methods if method and str(method).upper() not in ("GET", "HEAD")
    ]
    names = [
        name.decode("latin-1") if isinstance(name, bytes) else str(name) for name in headers or ()
    ]
    override = ["the header " + name for name in names if "method" in name.lower()]
    # Some frameworks take the method from this field, and PHP reads "_method[]" as it too.
    for name, value in parse_qsl(urlsplit(str(url)).query, keep_blank_values=True):
        if name.split("[")[0].strip().lower() == "_method" and value.upper() not in ("GET", "HEAD"):
            override.append("the parameter _method=" + value)
    if any(body is not None for body in bodies):
        stop("a request with a body")
    if writing or override:
        stop("the method " + writing[0] if writing else override[0])
    if word := write_word(str(url)):
        stop(f"the address names an action, {word}")


def write_word(url):
    """The action an address names: a word of its path, or a whole parameter name or value."""
    address = urlsplit(url)
    path = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "-", unquote(address.path))
    named = re.split(r"[/_\-.:;\s]+", path)
    for pair in parse_qsl(address.query, keep_blank_values=True):
        named += [part.strip() for part in pair]
    return next((word for word in named if word.lower() in WRITE_WORDS), None)


def stop(why):
    # Not an exception: sqlmap catches those, retries and carries on in its other threads.
    sys.stderr.write(REFUSED.format(why=why))
    sys.stderr.flush()
    sys.stdout.flush()
    os._exit(2)
