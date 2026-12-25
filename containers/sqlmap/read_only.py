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
# The ones among them that name a thing as often as an action.
NOUNS = frozenset(
    """
    apply archive block book bookmark claim comment credit debit deposit email flag issue like link
    load new pin post rate report schedule share sms star tag upgrade upload vote
    """.split()  # noqa: SIM905
)
READING = frozenset(
    "check count detail details find index list read search show view".split()  # noqa: SIM905
)
# Where a new word starts inside a name.
JOINED = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
# "?sort=new" and "?page_type=post" describe what to read.
DESCRIBES = re.compile(r"(?:type|sort|order|orderby|by|category|filter|query|search|q)$")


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
        stop(
            f"the address names an action, {word} in {urlsplit(str(url)).path}. If you know that "
            "it only reads, test it by hand with a true and a false AND. Otherwise file it as not "
            "tested: Recon's own injection check skips such a path too"
        )


def write_word(url):
    """The action an address names: a word of its path, or a whole parameter name or value.

    A word that is a noun as often as an action passes with a sign that the address reads.
    """
    address = urlsplit(url)
    segments = [_words(part) for part in unquote(address.path).split("/") if _words(part)]
    reads = segments and any(w in READING or w.startswith("get") for w in segments[-1])
    for word in (word for segment in segments for word in segment):
        if word in WRITE_WORDS and not (reads and word in NOUNS):
            return word
    for name, value in parse_qsl(address.query, keep_blank_values=True):
        name, value = name.strip().lower(), value.strip().lower()  # noqa: PLW2901
        if name in WRITE_WORDS and (name not in NOUNS or value.isdigit()):
            return name
        if value in WRITE_WORDS and not (value in NOUNS and DESCRIBES.search(name)):
            return value
    return None


def _words(text):
    """deleteStudy.php -> delete, study, php; HTTPDelete -> http, delete. LogOut stays one word."""
    words = []
    for name in re.split(r"[_\-.:;\s]+", text):
        whole = name.lower() in WRITE_WORDS
        words += [name] if whole else JOINED.split(name)
    return [word.lower() for word in words if word]


def stop(why):
    # Not an exception: sqlmap catches those, retries and carries on in its other threads.
    sys.stderr.write(REFUSED.format(why=why))
    sys.stderr.flush()
    sys.stdout.flush()
    os._exit(2)
