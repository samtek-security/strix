"""Limit the installed sqlmap to requests and tests that cannot change a customer's rows.

- lib/request/connect.py: the one function that sends a request refuses all but GET and HEAD
- lib/request/redirecthandler.py: the same for the address a redirect leads to
- lib/controller/checks.py: no random number in place of the value, that can be another record.
  No probe for a firewall: it is an attack text with a comment, sent in an invented parameter.
  sqlmap still names a firewall it knows from the answers to its tests.
- sqlmap.py: only the options in allowed_options.py
- lib/core/common.py: a question sqlmap asks itself gets a no, unless allowed_options.py names it
- extra/boundarycheck: removed. It creates and drops tables in a database, and sqlmap never uses it.
- extra/esperanto: removed. It is a second injection scanner with a start of its own, which none of
  the limits reach. sqlmap loads it only for --esperanto, which is not allowed.
- thirdparty/identywaf/identYwaf.py: no start of its own, it sends attack texts. sqlmap uses only
  its patterns.
- the tests: boolean and error only, at risk 1, none with OR or a comment. A comment cuts off what
  follows in the statement, the WHERE included. The same for the text around a test, boundaries.xml.
  None that replaces the value: what it puts there can be somebody else's record.

Usage: limit.py SQLMAP_DIR, or limit.py --check SQLMAP_DIR to verify an image
"""
# ruff: noqa: INP001  (a standalone script the image build runs, not a package module)

import re
import shutil
import sys
import xml.etree.ElementTree as ET
from pathlib import Path


# How many tests each file keeps at least. Far fewer means sqlmap has changed its format.
KEPT = {"boolean_blind.xml": 15, "error_based.xml": 30}
BOUNDARIES = 15
EMPTIED = ("inline_query.xml", "stacked_queries.xml", "time_blind.xml", "union_query.xml")
# RLIKE compares the whole condition with the value: with 0 it matches every other row.
WIDE = re.compile(r"\bOR\b|--|#|/\*|SQL_COMMENT|%00|;|RLIKE", re.IGNORECASE)
# MySQL reads || as OR, and 'text'+(...) as 0, which equals every text that is not a number.
WIDE_AROUND = re.compile(WIDE.pattern + r"|\|\||[-+]\(", re.IGNORECASE)
ADDED = {"allowed_options.py": "allowed_options.py", "read_only.py": "lib/request/read_only.py"}
# file: (text that must be there exactly once, the same text with the limit in it)
SEND = (
    "                authVersion = authrefresh.apply(req)\n                headers = req.headers\n"
)
SOCKET = "            if webSocket:\n                ws = websocket.WebSocket()\n"
START = "    sys.dont_write_bytecode = True\n"
PARSED = "        args = cmdLineParser()\n"
GUESS = "    kb.matchRatio = None\n    dynResult = None\n    randInt = randomInt()\n"
PROBE = (
    "    if any((conf.string, conf.notString, conf.regexp, "
    "conf.dummy, conf.offline, conf.skipWaf)):\n"
)
REMOVED = ("extra/esperanto", "extra/boundarycheck")
ASK = "    if message and IS_TTY:\n"
OWN_START = 'if __name__ == "__main__":\n    try:\n        main()\n'
IMPORT = "from lib.request.read_only import require_read  # Added by Samtek\n"
REDIRECT = "    def _redirect_request(self, req, fp, code, msg, headers, newurl):\n"
PATCHES = {
    "lib/request/connect.py": (
        (
            SEND,
            SEND
            + " " * 16
            + IMPORT
            + " " * 16
            + "require_read(url, headers, (req.data, post), req.get_method(), method)\n",
        ),
        (
            SOCKET,
            SOCKET.split("\n")[0]
            + "\n"
            + " " * 16
            + IMPORT
            + " " * 16
            + 'require_read(url, (), (), "WebSocket")\n'
            + SOCKET.split("\n")[1]
            + "\n",
        ),
    ),
    "lib/request/redirecthandler.py": (
        (
            REDIRECT,
            "    def redirect_request(self, req, fp, code, msg, headers, newurl):\n"
            + " " * 8
            + IMPORT
            + "        require_read(newurl, (), ())\n"
            + "        return _urllib.request.HTTPRedirectHandler.redirect_request(\n"
            + "            self, req, fp, code, msg, headers, newurl\n"
            + "        )\n\n"
            + REDIRECT,
        ),
    ),
    "sqlmap.py": (
        (
            START,
            START
            + "    from allowed_options import ARGUMENTS, checked  # Added by Samtek\n"
            + '    if sys.argv[1:] != ["--version"]:\n'
            + "        checked_fields = checked(sys.argv[1:])\n"
            + "        sys.argv[1:] = ARGUMENTS\n",
        ),
        (PARSED, PARSED + "        vars(args).update(checked_fields)  # Added by Samtek\n"),
    ),
    "lib/core/common.py": (
        (
            ASK,
            "    from allowed_options import answered  # Added by Samtek\n"
            "    retVal = answered(message, boolean)\n" + ASK,
        ),
    ),
    "lib/controller/checks.py": (
        (GUESS, "    return None  # Added by Samtek: the check sends a random number\n" + GUESS),
        (PROBE, "    return None  # Added by Samtek: the check sends an attack text\n" + PROBE),
    ),
    "thirdparty/identywaf/identYwaf.py": (
        (
            OWN_START,
            OWN_START.replace(
                "main()", 'sys.exit("Refused: it sends attacks")  # Changed by Samtek'
            ),
        ),
    ),
}


def limit(root: Path) -> None:
    for name, target in ADDED.items():
        shutil.copyfile(Path(__file__).with_name(name), root / target)
        (root / target).chmod(0o644)
    for name, patches in PATCHES.items():
        text = (root / name).read_text()
        for before, after in patches:
            if after in text:
                sys.exit(f"limit-sqlmap: {name} is limited already")
            if text.count(before) != 1:
                sys.exit(f"limit-sqlmap: {name} has changed; find the place again")
            text = text.replace(before, after)
        (root / name).write_text(text)
    for name in (*KEPT, *EMPTIED):
        _drop(
            root / "data/xml/payloads" / name,
            "test",
            lambda test, name=name: name in EMPTIED or _wide_test(test),
        )
    for name in REMOVED:
        if not (root / name).is_dir():
            sys.exit(f"limit-sqlmap: {name} is not there; find the program again")
        shutil.rmtree(root / name)
    _drop(
        root / "data/xml/boundaries.xml", "boundary", lambda entry: WIDE_AROUND.search(_sent(entry))
    )


def problems(root: Path) -> list[str]:
    found = [f"{name} is still there" for name in REMOVED if (root / name).exists()]
    for name, target in ADDED.items():
        if (root / target).read_text() != Path(__file__).with_name(name).read_text():
            found.append(f"{target} differs")
    for name, patches in PATCHES.items():
        text = (root / name).read_text()
        found += [f"{name} is not limited" for _, after in patches if text.count(after) != 1]
    folder = root / "data/xml/payloads"
    if {path.name for path in folder.iterdir()} != {*KEPT, *EMPTIED}:
        found.append("the payload files have changed")
    for name in (*KEPT, *EMPTIED):
        tests = list(ET.parse(folder / name).getroot().iter("test"))  # noqa: S314
        if len(tests) < KEPT.get(name, 0) or (tests and name in EMPTIED):
            found.append(f"{name} has {len(tests)} tests")
        found += [f"{name}: {test.findtext('title')}" for test in tests if _wide_test(test)]
    entries = list(ET.parse(root / "data/xml/boundaries.xml").getroot().iter("boundary"))  # noqa: S314
    if len(entries) < BOUNDARIES:
        found.append(f"boundaries.xml has {len(entries)} entries")
    found += [f"boundary: {_sent(entry)}" for entry in entries if WIDE_AROUND.search(_sent(entry))]
    return found


def _wide_test(test: ET.Element) -> bool:
    risks = [(risk.text or "").strip() for risk in test.iter("risk")]
    comments = any((comment.text or "").strip() for comment in test.iter("comment"))
    replaces = (test.findtext("where") or "").strip() != "1"
    return risks != ["1"] or comments or replaces or bool(WIDE.search(_sent(test)))


def _sent(entry: ET.Element) -> str:
    return " ".join(part.text or "" for part in entry.iter() if part.tag != "title")


def _drop(path: Path, tag: str, unsafe) -> None:
    tree = ET.parse(path)  # noqa: S314
    root = tree.getroot()
    for entry in root.findall(tag):
        if unsafe(entry):
            root.remove(entry)
    root.insert(
        0, ET.Comment(f" Modified by Samtek: each {tag} that can change other rows removed. ")
    )
    tree.write(path, encoding="UTF-8", xml_declaration=True)


if __name__ == "__main__":
    directory = Path(sys.argv[-1])
    if sys.argv[1] != "--check":
        limit(directory)
    if left := problems(directory):
        sys.exit("limit-sqlmap: " + "; ".join(left))
