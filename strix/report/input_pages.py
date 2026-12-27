# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Pages that take input and ended the scan with nothing on record.

The proxy knows which pages the agents fetched and which of those take input. An
agent may map such a page and nobody may be given it, or the agent given it may
be stopped, and neither shows in a ledger that holds only what somebody wrote.
This compares the two by route. Pure functions over what was handed in.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from strix.tools.coverage.discovery import is_discovery_entry


#: Where ``finish_scan`` keeps its last answer in the run record.
RUN_RECORD_KEY = "input_pages"
#: How many pages the report's prose names; ``coverage.json`` names every one.
_NAMED_IN_REPORT = 50

#: How many hosts one note names.
_HOSTS_NAMED = 20

_ITEM = "{id}"
_FORBIDDEN = "the signed rules of engagement forbid sending its form"


def _host(address: Any) -> str:
    """The host and port an address or a bare host names, without a default port; "" for a path."""
    text = str(address or "").strip().lower()
    netloc = urlsplit(text).netloc if "://" in text else text.split("/", 1)[0]
    return re.sub(r":(?:80|443)$", "", netloc.rsplit("@", 1)[-1])


def _path(url: str) -> str:
    return urlsplit(url).path.strip("/").lower()


def _route_pattern(path: str, hosts: set[str]) -> re.Pattern[str]:
    """Matches text that names ``path``, alone or in an address, whose host is then a group.

    ``{id}`` stands for any one segment. A longer path is another route, so
    ``/orders/new`` and ``/orders-old`` do not name ``/orders``.
    """
    route = "/".join(r"[^/\s?#]+" if s == _ITEM else re.escape(s) for s in path.split("/"))
    known = "|".join(re.escape(host) for host in sorted(hosts, key=len, reverse=True))
    start = rf"(?:https?://(?P<at>[^/\s]+)|(?<![\w.-])(?P<host>{known})|(?<![\w./%~-]))"
    end = r"/?(?![\w/%~{-]|\.\w)"
    return re.compile(
        f"{start}/{route}{end}" if path else f"{start}/(?![\\w/%~{{.-])", re.IGNORECASE
    )


def pages_without_result(
    pages: list[dict[str, Any]],
    entries: list[dict[str, Any]],
    reports: list[dict[str, Any]],
    candidates: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """The pages no coverage row, finding or queued candidate names, in the order given.

    A result that names one listed host says nothing of another one. A result that names none, or
    one the proxy did not list, counts only where a single listed host has the route.
    """
    named = [
        (str(entry["surface"]), "")
        for entry in entries
        if entry.get("surface") and not is_discovery_entry(entry)
    ]
    named += [
        (str(item[key]), _host(item.get("target")))
        for item in (*reports, *candidates)
        for key in ("endpoint", "title")
        if item.get(key)
    ]
    lowered = [text.lower() for text, _ in named]
    on: dict[str, set[str]] = {}
    for page in pages:
        on.setdefault(_path(page["url"]), set()).add(_host(page["url"]))
    hosts = set().union(*on.values())

    def settled(page: dict[str, Any]) -> bool:
        host, path = _host(page["url"]), _path(page["url"])
        alone = on[path] == {host}
        # A plain search first: thousands of pages against every text would take minutes otherwise.
        part = max(f"/{path}".split(_ITEM), key=len)
        hits = [index for index, text in enumerate(lowered) if part in text]
        pattern = _route_pattern(path, hosts) if hits else None
        for text, target in (named[index] for index in hits):
            for match in pattern.finditer(text) if pattern else ():
                at = _host(match["at"] or match["host"] or target)
                if at == host or (alone and at not in hosts):
                    return True
        return False

    return [page for page in pages if not settled(page)]


def describe_page(page: dict[str, Any]) -> str:
    return f"{page['method']} {page['url']}"


def with_reasons(pages: list[dict[str, Any]], reason: str) -> list[dict[str, Any]]:
    return [
        {
            "method": page["method"],
            "url": page["url"],
            "reason": _FORBIDDEN if page.get("excluded") else reason,
        }
        for page in pages
    ]


def list_note(fetched: dict[str, Any]) -> str:
    """What the reader has to know of the proxy's list itself, empty when it is whole.

    A script can draw a form that no page holds. A host whose pages run scripts and hold no form is
    therefore named, once, or an empty list would read as "nothing to test".
    """
    notes = []
    if fetched.get("partial"):
        notes.append("The list of pages that take input may be incomplete.")
    hosts = fetched.get("script_drawn") or []
    for requests, text in (
        (
            False,
            "runs scripts and served no form, and no request with input that it accepted was seen. "
            "Inputs that scripts draw cannot be listed, so untested ones are not named.",
        ),
        (
            True,
            "runs scripts and served no form. Requests with input that it accepted are in the "
            "list, forms that scripts draw are not.",
        ),
    ):
        origins = [host["origin"] for host in hosts if host["requests"] is requests]
        if origins:
            more = len(origins) - _HOSTS_NAMED
            named = ", ".join(origins[:_HOSTS_NAMED]) + (f" and {more} more" if more > 0 else "")
            notes.append(f"{named}: {text}")
    return "\n\n".join(notes)


def input_page_gaps(run_record: dict[str, Any]) -> list[dict[str, Any]]:
    """The coverage record's gaps for the pages ``finish_scan`` found without a result."""
    record = run_record.get(RUN_RECORD_KEY)
    if not isinstance(record, dict):
        return []
    gaps = [
        {
            "kind": "untested_input_page",
            "surface": describe_page(page),
            "detail": f"{describe_page(page)} takes input and was not tested: {page['reason']}.",
        }
        for page in record.get("untested") or []
    ]
    if note := record.get("note"):
        gaps.append({"kind": "input_pages_not_listed", "detail": note})
    return gaps


def input_page_limitations(record: dict[str, Any]) -> str:
    """The limitations block for the report the customer reads, empty when nothing is open."""
    untested = record.get("untested") or []
    lines: list[str] = []
    if untested:
        lines += [
            f"{len(untested)} page(s) that take input were found and not tested. The reason "
            "follows each one.",
            "",
            *(f"- `{describe_page(p)}` - {p['reason']}" for p in untested[:_NAMED_IN_REPORT]),
        ]
        if len(untested) > _NAMED_IN_REPORT:
            lines.append(
                f"- {len(untested) - _NAMED_IN_REPORT} more, listed in the coverage record"
            )
    if note := record.get("note"):
        lines += ["", note] if lines else [note]
    return "\n".join(["", "", "## Pages not tested", "", *lines]) if lines else ""
