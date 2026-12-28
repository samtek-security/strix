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

#: What the run record keeps of the lists, for all proxies together. It travels with a resume.
_PAGES_KEPT = 4096
_ADDRESS_KEPT = 512
#: How many hosts one note names.
_HOSTS_NAMED = 20

_ITEM = "{id}"
_METHOD = r"(?-i:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)"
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
    ``/orders/new`` and ``/orders-old`` do not name ``/orders``. A lone slash is the start page
    only at the start of a text, after a method or in quotes: "Login / Search" names no page.
    """
    route = "/".join(r"[^/\s?#]+" if s == _ITEM else re.escape(s) for s in path.split("/"))
    known = "|".join(re.escape(host) for host in sorted(hosts, key=len, reverse=True))
    bare = r"(?<![\w./%~-])" if path else r"(?(methods)|(?:^\s*|[\"'`(]))"
    # "GET /orders" says nothing of POST on that address. A list such as "GET, POST" names each.
    more = rf"(?:\s*(?:[,/|&+]|and|or)\s*{_METHOD})*"
    methods = rf"(?:(?<!\w)(?P<methods>{_METHOD}{more})\s+)?"
    start = rf"{methods}(?:https?://(?P<at>[^/\s]+)|(?<![\w.-])(?P<host>{known})|{bare})"
    end = r"/?(?![\w/%~{-]|\.\w)"
    return re.compile(
        f"{start}/{route}{end}" if path else f"{start}/(?![\\w/%~{{.-])", re.IGNORECASE
    )


def only_about_access(result: dict[str, Any]) -> bool:  # noqa: ARG001 - the host's rule reads it
    """Whether a coverage row, finding or candidate only concerns who may reach a page.

    Such a result says nothing of what the page does with its input. The host of the scan replaces
    this with its own rule, the one its report uses; without one, no result is taken for that.
    """
    return False


def pages_without_result(
    listing: dict[str, Any],
    entries: list[dict[str, Any]],
    reports: list[dict[str, Any]],
    candidates: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """The listed pages no coverage row, finding or queued candidate settles, in the order given.

    A result settles a page when it names its route on its host. A bare route is enough only
    in a run whose signed scope is one host, seen under one address. A result that names a method
    is one for that method only, one that names none is for all. Otherwise the page stays,
    with ``unnamed`` set: "likely" when no other listed host has the route, "possible" when one has.
    A result that names another host says nothing of the page.
    """
    pages = listing["pages"]
    named = [
        (str(entry["surface"]), "", "")
        for entry in entries
        if entry.get("surface") and not is_discovery_entry(entry)
    ]
    named += [
        (str(item[key]), _host(item.get("target")), str(item.get("method") or "").upper())
        for item in (*reports, *candidates)
        for key in ("endpoint", "title")
        if item.get(key)
    ]
    lowered = [text.lower() for text, _, _ in named]
    on: dict[str, set[str]] = {}
    for page in pages:
        on.setdefault(_path(page["url"]), set()).add(_host(page["url"]))
    hosts = set().union(*on.values())
    seen = hosts | {_host(host["origin"]) for host in listing.get("script_drawn") or ()}
    one_host = listing.get("one_host") is True and len(seen) == 1

    def left(page: dict[str, Any]) -> dict[str, Any] | None:
        host, path = _host(page["url"]), _path(page["url"])
        # A plain search first: thousands of pages against every text would take minutes otherwise.
        part = max(f"/{path}".split(_ITEM), key=len)
        hits = [index for index, text in enumerate(lowered) if part in text]
        pattern = _route_pattern(path, hosts) if hits else None
        unnamed = False
        for text, target, method in (named[index] for index in hits):
            for match in pattern.finditer(text) if pattern else ():
                said = re.findall(r"[A-Z]+", match["methods"] or method)
                if said and page["method"] not in said:
                    continue
                at = _host(match["at"] or match["host"] or (target if target in seen else ""))
                if at == host or (not at and one_host):
                    return None
                unnamed |= not at
        if not unnamed:
            return page
        return {**page, "unnamed": "likely" if on[path] == {host} else "possible"}

    return [found for page in pages if (found := left(page)) is not None]


def describe_page(page: dict[str, Any]) -> str:
    return f"{page['method']} {page['url']}"


def with_reasons(pages: list[dict[str, Any]], code: str, reason: str) -> list[dict[str, Any]]:
    """The record's rows for open pages; ``code`` and ``reason`` say why one has no result."""

    def why(page: dict[str, Any]) -> tuple[str, str]:
        if page.get("excluded"):
            return "forbidden", _FORBIDDEN
        if page.get("unnamed"):
            likely = page["unnamed"] == "likely"
            only = "; no other listed host has this route" if likely else ""
            return "host_not_named", f"a result exists that does not name this host{only}"
        return code, reason

    return [
        {"method": page["method"], "url": page["url"], "code": found[0], "reason": found[1]}
        for page in pages
        for found in [why(page)]
    ]


def merge_lists(
    saved: dict[str, dict[str, Any]], fetched: dict[str, Any], *, resumed: bool
) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    """Every proxy's last list, and one list of them all.

    A resumed run may have a new proxy, which knows nothing of what its predecessor saw. Without
    the predecessor's last list the merged one cannot be whole. One that the same proxy sent before
    the resume shows that this one was there all along; a proxy without a name never shows it.
    """
    proxy = str(fetched.get("gateway") or "")
    unknown = saved[proxy]["partial"] if proxy and proxy in saved else resumed
    kept = [page for page in fetched["pages"] if len(page["url"]) <= _ADDRESS_KEPT][:_PAGES_KEPT]
    cut = len(kept) < len(fetched["pages"])
    lists = {
        proxy: {
            "pages": kept,
            "partial": bool(fetched.get("partial")) or unknown or cut,
            "script_drawn": fetched.get("script_drawn") or [],
        },
    }
    room = _PAGES_KEPT - len(kept)
    for name, one in saved.items():
        if name != proxy:
            fits = one["pages"][:room]
            room -= len(fits)
            shortened = len(fits) < len(one["pages"])
            lists[name] = {**one, "pages": fits, "partial": one["partial"] or shortened}
    pages: dict[tuple[str, str], dict[str, Any]] = {}
    drawn: dict[str, dict[str, Any]] = {}
    for one in reversed(lists.values()):  # the newest answer about a page counts
        pages.update({(page["method"], page["url"]): page for page in one["pages"]})
        for host in one["script_drawn"]:
            asked = drawn.get(host["origin"], host)["requests"] or host["requests"]
            drawn[host["origin"]] = {**host, "requests": asked}
    formed = {_host(page["url"]) for page in pages.values() if page.get("input") == "form"}
    return lists, {
        "pages": sorted(pages.values(), key=lambda page: page.get("input") != "form"),
        "partial": any(one["partial"] for one in lists.values()),
        "script_drawn": [host for host in drawn.values() if _host(host["origin"]) not in formed],
        "one_host": fetched.get("one_host") is True,
    }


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
            "detail": f"{describe_page(page)} takes input and has no result: {page['reason']}.",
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
            f"{len(untested)} page(s) that take input were found and have no result of their own. "
            "The reason follows each one.",
            "",
            *(f"- `{describe_page(p)}` - {p['reason']}" for p in untested[:_NAMED_IN_REPORT]),
        ]
        if len(untested) > _NAMED_IN_REPORT:
            lines.append(
                f"- {len(untested) - _NAMED_IN_REPORT} more, listed in the coverage record"
            )
    if note := record.get("note"):
        lines += ["", note] if lines else [note]
    return "\n".join(["", "", "## Pages without a result", "", *lines]) if lines else ""
