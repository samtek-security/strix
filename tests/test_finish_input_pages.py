"""A page that takes input ends the scan with a result, a reason, or a line in the report."""

from __future__ import annotations

import json
import time
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext

from strix.core.agents import AgentCoordinator
from strix.core.pacing import ELAPSED_BUDGET_KEY
from strix.report import input_pages
from strix.report.input_pages import list_note, merge_lists, pages_without_result
from strix.report.state import ReportState, set_global_report_state
from strix.tools.coverage.tools import _record_impl, hydrate_coverage_from_disk
from strix.tools.exploitation import tool as exploitation
from strix.tools.finish.tool import finish_scan


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


BASE = "https://app.example"
_ARGS = json.dumps(
    {
        "executive_summary": "Summary.",
        "methodology": "Method.",
        "technical_analysis": "Analysis.",
        "recommendations": "Fix.",
    }
)


def _page(path: str, *, excluded: bool = False) -> dict[str, Any]:
    return {"method": "GET", "url": BASE + path, "input": "form", "excluded": excluded}


def _left(
    pages: list[dict[str, Any]],
    entries: list[dict[str, Any]],
    reports: list[dict[str, Any]],
    candidates: list[dict[str, Any]],
    **listing: Any,
) -> list[dict[str, Any]]:
    listing = {"one_host": True, **listing, "pages": pages}
    return pages_without_result(listing, entries, reports, candidates)


class _Proxy:
    def __init__(self, *paths: str, partial: bool = False) -> None:
        self.answer: Any = {
            "gateway": "one",
            "one_host": True,
            "pages": [_page(path) for path in paths],
            "partial": partial,
        }

    async def input_pages(self) -> dict[str, Any]:
        if isinstance(self.answer, Exception):
            raise self.answer
        found: dict[str, Any] = self.answer
        return found


@pytest.fixture
def state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[ReportState]:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("STRIX_TELEMETRY", "0")
    hydrate_coverage_from_disk(tmp_path)
    exploitation.hydrate_queue_from_disk(tmp_path)
    report_state = ReportState("finish-input-pages")
    set_global_report_state(report_state)
    monkeypatch.setattr(report_state, "get_total_llm_cost", lambda: 4.0)
    yield report_state
    set_global_report_state(None)


async def _finish(
    proxy: Any, *, cap: float | None = 40.0, elapsed_s: float | None = 600.0, resumed: bool = False
) -> dict[str, Any]:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.attach_runtime("root", resumable=False)
    coordinator.set_budget_limit_reader(lambda: cap)
    context: dict[str, Any] = {
        "coordinator": coordinator,
        "agent_id": "root",
        "parent_id": None,
        "caido_client": proxy,
        "resumed": resumed,
    }
    if elapsed_s is not None:
        context[ELAPSED_BUDGET_KEY] = {"started_at": time.time() - elapsed_s, "seconds": 14400.0}
    ctx = ToolContext(
        context=context, tool_name="finish_scan", tool_call_id="call-1", tool_arguments=_ARGS
    )
    result: dict[str, Any] = json.loads(await finish_scan.on_invoke_tool(ctx, _ARGS))
    return result


def _record(surface: str, outcome: str = "ruled_out") -> None:
    _record_impl(
        surface=surface,
        risk_area="sqli: input handling",
        outcome=outcome,
        evidence="Each parameter was sent three malformed values and answered alike.",
        agent_id="child",
        agent_name="Specialist",
    )


def _gaps(state: ReportState) -> list[dict[str, Any]]:
    document = json.loads((state.get_run_dir() / "coverage.json").read_text())
    return [gap for gap in document["gaps"] if gap["kind"] == "untested_input_page"]


async def test_the_scan_is_held_twice_and_then_reports_what_is_open(state: ReportState) -> None:
    proxy = _Proxy("/contact", "/orders")
    _record("GET /orders (quantity)")

    for _ in range(2):
        held = await _finish(proxy)
        assert held["scan_completed"] is False
        assert held["untested_pages"] == [f"GET {BASE}/contact"]
        assert held["untested_pages_not_shown"] == 0
        assert state.scan_results is None
        assert [gap["surface"] for gap in _gaps(state)] == [f"GET {BASE}/contact"]

    done = await _finish(proxy)
    assert done["scan_completed"] is True, done
    assert done["untested_input_pages"] == 1
    assert state.scan_results is not None
    methodology = state.scan_results["methodology"]
    assert methodology.startswith("Method.\n\n## Pages without a result\n\n1 page(s)")
    assert f"`GET {BASE}/contact` - no result and no reason was recorded" in methodology
    assert "held 2 time(s)" in _gaps(state)[0]["detail"]


@pytest.mark.usefixtures("state")
async def test_the_holds_of_a_run_survive_its_resume() -> None:
    proxy = _Proxy("/contact")
    for _ in range(2):
        assert (await _finish(proxy))["scan_completed"] is False
    resumed = ReportState("finish-input-pages")
    resumed.hydrate_from_run_dir()
    set_global_report_state(resumed)
    assert (await _finish(proxy, cap=None))["scan_completed"] is True
    assert resumed.run_record["input_pages"]["holds"] == 2


async def test_a_reason_on_the_page_settles_it(state: ReportState) -> None:
    _record("/contact", "needs_follow_up")
    done = await _finish(_Proxy("/contact"))
    assert done["scan_completed"] is True, done
    assert "untested_input_pages" not in done
    assert state.scan_results is not None
    assert state.scan_results["methodology"] == "Method."
    assert _gaps(state) == []


async def test_a_page_the_rules_forbid_never_holds_the_scan(state: ReportState) -> None:
    proxy = _Proxy()
    proxy.answer["pages"] = [_page("/account/delete", excluded=True)]
    done = await _finish(proxy)
    assert done["scan_completed"] is True, done
    assert "signed rules of engagement forbid" in _gaps(state)[0]["detail"]


async def test_one_bare_result_for_two_hosts_holds_the_scan_for_the_address(
    state: ReportState,
) -> None:
    proxy = _Proxy("/login")
    proxy.answer["pages"].append({**_page("/login"), "url": "https://admin.example/login"})
    _record("GET /login")
    held = await _finish(proxy)
    assert held["untested_pages"] == [f"GET {BASE}/login", "GET https://admin.example/login"]
    assert "record the result again with the full address" in held["error"]
    _record(f"{BASE}/login")
    held = await _finish(proxy)
    assert held["untested_pages"] == ["GET https://admin.example/login"]
    done = await _finish(proxy)
    assert done["scan_completed"] is True, "the two holds are for every reason together"
    (page,) = state.run_record["input_pages"]["untested"]
    assert (page["url"], page["code"]) == ("https://admin.example/login", "host_not_named")


async def test_a_forbidden_page_keeps_its_reason_beside_a_bare_result(state: ReportState) -> None:
    proxy = _Proxy()
    proxy.answer |= {"one_host": False, "pages": [_page("/account/delete", excluded=True)]}
    _record("POST /account/delete")
    assert (await _finish(proxy))["scan_completed"] is True
    assert state.run_record["input_pages"]["untested"][0]["code"] == "forbidden"


async def test_a_result_without_its_host_is_said_and_never_holds(state: ReportState) -> None:
    proxy = _Proxy("/orders")
    proxy.answer["pages"].append({**_page("/admin"), "url": "https://admin.example/admin"})
    _record("GET /orders")
    held = await _finish(proxy)
    assert held["untested_pages"] == ["GET https://admin.example/admin"]
    _record("https://admin.example/admin")
    done = await _finish(proxy)
    assert done["scan_completed"] is True, done
    (page,) = state.run_record["input_pages"]["untested"]
    assert (page["url"], page["code"]) == (f"{BASE}/orders", "host_not_named")
    assert page["reason"].endswith("does not name this host; no other listed host has this route")


@pytest.mark.parametrize(
    ("resumed", "lists", "partial"),
    [
        (False, {}, False),
        (True, {}, True),
        (True, {"old": False}, True),
        (True, {"old": False, "new": False}, False),
        (False, {"new": True}, True),
    ],
)
def test_a_new_proxy_after_a_resume_makes_the_list_partial(
    lists: dict[str, bool], *, resumed: bool, partial: bool
) -> None:
    saved = {
        name: {"pages": [_page(f"/{name}")], "partial": known, "script_drawn": []}
        for name, known in lists.items()
    }
    fetched = {"gateway": "new", "pages": [_page("/now")], "partial": False}
    for one in saved.values():
        one["pages"][0]["input"] = "parameters"
    kept, merged = merge_lists(saved, fetched, resumed=resumed)
    assert merged["partial"] is partial
    paths = [page["url"].removeprefix(BASE) for page in merged["pages"]]
    assert paths == (["/now", "/old"] if "old" in lists else ["/now"]), "forms come first"
    assert merge_lists(kept, fetched, resumed=resumed)[1] == merged


def test_a_proxy_without_a_name_never_makes_a_resumed_list_whole() -> None:
    nameless = {"pages": [_page("/a")], "partial": False}
    kept, merged = merge_lists({}, nameless, resumed=False)
    assert merged["partial"] is False
    assert merge_lists(kept, nameless, resumed=True)[1]["partial"] is True


def test_what_the_run_keeps_of_the_lists_is_bounded() -> None:
    def listing(name: str, count: int) -> dict[str, Any]:
        pages = [_page(f"/{name}/{n}") for n in range(count)]
        return {"gateway": name, "pages": pages, "partial": False}

    kept, merged = merge_lists({}, listing("first", 3000), resumed=False)
    assert (len(merged["pages"]), merged["partial"]) == (3000, False)
    kept, merged = merge_lists(kept, listing("second", 3000), resumed=False)
    assert (len(merged["pages"]), merged["partial"]) == (4096, True)
    assert len(kept["second"]["pages"]) == 3000, "the newest list is cut last"
    kept, merged = merge_lists(kept, listing("whole", 5000), resumed=False)
    assert (len(merged["pages"]), merged["partial"]) == (4096, True)
    assert {len(one["pages"]) for one in kept.values()} == {4096, 0}
    long = {"gateway": "third", "pages": [_page("/" + "a" * 600)], "partial": False}
    assert merge_lists({}, long, resumed=False)[1] == {
        "pages": [],
        "partial": True,
        "script_drawn": [],
        "one_host": False,
    }


def test_the_newest_answer_about_a_page_counts() -> None:
    first = {"gateway": "first", "pages": [_page("/a", excluded=True)], "partial": False}
    kept = merge_lists({}, first, resumed=False)[0]
    later = {"gateway": "second", "pages": [_page("/a")], "partial": False}
    assert merge_lists(kept, later, resumed=False)[1]["pages"] == [_page("/a")]


def test_a_host_drawn_by_scripts_is_one_across_proxies() -> None:
    def drawn(*, requests: bool) -> dict[str, Any]:
        return {
            "pages": [],
            "partial": False,
            "script_drawn": [{"origin": BASE, "requests": requests}],
        }

    fetched = {"gateway": "new", **drawn(requests=False)}
    merged = merge_lists({"old": drawn(requests=True)}, fetched, resumed=False)[1]
    assert merged["script_drawn"] == [{"origin": BASE, "requests": True}]
    later = {"gateway": "new", "pages": [_page("/contact")], "partial": False}
    assert merge_lists({"old": drawn(requests=True)}, later, resumed=False)[1]["script_drawn"] == []


async def test_what_an_earlier_attempt_saw_stays_open_after_a_resume(state: ReportState) -> None:
    proxy = _Proxy("/contact")
    proxy.answer["gateway"] = "first"
    assert (await _finish(proxy))["scan_completed"] is False
    later = _Proxy()
    later.answer["gateway"] = "second"
    done = await _finish(later, cap=None, resumed=True)
    assert done["untested_input_pages"] == 1
    assert state.scan_results is not None
    assert f"GET {BASE}/contact" in state.scan_results["methodology"]
    assert state.scan_results["methodology"].endswith("may be incomplete.")


@pytest.mark.parametrize(
    ("cap", "elapsed_s", "reason"),
    [
        (None, 600.0, "no result and no reason was recorded."),
        (40.0, None, "no result and no reason was recorded."),
        (None, None, "no result and no reason was recorded."),
        (4.2, 600.0, "the scan had used 95% of the spend cap."),
        (40.0, 14000.0, "the scan had used 97% of the elapsed budget."),
    ],
)
async def test_without_measured_room_the_scan_only_reports(
    state: ReportState, cap: float | None, elapsed_s: float | None, reason: str
) -> None:
    done = await _finish(_Proxy("/contact"), cap=cap, elapsed_s=elapsed_s)
    assert done["scan_completed"] is True, done
    assert _gaps(state)[0]["detail"].endswith(reason)
    code = "limit_reached" if "had used" in reason else "no_result"
    assert state.run_record["input_pages"]["untested"][0]["code"] == code


async def test_a_long_list_is_cut_where_the_agent_and_the_reader_see_it(state: ReportState) -> None:
    proxy = _Proxy(*(f"/form-{n}" for n in range(60)), partial=True)
    held = await _finish(proxy)
    assert len(held["untested_pages"]) == 20
    assert held["untested_pages_not_shown"] == 40
    await _finish(proxy)
    assert (await _finish(proxy))["untested_input_pages"] == 60
    assert state.scan_results is not None
    methodology = state.scan_results["methodology"]
    assert "60 page(s)" in methodology
    assert "- 10 more, listed in the coverage record" in methodology
    assert methodology.count("- `GET ") == 50
    assert methodology.endswith("may be incomplete.")
    assert len(_gaps(state)) == 60


@pytest.mark.parametrize(
    ("requests", "told"),
    [
        (False, "no request with input that it accepted was seen"),
        (True, "forms that scripts draw are not"),
    ],
)
async def test_an_application_drawn_by_scripts_is_named_and_never_holds(
    state: ReportState, *, requests: bool, told: str
) -> None:
    proxy = _Proxy()
    proxy.answer["script_drawn"] = [{"origin": BASE, "requests": requests}]
    done = await _finish(proxy)
    assert done["scan_completed"] is True, done
    assert "untested_input_pages" not in done
    assert state.scan_results is not None
    methodology = state.scan_results["methodology"]
    assert methodology.count(BASE) == 1
    assert told in methodology
    gaps = json.loads((state.get_run_dir() / "coverage.json").read_text())["gaps"]
    assert [gap["kind"] for gap in gaps] == ["input_pages_not_listed"]


def test_many_hosts_drawn_by_scripts_are_one_note_each_kind() -> None:
    hosts = [{"origin": f"https://h{n}.example", "requests": n >= 25} for n in range(27)]
    first, second = list_note({"pages": [], "script_drawn": hosts}).split("\n\n")
    assert "h19.example and 5 more: runs scripts" in first
    assert "h20.example" not in first
    assert second.startswith("https://h25.example, https://h26.example: runs scripts")


async def test_a_proxy_that_cannot_answer_is_no_empty_list(state: ReportState) -> None:
    proxy = _Proxy()
    proxy.answer = RuntimeError("no answer")
    done = await _finish(proxy)
    assert done["scan_completed"] is True, done
    assert state.scan_results is not None
    assert "could not be listed" in state.scan_results["methodology"]
    gaps = json.loads((state.get_run_dir() / "coverage.json").read_text())["gaps"]
    assert [gap["kind"] for gap in gaps] == ["input_pages_not_listed"]


@pytest.mark.parametrize("proxy", [None, object()])
async def test_a_proxy_without_the_list_changes_nothing(state: ReportState, proxy: Any) -> None:
    done = await _finish(proxy)
    assert done["scan_completed"] is True, done
    assert "input_pages" not in state.run_record
    assert state.scan_results is not None
    assert state.scan_results["methodology"] == "Method."


async def test_a_finding_or_a_judged_candidate_settles_a_page(
    state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        state,
        "get_existing_vulnerabilities",
        lambda: [{"title": "Weakness", "endpoint": "/orders?id=", "severity": "high"}],
    )
    monkeypatch.setitem(
        exploitation._queue,
        "q-0001",
        {"title": "Echo in /search", "endpoint": None, "status": "false_positive"},
    )
    held = await _finish(_Proxy("/orders", "/search", "/contact"))
    assert held["untested_pages"] == [f"GET {BASE}/contact"]


@pytest.mark.parametrize(
    ("path", "surface", "named"),
    [
        ("/orders", "GET /orders", True),
        ("/orders", "/orders/ (all fields)", True),
        ("/orders", "`/Orders?id=1`.", True),
        ("/orders", "https://other.example:8443/orders", False),
        ("/orders", "app.example/orders", True),
        ("/orders", "path:/orders, body", True),
        ("/orders", "See /orders.", True),
        ("/orders", "/orders/new", False),
        ("/orders", "/orders-old", False),
        ("/orders", "/orders.json", False),
        ("/orders", "/api/orders", False),
        ("/orders", "api/orders", False),
        ("/orders", "the orders page", False),
        ("/item/{id}/rate", "GET /item/7/rate", True),
        ("/item/{id}/rate", "GET /item/{id}/rate", True),
        ("/item/{id}/rate", "GET /item/rate", False),
        ("/a.b", "/axb", False),
        ("/", "GET / (search box)", True),
        ("/", "https://app.example/", True),
        ("/", "GET /orders", False),
        ("/", "Login / Search", False),
        ("/", "XSS / CSRF on /profile", False),
        ("/", "create / edit / delete / view users", False),
        ("/", "Post / comment form", False),
        ("/", "GET / as anonymous", True),
        ("/", "/", True),
        ("/", "the start page (/)", True),
        ("/", "`/` as anonymous", True),
        ("/", "https://app.example/orders", False),
    ],
)
def test_a_text_names_a_page_by_its_whole_route(path: str, surface: str, *, named: bool) -> None:
    left = _left([_page(path)], [{"surface": surface}], [], [])
    assert (left == []) is named


_TWO = [_page("/login"), {**_page("/login"), "url": "https://admin.example:8443/login"}]


@pytest.mark.parametrize(
    ("surface", "report", "left"),
    [
        ("https://app.example/login", {}, ["admin"]),
        ("https://APP.example:443/login?next=/", {}, ["admin"]),
        ("GET admin.example:8443/login", {}, ["app"]),
        ("", {"endpoint": "/login", "target": "https://admin.example:8443"}, ["app"]),
        ("", {"title": "Weak /login", "target": "admin.example:8443"}, ["app"]),
        (
            "",
            {"endpoint": "https://app.example/login", "target": "https://admin.example:8443"},
            ["admin"],
        ),
        ("https://app.example/login and https://admin.example:8443/login", {}, []),
        ("GET /login", {}, ["app", "admin"]),
        ("", {"endpoint": "/login", "target": "/workspace/source"}, ["app", "admin"]),
        ("https://unlisted.example/login", {}, ["app", "admin"]),
        ("https://myapp.example/login", {}, ["app", "admin"]),
        ("myapp.example/login", {}, ["app", "admin"]),
    ],
)
def test_a_result_for_one_host_is_none_for_another(
    surface: str, report: dict[str, Any], left: list[str]
) -> None:
    entries = [{"surface": surface}] if surface else []
    found = _left(_TWO, entries, [report] if report else [], [])
    assert [page["url"].split("//")[1].split(".")[0] for page in found] == left
    bare = surface == "GET /login" or report.get("target") == "/workspace/source"
    assert {page.get("unnamed") for page in found} <= {"possible" if bare else None}


@pytest.mark.parametrize("one_host", [True, False])
def test_a_result_for_a_host_off_the_list_leaves_the_page_open(*, one_host: bool) -> None:
    pages = [_page("/orders")]
    other = [{"surface": "POST https://other.example/orders"}]
    assert _left(pages, other, [], [], one_host=one_host) == pages, "without a word on a result"


def test_one_host_is_one_in_the_signed_scope_and_not_one_on_the_list() -> None:
    pages, bare = [_page("/orders")], [{"surface": "GET /orders"}]
    likely = [{**pages[0], "unnamed": "likely"}]
    assert _left(pages, bare, [], []) == []
    assert _left(pages, bare, [], [], one_host=False) == likely
    other = [{"origin": "https://app.example:8443", "requests": False}]
    assert _left(pages, bare, [], [], script_drawn=other) == likely
    assert pages_without_result({"pages": pages}, bare, [], []) == likely


def test_a_target_that_is_no_listed_host_says_nothing_of_the_host() -> None:
    report = {"endpoint": "/orders", "target": "web_application"}
    assert _left([_page("/orders")], [], [report], []) == []


def test_a_bare_path_among_several_hosts_leaves_the_host_open() -> None:
    pages = [*_TWO, _page("/orders")]
    left = _left(pages, [{"surface": "GET /orders"}], [], [])
    assert left == [*_TWO, {**_page("/orders"), "unnamed": "likely"}]
    other = [{"surface": "https://admin.example:8443/orders"}]
    assert _left(pages, other, [], []) == pages


@pytest.mark.parametrize(
    ("surface", "report", "left"),
    [
        ("GET /orders", {}, ["POST"]),
        ("POST https://app.example/orders (quantity)", {}, ["GET"]),
        ("/orders (quantity)", {}, []),
        ("GET, POST /orders", {}, []),
        ("GET/POST /orders", {}, []),
        ("GET and POST /orders", {}, []),
        ("GET /other and POST /orders", {}, ["GET"]),
        ("PUT /orders", {}, ["GET", "POST"]),
        ("the get /orders page", {}, []),
        ("", {"endpoint": "/orders", "method": "POST"}, ["GET"]),
        ("", {"endpoint": "/orders", "method": "post"}, ["GET"]),
        ("", {"endpoint": "GET /orders", "method": "POST"}, ["POST"]),
        ("", {"endpoint": "/orders", "method": None}, []),
    ],
)
def test_a_result_for_one_method_is_none_for_another(
    surface: str, report: dict[str, Any], left: list[str]
) -> None:
    pages = [_page("/orders"), {**_page("/orders"), "method": "POST"}]
    entries = [{"surface": surface}] if surface else []
    found = _left(pages, entries, [report] if report else [], [])
    assert [page["method"] for page in found] == left


@pytest.mark.parametrize(
    ("surface", "left"),
    [
        ("GET /", ["POST"]),
        ("POST / (sign-in form)", ["GET"]),
        ("the start page (/)", []),
        ("/", []),
        ("LOGIN / SEARCH", ["GET", "POST"]),
        ("GET https://app.example/", ["POST"]),
    ],
)
def test_the_start_page_has_a_page_for_each_method(surface: str, left: list[str]) -> None:
    pages = [_page("/"), {**_page("/"), "method": "POST"}]
    found = _left(pages, [{"surface": surface}], [], [])
    assert [page["method"] for page in found] == left


def test_route_discovery_is_no_test_of_a_page() -> None:
    entry = {
        "surface": "route-space discovery: https://app.example/",
        "risk_area": "discovery completeness",
    }
    assert len(_left([_page("/")], [entry], [], [])) == 1


# The host that runs the scan says which results only concern who may reach a page.
def _access_rule(result: dict[str, Any]) -> bool:
    return str(result.get("risk_area") or "").startswith("access") or result.get("class_key") == "a"


@pytest.fixture
def access_rule(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(input_pages, "only_about_access", _access_rule)


def _row(surface: str, risk_area: str, outcome: str = "ruled_out") -> None:
    _record_impl(
        surface=surface,
        risk_area=risk_area,
        outcome=outcome,
        evidence="Said why.",
        agent_id="child",
        agent_name="Specialist",
    )


@pytest.mark.parametrize("source", ["row", "finding", "candidate"])
@pytest.mark.usefixtures("access_rule")
async def test_a_result_about_access_alone_does_not_settle_a_page(
    state: ReportState, monkeypatch: pytest.MonkeyPatch, source: str
) -> None:
    if source == "row":
        _row("GET /orders", "access: who may open it")
    elif source == "finding":
        monkeypatch.setattr(
            state,
            "get_existing_vulnerabilities",
            lambda: [{"title": "W", "endpoint": "/orders", "class_key": "a", "severity": "low"}],
        )
    else:
        monkeypatch.setitem(
            exploitation._queue,
            "q-0001",
            {"title": "W", "endpoint": "/orders", "class_key": "a", "status": "false_positive"},
        )
    for _ in range(2):
        held = await _finish(_Proxy("/orders", "/contact"))
        assert held["untested_pages"] == [
            f"GET {BASE}/orders (only the access was checked)",
            f"GET {BASE}/contact",
        ]
        assert (
            "On 1 of them only the access was checked: an input test is missing." in held["error"]
        )
    done = await _finish(_Proxy("/orders", "/contact"))
    assert done["scan_completed"] is True and done["untested_input_pages"] == 2


@pytest.mark.usefixtures("access_rule")
@pytest.mark.usefixtures("state")
async def test_an_unknown_or_mixed_result_still_settles_a_page() -> None:
    _row("GET /orders", "access: who may open it")
    _row("GET /orders", "quantity field")
    # A page with nothing to test is settled by saying so.
    _row("GET /about", "input", "not_applicable")
    done = await _finish(_Proxy("/orders", "/about"))
    assert done["scan_completed"] is True, done


@pytest.mark.usefixtures("state")
async def test_without_a_rule_every_result_settles_a_page() -> None:
    _row("GET /orders", "access: who may open it")
    done = await _finish(_Proxy("/orders"))
    assert done["scan_completed"] is True, done


def test_a_queued_candidate_carries_its_class_which_the_comparison_ignores(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(
        exploitation._queue,
        "q-0001",
        {"title": "W", "endpoint": "/orders", "class_key": "a", "cwe": "CWE-1", "poc": "x"},
    )
    carried = [c for c in exploitation.queued_candidates([]) if c["title"] == "W"]
    assert carried == [
        {"title": "W", "endpoint": "/orders", "class_key": "a", "cwe": "CWE-1", "status": None}
    ]
    bare = [{"title": "W", "endpoint": "/orders"}]
    pages = [_page("/orders"), _page("/contact")]
    assert _left(pages, [], [], carried) == _left(pages, [], [], bare)


def _candidate(monkeypatch: pytest.MonkeyPatch, **fields: Any) -> None:
    item = {"id": "q-0001", "title": "W", "endpoint": "/orders", "status": "lead", **fields}
    monkeypatch.setitem(exploitation._queue, "q-0001", item)


@pytest.mark.usefixtures("access_rule")
@pytest.mark.parametrize(
    ("candidate", "report"),
    [
        ({"report_id": "vuln-0001"}, {"id": "vuln-0001", "class_key": "a"}),
        # A crash between the report and the queue: only the finding names the candidate.
        ({"status": "queued"}, {"id": "vuln-0001", "class_key": "a", "queue_item_id": "q-0001"}),
    ],
)
async def test_a_filed_candidate_does_not_count_beside_its_finding(
    state: ReportState,
    monkeypatch: pytest.MonkeyPatch,
    candidate: dict[str, Any],
    report: dict[str, Any],
) -> None:
    state.vulnerability_reports.append(
        {
            "title": "W",
            "endpoint": "/orders",
            "severity": "medium",
            "timestamp": "2026-12-28",
            **report,
        }
    )
    state.publish_report_changes()
    _candidate(monkeypatch, **candidate)
    held = await _finish(_Proxy("/orders"))
    assert held["untested_pages"] == [f"GET {BASE}/orders (only the access was checked)"], held
    state.vulnerability_reports[-1]["class_key"] = "b"
    state.publish_report_changes()
    done = await _finish(_Proxy("/orders"))
    assert done["scan_completed"] is True, done


@pytest.mark.parametrize(
    ("findings", "report_id"),
    [
        ([], "vuln-0001"),  # A link to a finding that is not in the list drops nothing.
        ([{"cwe": "CWE-1"}], None),
        ([{"id": ["a"]}], ["a"]),
        ([{"id": "v", "update_history": "x"}, "not a finding"], {}),
    ],
)
@pytest.mark.usefixtures("state")
def test_a_candidate_stays_unless_its_finding_is_in_the_list(
    monkeypatch: pytest.MonkeyPatch, findings: list[Any], report_id: Any
) -> None:
    _candidate(monkeypatch, report_id=report_id)
    assert [c["title"] for c in exploitation.queued_candidates(findings)] == ["W"]


@pytest.mark.parametrize(
    ("entry", "left"),
    [
        ({"kind": "proof_merge", "merged_from_queue_item": "q-0001"}, []),
        ({"kind": "proof_merge", "previous_queue_item_id": "q-0001"}, []),
        ({"kind": "proof_merge", "merged_from_queue_item": "q-0002"}, ["W"]),
        ({"kind": "revision", "merged_from_queue_item": "q-0001"}, ["W"]),
    ],
)
@pytest.mark.usefixtures("state")
def test_a_finding_names_a_candidate_it_merged(
    monkeypatch: pytest.MonkeyPatch, entry: dict[str, Any], left: list[str]
) -> None:
    _candidate(monkeypatch, status="queued")
    findings = [{"id": "vuln-0001", "update_history": [entry]}]
    assert [c["title"] for c in exploitation.queued_candidates(findings)] == left


@pytest.mark.usefixtures("state")
async def test_a_rule_that_fails_on_one_result_still_reads_the_others(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def breaks_on_orders(result: dict[str, Any]) -> bool:
        if "orders" in str(result.get("surface")):
            raise TypeError(result)
        return _access_rule(result)

    monkeypatch.setattr(input_pages, "only_about_access", breaks_on_orders)
    _row("GET /orders", "access: who may open it")
    _row("GET /contact", "access: who may open it")
    held = await _finish(_Proxy("/orders", "/contact"))
    assert held["untested_pages"] == [f"GET {BASE}/contact (only the access was checked)"], held


@pytest.mark.usefixtures("access_rule")
async def test_the_record_for_the_report_says_that_only_the_access_was_checked(
    state: ReportState,
) -> None:
    _row("GET /orders", "access: who may open it")
    proxy = _Proxy("/orders", "/contact")

    def reasons() -> dict[str, str]:
        rows = state.run_record[input_pages.RUN_RECORD_KEY]["untested"]
        return {row["url"].removeprefix(BASE): row["reason"] for row in rows}

    held = await _finish(proxy)
    assert reasons()["/orders"] == "only the access was checked, no input test", held
    assert reasons()["/contact"].startswith("no result and no reason was recorded")
    await _finish(proxy)
    done = await _finish(proxy)
    assert done["scan_completed"] is True, done
    assert reasons()["/orders"] == "only the access was checked, no input test"
    assert "naming their address" not in held["error"]
    assert "no coverage entry, finding or tried candidate about their input" in held["error"]


@pytest.mark.usefixtures("state")
def test_a_candidate_queued_while_the_others_are_read_does_not_break_the_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _candidate(monkeypatch)
    real = exploitation._became

    def queues_another(*args: Any) -> bool:
        monkeypatch.setitem(exploitation._queue, "q-0002", {"title": "X", "endpoint": "/x"})
        return real(*args)

    monkeypatch.setattr(exploitation, "_became", queues_another)
    assert [c["title"] for c in exploitation.queued_candidates([{"id": "vuln-0001"}])] == ["W"]


def _record_reasons(state: ReportState) -> dict[str, str]:
    rows = state.run_record[input_pages.RUN_RECORD_KEY]["untested"]
    return {row["url"].removeprefix(BASE): row["reason"] for row in rows}


def _access_result(monkeypatch: pytest.MonkeyPatch, kind: str, state_of_it: str) -> None:
    if kind == "row":
        _row("GET /orders", "access: who may open it", state_of_it)
    else:
        _candidate(monkeypatch, status=state_of_it, class_key="a")


@pytest.mark.usefixtures("access_rule")
@pytest.mark.parametrize(
    ("kind", "state_of_it", "concluded"),
    [
        ("row", "reported", True),
        ("row", "no_issue_found", True),
        ("row", "ruled_out", True),
        ("row", "needs_follow_up", False),
        ("row", "not_applicable", False),
        ("candidate", "exploited", True),
        ("candidate", "lead", True),
        ("candidate", "false_positive", True),
    ],
)
async def test_a_page_reads_as_checked_for_access_only_after_a_result_concluded(
    state: ReportState,
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
    state_of_it: str,
    concluded: bool,
) -> None:
    _access_result(monkeypatch, kind, state_of_it)
    held = await _finish(_Proxy("/orders"))
    mark = "only the access was checked" if concluded else "no test here was finished"
    assert held["untested_pages"] == [f"GET {BASE}/orders ({mark})"], held
    assert ("only the access was checked" in held["error"]) is concluded
    reason = "only the access was checked, no input test" if concluded else mark
    assert _record_reasons(state)["/orders"] == reason
    # Either way something names the page, so the refusal does not say that nothing does.
    assert "about their input" in held["error"]


@pytest.mark.usefixtures("access_rule")
@pytest.mark.parametrize(
    ("page", "reason"),
    [({"excluded": True}, "forbid"), ({"unnamed": "open"}, "does not name this host")],
)
async def test_a_page_with_a_reason_of_its_own_keeps_it(
    state: ReportState, page: dict[str, Any], reason: str
) -> None:
    _row("GET /orders", "access: who may open it")
    proxy = _Proxy("/orders")
    proxy.answer["pages"][0].update(page)
    await _finish(proxy)
    assert reason in _record_reasons(state)["/orders"]


@pytest.mark.parametrize("status", ["queued", "merged", None])
@pytest.mark.parametrize("class_key", ["sqli", None, "a"])
@pytest.mark.usefixtures("access_rule")
async def test_a_candidate_nobody_judged_settles_no_page_and_is_pointed_out(
    state: ReportState, monkeypatch: pytest.MonkeyPatch, status: str | None, class_key: str | None
) -> None:
    _candidate(monkeypatch, status=status, class_key=class_key)
    held = await _finish(_Proxy("/orders"))
    assert held["untested_pages"] == [f"GET {BASE}/orders (queued, no verdict yet)"], held
    assert "no coverage entry, finding or tried candidate about their input" in held["error"]
    assert _record_reasons(state)["/orders"] == "queued, no verdict yet"
    await _finish(_Proxy("/orders"))
    done = await _finish(_Proxy("/orders"))
    assert done["scan_completed"] is True and done["untested_input_pages"] == 1, done


@pytest.mark.parametrize("status", ["exploited", "lead", "false_positive"])
@pytest.mark.usefixtures("state")
async def test_a_judged_candidate_still_settles_its_page(
    monkeypatch: pytest.MonkeyPatch, status: str
) -> None:
    _candidate(monkeypatch, status=status, class_key="sqli")
    done = await _finish(_Proxy("/orders"))
    assert done["scan_completed"] is True and not done.get("untested_input_pages"), done


@pytest.mark.parametrize(
    ("outcome", "mark"),
    [
        ("ruled_out", "only the access was checked, no input test"),
        ("needs_follow_up", "no test here was finished"),
    ],
)
@pytest.mark.usefixtures("access_rule")
async def test_a_run_at_its_limit_says_so_beside_what_was_checked(
    state: ReportState, outcome: str, mark: str
) -> None:
    _row("GET /orders", "access: who may open it", outcome)
    done = await _finish(_Proxy("/orders"), cap=4.2)
    assert done["scan_completed"] is True, done
    [row] = state.run_record[input_pages.RUN_RECORD_KEY]["untested"]
    assert row["code"] == "limit_reached"
    assert row["reason"] == f"{mark}, and the scan had used 95% of the spend cap"


@pytest.mark.parametrize(
    ("outcome", "said"),
    [
        ("ruled_out", "only the access was checked, no input test"),
        ("needs_follow_up", "no test here was finished"),
    ],
)
@pytest.mark.usefixtures("access_rule")
async def test_a_result_about_access_is_said_before_a_queued_suspicion(
    state: ReportState, monkeypatch: pytest.MonkeyPatch, outcome: str, said: str
) -> None:
    _row("GET /orders", "access: who may open it", outcome)
    _candidate(monkeypatch, status="queued", class_key="sqli")
    held = await _finish(_Proxy("/orders"))
    mark = said.removesuffix(", no input test")
    assert held["untested_pages"] == [f"GET {BASE}/orders ({mark})"], held
    assert _record_reasons(state)["/orders"] == said
