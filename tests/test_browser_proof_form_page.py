# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""The page that shows a form is handed to the proof host, only to one that can read it (recon#5990)."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext

from strix.tools.exploitation import browser_proof as bp
from strix.tools.exploitation import tool as ex


if TYPE_CHECKING:
    from pathlib import Path


class _Reads:
    def __init__(self) -> None:
        self.asked: dict[str, Any] = {}

    async def observe(self, *, form: Any = None, form_page: str | None = None, **_: Any) -> Any:
        self.asked = {"form": form, "form_page": form_page}
        raise ValueError("stopped here")


class _Older:
    async def observe(
        self,
        *,
        item_id: str,
        proof_id: str,
        render_route: str,
        session: Any,
        bundles: Any,
        form: Any = None,
    ) -> Any:
        raise AssertionError("a host that cannot read another page is not asked")


@pytest.fixture(autouse=True)
def _queued(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    ex.hydrate_queue_from_disk(tmp_path)
    ex._queue["q-1"] = {
        "id": "q-1",
        "status": "queued",
        "endpoint": "POST /comments",
        "browser_proof": {"proof_id": "p-1", "outcome": "prepared"},
    }
    yield
    ex._queue.clear()


def _observe(host: Any, page: str = "/posts/5") -> dict[str, Any]:
    tool = bp.observe_browser_xss_proof
    context = ToolContext(
        context={bp.BROWSER_XSS_PROOF_KEY: host, "caido_client": SimpleNamespace()},
        tool_name=tool.name,
        tool_call_id="c",
        tool_arguments="{}",
    )
    return json.loads(
        asyncio.run(
            tool.on_invoke_tool(
                context,
                json.dumps(
                    {
                        "item_id": "q-1",
                        "proof_id": "p-1",
                        "render_route": "/comments",
                        "form_fields": [["text", "x"]],
                        "form_page": page,
                    }
                ),
            )
        )
    )


def test_the_forms_page_reaches_the_host() -> None:
    host = _Reads()
    _observe(host)
    assert host.asked == {"form": [("text", "x")], "form_page": "/posts/5"}


def test_a_host_that_cannot_read_another_page_is_not_asked() -> None:
    answer = _observe(_Older())
    assert not answer["success"]
    assert "cannot read a form from another page" in answer["error"]


def test_an_over_long_page_address_leaves_the_proof_prepared() -> None:
    host = _Reads()
    answer = _observe(host, "/" + "a" * bp._MAX_ROUTE)
    assert not answer["success"]
    assert not host.asked
    assert ex._queue["q-1"]["browser_proof"]["outcome"] == "prepared"


class _Proves:
    async def observe(self, *, form: Any = None, form_page: str | None = None, **_: Any) -> Any:
        return SimpleNamespace(
            render_capture_id="doc-1",
            observation=SimpleNamespace(
                outcome="proved", reason=None, beacon_capture_id="beacon-1"
            ),
        )


def test_the_record_and_its_summary_say_which_page_served_the_form() -> None:
    assert _observe(_Proves())["outcome"] == "proved"
    item = ex._queue["q-1"]
    assert item["browser_proof"]["form_page"] == "/posts/5"
    assert "the form as served by the page '/posts/5'" in bp.browser_proof_summary(item)


@pytest.mark.parametrize(
    ("way", "said"),
    [
        ("delivered_page", "compared with the page as the application delivered it"),
        ("live_page_only", "with no delivered form to compare"),
    ],
)
def test_the_record_says_which_way_the_form_was_checked(way: str, said: str) -> None:
    class _Compared(_Proves):
        async def observe(self, *, form: Any = None, form_page: str | None = None, **_: Any) -> Any:
            result = await super().observe(form=form, form_page=form_page)
            result.observation.form_compared = way
            return result

    assert _observe(_Compared())["outcome"] == "proved"
    item = ex._queue["q-1"]
    assert item["browser_proof"]["form_compared"] == way
    assert said in bp.browser_proof_summary(item)


def test_any_other_word_from_the_host_is_not_kept() -> None:
    class _Leaks(_Proves):
        async def observe(self, *, form: Any = None, form_page: str | None = None, **_: Any) -> Any:
            result = await super().observe(form=form, form_page=form_page)
            result.observation.form_compared = "token=s3cret"
            return result

    assert _observe(_Leaks())["outcome"] == "proved"
    assert "form_compared" not in ex._queue["q-1"]["browser_proof"]


def test_the_record_names_the_fields_that_were_really_sent() -> None:
    class _Builds(_Proves):
        async def observe(self, *, form: Any = None, form_page: str | None = None, **_: Any) -> Any:
            result = await super().observe(form=form, form_page=form_page)
            result.observation.form_sent = ("text", "csrf", "Submit")
            return result

    assert _observe(_Builds())["outcome"] == "proved"
    assert ex._queue["q-1"]["browser_proof"]["render_form"] == ["text", "csrf", "Submit"]
