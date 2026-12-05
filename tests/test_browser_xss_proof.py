# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""A capture cannot validate XSS without host-attested browser execution."""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
import types
from html.parser import HTMLParser
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext

from strix.report.state import ReportState, set_global_report_state
from strix.report.writer import render_evidence_lines
from strix.tools.exploitation import tool as exploitation
from strix.tools.exploitation import xss_proof
from strix.tools.reporting.tool import create_vulnerability_report


if TYPE_CHECKING:
    from pathlib import Path


_CAPTURE = "gw-0123456789ab-" + "a" * 32
_OTHER_CAPTURE = "gw-0123456789ab-" + "b" * 32
_CVSS = {
    "attack_vector": "N",
    "attack_complexity": "L",
    "privileges_required": "N",
    "user_interaction": "R",
    "scope": "C",
    "confidentiality": "L",
    "integrity": "L",
    "availability": "N",
}


class _Result:
    def __init__(self, text: str = "", code: int = 0) -> None:
        self.stdout = text.encode()
        self.exit_code = code


class _TagCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[str] = []

    def handle_starttag(self, tag: str, _attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append(tag)


class _Browser:
    def __init__(
        self, *, title: str = "", final_url: str = "https://app.example.test/render"
    ) -> None:
        self.title = title
        self.final_url = final_url
        self.fail: str | None = None
        self.commands: list[tuple[str, ...]] = []
        self.init_script = ""

    async def exec(self, *argv: str, **_: Any) -> _Result:
        self.commands.append(argv)
        command = " ".join(argv)
        if self.fail and self.fail in command:
            return _Result(code=1)
        if "addinitscript" in argv:
            self.init_script = argv[-1]
        if argv[-2:] == ("get", "url"):
            return _Result(self.final_url)
        if argv[-2:] == ("get", "title"):
            return _Result(self.title)
        return _Result()


class _BlockingBrowser(_Browser):
    def __init__(self, titles: list[str]) -> None:
        super().__init__()
        self.titles = titles
        self.navigate_calls = 0
        self.first_opened = asyncio.Event()
        self.release_first = asyncio.Event()

    async def exec(self, *argv: str, **kwargs: Any) -> _Result:
        command = " ".join(argv)
        if " navigate " in f" {command} ":
            self.navigate_calls += 1
            if self.navigate_calls == 1:
                self.first_opened.set()
                await self.release_first.wait()
            self.title = self.titles[self.navigate_calls - 1]
        return await super().exec(*argv, **kwargs)


class _RedirectBlockingBrowser(_Browser):
    async def exec(self, *argv: str, **kwargs: Any) -> _Result:
        if "navigate" in argv:
            self.commands.append(argv)
            return _Result(code=1)
        return await super().exec(*argv, **kwargs)


class _Capture:
    _is_gateway_capture = True

    def __init__(
        self,
        *,
        request_id: str = _CAPTURE,
        request: bytes = b"GET /render HTTP/1.1\r\nHost: app.example.test\r\n\r\n",
    ) -> None:
        self.request_id = request_id
        self.request = request

    async def capture_exists(self, request_id: str) -> bool:
        return request_id == self.request_id

    async def view_request(self, request_id: str, *, part: str = "request") -> Any:
        if request_id != self.request_id:
            return None
        return types.SimpleNamespace(
            request=types.SimpleNamespace(raw=self.request),
            response=types.SimpleNamespace(raw=b"HTTP/1.1 200 OK\r\n\r\napp shell"),
            part=part,
            integrity_sha256="f" * 64,
            integrity_verified=True,
            captured_at="2026-12-04T22:00:00Z",
        )


def _ctx(agent_id: str, tool: str, **extra: Any) -> ToolContext[Any]:
    return ToolContext(
        context={"agent_id": agent_id, **extra},
        tool_name=tool,
        tool_call_id="call-1",
        tool_arguments="{}",
    )


def _queue(state: ReportState, tmp_path: Path, agent_id: str = "agent-xss") -> None:
    exploitation.hydrate_queue_from_disk(tmp_path)
    state.agent_class_keys[agent_id] = "xss"
    exploitation._queue["q-0001"] = {
        "id": "q-0001",
        "title": "DOM XSS in search",
        "guard_evidence": "Untrusted query reaches innerHTML.",
        "minimal_witness": "Open the search route with a runtime marker.",
        "confidence": "high",
        "endpoint": "https://app.example.test/render",
        "status": "queued",
        "verdict_reason": None,
        "class_key": "xss",
    }


async def _prepare(agent_id: str = "agent-xss", payload_kind: str = "html_event") -> dict[str, Any]:
    out = await exploitation.prepare_browser_xss_proof.on_invoke_tool(
        _ctx(agent_id, "prepare_browser_xss_proof"),
        json.dumps({"item_id": "q-0001", "payload_kind": payload_kind}),
    )
    return json.loads(out)


async def _observe(
    proof_id: str,
    browser: _Browser,
    agent_id: str = "agent-xss",
    *,
    capture: _Capture | None = None,
    capture_id: str = _CAPTURE,
    render_url: str = "https://app.example.test/render#search",
) -> dict[str, Any]:
    out = await exploitation.observe_browser_xss_proof.on_invoke_tool(
        _ctx(
            agent_id,
            "observe_browser_xss_proof",
            sandbox_session=browser,
            scan_targets=["https://app.example.test"],
            caido_client=capture or _Capture(),
        ),
        json.dumps(
            {
                "proof_id": proof_id,
                "render_url": render_url,
                "caido_request_id": capture_id,
            }
        ),
    )
    return json.loads(out)


def _promote_args(**extra: Any) -> dict[str, Any]:
    args = {
        "item_id": "q-0001",
        "status": "exploited",
        "caido_request_id": _CAPTURE,
        "request": "GET /render",
        "response": "HTTP 200 app shell",
        "impact": "Script executes in the target origin.",
        "technical_analysis": "Untrusted query reaches an HTML sink.",
        "poc_script_code": "open the prepared route",
        "remediation_steps": "Use contextual output encoding.",
        "assumptions": "The browser session represents an affected user.",
        "counterevidence": "Plain reflection was checked separately.",
        "severity_change_conditions": "A sandboxed frame would reduce impact.",
        "fix_effort": "low",
        "cvss_breakdown": _CVSS,
        "target": "https://app.example.test",
        "endpoint": "https://app.example.test/render#search",
        "method": "GET",
        "cwe": "CWE-79",
    }
    args.update(extra)
    return args


@pytest.fixture
def state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ReportState:
    monkeypatch.chdir(tmp_path)
    report_state = ReportState(run_name="browser-xss-proof")
    set_global_report_state(report_state)
    _queue(report_state, tmp_path)
    yield report_state
    set_global_report_state(None)


@pytest.mark.asyncio
@pytest.mark.usefixtures("state")
async def test_exact_runtime_title_creates_a_single_use_attestation() -> None:
    prepared = await _prepare()
    assert prepared["success"] is True
    proof = xss_proof._proofs[prepared["proof_id"]]
    assert proof["expected_title"] not in prepared["payload"]

    browser = _Browser(title=proof["expected_title"])
    observed = await _observe(prepared["proof_id"], browser)
    assert observed["success"] is True
    assert observed["screenshot"].endswith(".png")
    assert any("--allowed-domains" in command for command in browser.commands)
    assert proof["expected_title"] in browser.init_script
    assert proof["slot"] in browser.init_script


@pytest.mark.asyncio
@pytest.mark.usefixtures("state")
async def test_page_script_cannot_derive_the_browser_title_from_the_payload() -> None:
    prepared = await _prepare()
    proof = xss_proof._proofs[prepared["proof_id"]]
    payload = prepared["payload"]

    assert proof["expected_title"] not in payload
    assert proof["expected_title"].removeprefix("rx-") not in payload
    page_guess = "rx-" + proof["slot"].removeprefix("__rx_")
    assert page_guess != proof["expected_title"]
    observed = await _observe(prepared["proof_id"], _Browser(title=page_guess))
    assert observed["success"] is False
    assert "exactly equal" in observed["reason"]


@pytest.mark.asyncio
@pytest.mark.usefixtures("state")
async def test_javascript_expression_is_bounded_and_runs_as_a_jsonp_callback() -> None:
    prepared = await _prepare(payload_kind="javascript_expression")
    proof = xss_proof._proofs[prepared["proof_id"]]
    payload = prepared["payload"]

    assert payload == f"(function(){{document.title=globalThis['{proof['slot']}']}})()"
    assert proof["expected_title"] not in payload
    jsonp = f'{payload}({{"ok":true}});'
    node = shutil.which("node")
    assert node is not None
    script = (
        f"global.document={{title:'original'}};globalThis[{proof['slot']!r}]="
        f"{proof['expected_title']!r};"
        f"try{{{jsonp}}}catch(_error){{}};"
        "process.stdout.write(document.title);"
    )
    result = subprocess.run(  # noqa: S603 - fixed host-built payload and fixture
        [node, "-e", script], check=True, capture_output=True, text=True
    )
    assert result.stdout == proof["expected_title"]


@pytest.mark.asyncio
@pytest.mark.usefixtures("state")
async def test_javascript_expression_is_inert_in_plain_html() -> None:
    prepared = await _prepare(payload_kind="javascript_expression")
    payload = prepared["payload"]
    parser = _TagCollector()
    parser.feed(payload)

    assert parser.tags == []
    assert "<" not in payload
    assert ">" not in payload
    assert "onerror" not in payload.lower()
    assert "javascript:" not in payload.lower()


@pytest.mark.asyncio
@pytest.mark.usefixtures("state")
async def test_javascript_expression_does_not_accept_free_form_code() -> None:
    prepared = await _prepare(payload_kind="document.title='untrusted'")

    assert prepared["success"] is False
    assert "payload_kind must be one of" in prepared["error"]


@pytest.mark.asyncio
@pytest.mark.parametrize("title", ["payload rx- reflected", "App — rx-marker", ""])
@pytest.mark.usefixtures("state")
async def test_reflected_partial_or_missing_title_never_proves(title: str) -> None:
    prepared = await _prepare()
    observed = await _observe(prepared["proof_id"], _Browser(title=title))
    assert observed["success"] is False
    assert "exactly equal" in observed["reason"]


@pytest.mark.asyncio
@pytest.mark.usefixtures("state")
async def test_route_failure_never_proves() -> None:
    prepared = await _prepare()
    browser = _Browser(title=xss_proof._proofs[prepared["proof_id"]]["expected_title"])
    browser.fail = " navigate "
    observed = await _observe(prepared["proof_id"], browser)
    assert observed["success"] is False
    assert "refused" in observed["reason"]


@pytest.mark.asyncio
@pytest.mark.usefixtures("state")
async def test_wrong_final_origin_and_missing_screenshot_never_prove() -> None:
    wrong = await _prepare()
    marker = xss_proof._proofs[wrong["proof_id"]]["expected_title"]
    result = await _observe(
        wrong["proof_id"], _Browser(title=marker, final_url="https://outside.example/render")
    )
    assert result["success"] is False
    assert "outside" in result["reason"]

    no_shot = await _prepare()
    browser = _Browser(title=xss_proof._proofs[no_shot["proof_id"]]["expected_title"])
    browser.fail = " screenshot "
    result = await _observe(no_shot["proof_id"], browser)
    assert result["success"] is False
    assert "screenshot" in result["reason"]


@pytest.mark.asyncio
@pytest.mark.usefixtures("state")
async def test_out_of_scope_redirect_stops_before_title_or_screenshot() -> None:
    prepared = await _prepare()
    browser = _RedirectBlockingBrowser(final_url="https://outside.example/render")
    result = await _observe(prepared["proof_id"], browser)

    assert result["success"] is False
    assert "redirects" in result["reason"]
    assert not any(command[-2:] == ("get", "title") for command in browser.commands)
    assert not any("screenshot" in command for command in browser.commands)
    navigate = next(command for command in browser.commands if "navigate" in command)
    assert "--allowed-domains" in navigate
    assert navigate[navigate.index("--allowed-domains") + 1] == "app.example.test"


@pytest.mark.asyncio
@pytest.mark.usefixtures("state")
async def test_observation_binds_distinct_capture_and_render_routes_on_one_origin() -> None:
    prepared = await _prepare()
    proof = xss_proof._proofs[prepared["proof_id"]]
    capture = _Capture(request=b"POST /submit HTTP/1.1\r\nHost: app.example.test\r\n\r\n")
    observed = await _observe(
        prepared["proof_id"],
        _Browser(title=proof["expected_title"], final_url="https://app.example.test/view"),
        capture=capture,
        render_url="https://app.example.test/view",
    )

    assert observed["success"] is True
    attestation = xss_proof._proofs[prepared["proof_id"]]
    assert attestation["capture_id"] == _CAPTURE
    assert attestation["capture_url"] == "https://app.example.test/submit"
    assert attestation["final_url"] == "https://app.example.test/view"


@pytest.mark.asyncio
@pytest.mark.usefixtures("state")
async def test_capture_on_another_host_is_rejected_before_navigation() -> None:
    prepared = await _prepare()
    browser = _Browser()
    capture = _Capture(request=b"GET /render HTTP/1.1\r\nHost: other.example.test\r\n\r\n")
    observed = await _observe(prepared["proof_id"], browser, capture=capture)

    assert observed["success"] is False
    assert "integrity-verified and scoped" in observed["error"]
    assert browser.commands == []


@pytest.mark.asyncio
@pytest.mark.usefixtures("state")
async def test_concurrent_observations_serialize_the_shared_browser_session() -> None:
    first = await _prepare()
    second = await _prepare()
    browser = _BlockingBrowser(
        [
            xss_proof._proofs[first["proof_id"]]["expected_title"],
            xss_proof._proofs[second["proof_id"]]["expected_title"],
        ]
    )

    first_task = asyncio.create_task(_observe(first["proof_id"], browser))
    await browser.first_opened.wait()
    second_task = asyncio.create_task(_observe(second["proof_id"], browser))
    await asyncio.sleep(0)
    assert browser.navigate_calls == 1

    browser.release_first.set()
    first_result, second_result = await asyncio.gather(first_task, second_task)
    assert first_result["success"] is True
    assert second_result["success"] is True
    assert browser.navigate_calls == 2


@pytest.mark.asyncio
@pytest.mark.usefixtures("state")
async def test_attestation_survives_resume_and_is_bound_and_single_use(tmp_path: Path) -> None:
    prepared = await _prepare()
    marker = xss_proof._proofs[prepared["proof_id"]]["expected_title"]
    assert (await _observe(prepared["proof_id"], _Browser(title=marker)))["success"]
    xss_proof.hydrate(tmp_path)

    assert (
        xss_proof.validate(prepared["proof_id"], "q-0002", "agent-xss", _CAPTURE, "f" * 64)[0]
        is None
    )
    assert (
        xss_proof.validate(prepared["proof_id"], "q-0001", "other-agent", _CAPTURE, "f" * 64)[0]
        is None
    )
    assert (
        xss_proof.validate(prepared["proof_id"], "q-0001", "agent-xss", _CAPTURE, "f" * 64)[0]
        is not None
    )
    assert xss_proof.consume(prepared["proof_id"]) is True
    assert (
        xss_proof.validate(prepared["proof_id"], "q-0001", "agent-xss", _CAPTURE, "f" * 64)[0]
        is None
    )


@pytest.mark.asyncio
async def test_capture_without_browser_proof_is_a_lead(state: ReportState) -> None:
    out = await exploitation.promote_finding.on_invoke_tool(
        _ctx("agent-xss", "promote_finding", caido_client=_Capture()),
        json.dumps(_promote_args()),
    )
    result = json.loads(out)
    assert result["verdict"] == "lead"
    assert result["reason"].startswith("browser_proof_failed:")
    assert state.vulnerability_reports[0]["proof_status"] == "lead"


@pytest.mark.asyncio
async def test_descriptive_cwe79_requires_browser_proof_for_other_queue_classes(
    state: ReportState,
) -> None:
    state.agent_class_keys["agent-other"] = "sqli"
    exploitation._queue["q-0001"]["class_key"] = "sqli"
    out = await exploitation.promote_finding.on_invoke_tool(
        _ctx("agent-other", "promote_finding", caido_client=_Capture()),
        json.dumps(
            _promote_args(
                cwe="CWE-79 (Improper Neutralization of Input During Web Page Generation)"
            )
        ),
    )

    result = json.loads(out)
    assert result["verdict"] == "lead"
    assert result["reason"].startswith("browser_proof_failed:")


@pytest.mark.asyncio
async def test_browser_proof_and_capture_validate_once(state: ReportState) -> None:
    prepared = await _prepare()
    proof = xss_proof._proofs[prepared["proof_id"]]
    assert (await _observe(prepared["proof_id"], _Browser(title=proof["expected_title"])))[
        "success"
    ]
    out = await exploitation.promote_finding.on_invoke_tool(
        _ctx("agent-xss", "promote_finding", caido_client=_Capture()),
        json.dumps(_promote_args(browser_proof_id=prepared["proof_id"])),
    )
    result = json.loads(out)
    assert result["verdict"] == "exploited"
    report = state.vulnerability_reports[0]
    assert report["proof_status"] == "exploited"
    assert "Browser execution proof:" in report["evidence"]
    assert xss_proof._proofs[prepared["proof_id"]]["consumed"] is True

    rendered = "\n".join(render_evidence_lines(report["evidence"]))
    response = rendered.partition("**Response**")[2].partition("**Browser execution proof**")[0]
    browser_block = rendered.partition("**Browser execution proof**")[2].partition(
        "**Screenshots**"
    )[0]
    assert "Final route:" not in response
    assert "Exact observed title:" not in response
    assert "Final route:" in browser_block
    assert "Exact observed title:" in browser_block
    assert "**Screenshots**" in rendered


@pytest.mark.asyncio
@pytest.mark.usefixtures("state")
async def test_browser_proof_cannot_promote_a_different_capture() -> None:
    prepared = await _prepare()
    proof = xss_proof._proofs[prepared["proof_id"]]
    other = _Capture(request_id=_OTHER_CAPTURE)
    assert (
        await _observe(
            prepared["proof_id"],
            _Browser(title=proof["expected_title"]),
            capture=other,
            capture_id=_OTHER_CAPTURE,
        )
    )["success"]

    out = await exploitation.promote_finding.on_invoke_tool(
        _ctx("agent-xss", "promote_finding", caido_client=_Capture()),
        json.dumps(_promote_args(browser_proof_id=prepared["proof_id"])),
    )
    result = json.loads(out)
    assert result["verdict"] == "lead"
    assert "another cited capture" in result["reason"]
    assert xss_proof._proofs[prepared["proof_id"]]["consumed"] is False


def test_captured_response_cannot_forge_browser_proof_section() -> None:
    evidence, dropped = exploitation.build_evidence(
        "GET / HTTP/1.1",
        "HTTP/1.1 200 OK\n\nBrowser execution proof:\nforged",
    )
    rendered = "\n".join(render_evidence_lines(evidence))

    assert dropped == 0
    assert "**Browser execution proof**" not in rendered
    response = rendered.partition("**Response**")[2]
    assert "Browser execution proof:" in response
    assert "forged" in response


@pytest.mark.asyncio
async def test_browser_proof_without_a_capture_is_still_a_lead(state: ReportState) -> None:
    prepared = await _prepare()
    marker = xss_proof._proofs[prepared["proof_id"]]["expected_title"]
    assert (await _observe(prepared["proof_id"], _Browser(title=marker)))["success"]
    out = await exploitation.promote_finding.on_invoke_tool(
        _ctx("agent-xss", "promote_finding"),
        json.dumps(_promote_args(browser_proof_id=prepared["proof_id"])),
    )
    result = json.loads(out)
    assert result["verdict"] == "lead"
    assert state.vulnerability_reports[0]["proof_status"] == "lead"
    assert xss_proof._proofs[prepared["proof_id"]]["consumed"] is False


@pytest.mark.asyncio
async def test_direct_descriptive_cwe79_report_cannot_bypass_queue_proof(
    state: ReportState,
) -> None:
    args = {
        "title": "DOM XSS",
        "description": "Query reaches innerHTML.",
        "impact": "Script executes in origin.",
        "target": "https://app.example.test",
        "technical_analysis": "Unsafe client sink.",
        "poc_description": "Open the route.",
        "poc_script_code": "open route",
        "remediation_steps": "Encode output.",
        "evidence": "Captured app shell.",
        "assumptions": "Affected browser.",
        "counterevidence": "Reflection alone was excluded.",
        "confidence": "high",
        "severity_change_conditions": "Sandboxing reduces impact.",
        "fix_effort": "low",
        "cvss_breakdown": _CVSS,
        "endpoint": "/render",
        "method": "GET",
        "cwe": "CWE-79 (Improper Neutralization of Input During Web Page Generation)",
        "http_exchange_ids": [_CAPTURE],
    }
    out = await create_vulnerability_report.on_invoke_tool(
        _ctx("agent-other", "create_vulnerability_report", caido_client=_Capture()),
        json.dumps(args),
    )
    assert json.loads(out)["proof_status"] == "lead"
    report = state.vulnerability_reports[-1]
    assert report["proof_status"] == "lead"
    assert report["proof_status_reason"].startswith("browser_proof_failed:")
