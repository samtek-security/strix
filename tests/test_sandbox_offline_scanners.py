"""The sandbox ships no tool whose work is a call to a public service, and nuclei finds the
templates the image ships whatever HOME the engine runs it with."""

from __future__ import annotations

import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = (ROOT / "containers" / "Dockerfile").read_text(encoding="utf-8")
PROMPT = ROOT / "strix" / "agents" / "prompts" / "system_prompt.jinja"


def test_tools_that_only_query_public_hosts_are_not_built_or_offered():
    # vulnx search queries a public CVE API, and subfinder queries public passive-DNS sources
    # directly, skipping the proxy. Neither has an in-scope use.
    offered = [
        ROOT / "containers" / "Dockerfile",
        ROOT / "strix" / "agents" / "prompts" / "system_prompt.jinja",
        *sorted((ROOT / "strix" / "skills").rglob("*.md")),
    ]
    assert len(offered) > 20
    for tool in ("vulnx", "subfinder"):
        named = [str(p.relative_to(ROOT)) for p in offered if tool in p.read_text(encoding="utf-8")]
        assert named == [], tool


def test_the_scanner_that_submits_forms_is_not_offered_and_stops_the_build():
    offered = [
        ROOT / "strix" / "agents" / "prompts" / "system_prompt.jinja",
        *sorted((ROOT / "strix" / "skills").rglob("*.md")),
    ]
    assert not [p for p in offered if "wapiti" in p.read_text(encoding="utf-8").lower()]
    assert not re.search(r"install[^&\n]*wapiti", DOCKERFILE)
    assert re.search(r"RUN if command -v wapiti .*\n.*exit 1; fi", DOCKERFILE)


def test_tools_without_a_limit_are_not_offered_and_stop_the_build():
    smoke = (ROOT / "containers" / "tool-smoke.sh").read_text(encoding="utf-8")
    offered = [
        PROMPT,
        *sorted((ROOT / "strix" / "skills").rglob("*.md")),
        *sorted((ROOT / "docs").rglob("*.mdx")),
    ]
    assert len(offered) > 60
    for tool in ("naabu", "arjun", "gospider", "wafw00f"):
        assert not [p for p in offered if tool in p.read_text(encoding="utf-8").lower()], tool
        assert not re.search(rf"install[^&]*\b{tool}\b", DOCKERFILE), tool
    for stop in (DOCKERFILE, smoke):
        assert re.search(r"for tool in naabu arjun gospider wafw00f; do.*\n +if command -v", stop)


def test_every_scanner_the_prompt_offers_has_a_named_limit():
    # A new scanner fails here until someone has read its defaults and written down what limits it.
    limits = {
        "nmap": "no route in a contained run; the skill sets the rate and allows scripts by name",
        "ncat": "one connection for each call",
        "ndiff": "sends nothing",
        "httpx": "the host image's wrapper",
        "nuclei": "the host image's wrapper",
        "katana": "the host image's wrapper",
        "sqlmap": "containers/sqlmap: only requests that read",
        "trivy": "sends nothing to a target",
        "ffuf": "the skill's rate and the gateway's",
        "dirsearch": "the skill's rate and the gateway's",
    }
    prompt = PROMPT.read_text(encoding="utf-8")
    listed = prompt[
        prompt.index("RECONNAISSANCE & SCANNING:") : prompt.index("JAVASCRIPT ANALYSIS:")
    ]
    names = [
        n.strip() for line in re.findall(r"^- (.+?) - ", listed, re.M) for n in line.split(",")
    ]
    assert sorted(names) == sorted(limits)


def test_nuclei_reads_the_shipped_templates_directory():
    moved = re.findall(r"mv /tmp/nuclei-templates-[\d.]+ (\S+);", DOCKERFILE)
    pointed = re.findall(r"NUCLEI_TEMPLATES_DIR=(\S+)", DOCKERFILE)
    assert moved == ["/home/pentester/nuclei-templates"]
    assert pointed == moved
