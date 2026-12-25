"""The sandbox ships no tool whose work is a call to a public service, and nuclei finds the
templates the image ships whatever HOME the engine runs it with."""

from __future__ import annotations

import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = (ROOT / "containers" / "Dockerfile").read_text(encoding="utf-8")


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


def test_nuclei_reads_the_shipped_templates_directory():
    moved = re.findall(r"mv /tmp/nuclei-templates-[\d.]+ (\S+);", DOCKERFILE)
    pointed = re.findall(r"NUCLEI_TEMPLATES_DIR=(\S+)", DOCKERFILE)
    assert moved == ["/home/pentester/nuclei-templates"]
    assert pointed == moved
