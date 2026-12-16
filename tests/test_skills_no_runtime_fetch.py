# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Skills and the system prompt must not tell the agent to fetch from the internet at runtime.

The sandbox reaches only in-scope hosts. An instruction to download a wordlist or a tool sends the
agent to a public host, the gateway refuses it, and each refused host counts toward the engagement's
automatic RoE stop.
"""

import re
from pathlib import Path

ROOT = Path(__file__).parents[1] / "strix"
FETCH = re.compile(
    r"\bgit clone\b|\bpipx? install\b|\bpython3? -m pip install\b|\bnpm install\b|\bnpx\s|\bgo install\b"
    r"|\bapt(-get)? install\b|\buv pip install\b"
    r"|\b(curl|wget)\b[^`\n]*https?://[^/\s]*(github|githubusercontent|gitlab|pypi|npmjs|crates\.io|ghcr\.io|gcr\.io|docker\.io)"
    r"|\bdownload\b[^.\n]*\b(at runtime|as needed)\b",
    re.IGNORECASE,
)
# Install instructions that predate this check. Each still fails in the sandbox and is rewritten
# under its follow-up issue; listing them here keeps the check failing on any new one. An entry
# with empty text covers the whole file. Each must still match, so a fixed site fails until removed.
PREDATING = [
    ("skills/cloud/aws.md", "git clone https://github.com/andresriancho/enumerate-iam"),
    ("skills/cloud/aws.md", "uv --directory / pip install"),
    ("skills/cloud/aws.md", "pipx install cloudsplaining"),
    ("skills/cloud/azure.md", "pip install 'prowler=="),
    ("skills/frameworks/django.md", "pipx install pip-audit"),
    ("skills/technologies/active_directory.md", "None of the AD tools below ship"),
    ("skills/technologies/active_directory.md", "pipx install "),
    ("skills/technologies/llm_applications.md", "npm install --save-dev --save-exact"),
    ("skills/tooling/hypothesis.md", "pip install 'hypothesis=="),
    ("skills/tooling/python.md", "uv pip install --python"),
    ("skills/vulnerabilities/agentic_system_security.md", "npx @modelcontextprotocol/inspector"),
    ("skills/vulnerabilities/agentic_system_security.md", "npx promptfoo@"),
]
# npx is the vulnerability this skill tests for, so its npx lines describe the target, not a download.
DESCRIBES_TARGET = ["skills/custom/npx_confusion.md"]


def _lines():
    for path in sorted([*ROOT.glob("skills/**/*.md"), *ROOT.glob("agents/prompts/*.jinja")]):
        rel = path.relative_to(ROOT).as_posix()
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            yield rel, number, line


def _predating(rel: str, line: str) -> tuple[str, str] | None:
    return next((key for key in PREDATING if key[0] == rel and key[1] in line), None)


def test_no_skill_or_prompt_sends_the_agent_to_the_internet() -> None:
    offenders = [f"{rel}:{number}: {line.strip()}" for rel, number, line in _lines()
                 if FETCH.search(line) and rel not in DESCRIBES_TARGET and _predating(rel, line) is None]
    assert offenders == [], "\n".join(offenders)


def test_every_predating_entry_still_names_a_line() -> None:
    used = {_predating(rel, line) for rel, _, line in _lines() if FETCH.search(line)}
    assert set(PREDATING) <= used, sorted(set(PREDATING) - used)


def test_the_pattern_catches_the_instructions_that_tripped_the_stop() -> None:
    for line in ("download what you need into `/home/pentester/tools/wordlists` at runtime:",
                 "- Download additional tools as needed for specific tasks",
                 "curl -s https://raw.githubusercontent.com/danielmiessler/SecLists/master/x.txt",
                 "git clone https://github.com/x/y", "pipx install impacket"):
        assert FETCH.search(line), line
    for line in ("- https://github.com/projectdiscovery/nuclei", "ffuf -u https://target.tld/FUZZ",
                 "Review file handling: upload, download, processing"):
        assert not FETCH.search(line), line
