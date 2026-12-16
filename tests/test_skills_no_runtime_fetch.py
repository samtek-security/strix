# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Skills and the system prompt must not tell the agent to fetch from the internet at runtime.

The sandbox reaches only in-scope hosts. An instruction to download a wordlist or a tool sends the
agent to a public host, the gateway refuses it, and each refused host counts toward the engagement's
automatic RoE stop.
"""

import hashlib
import re
from collections import Counter
from pathlib import Path


ROOT = Path(__file__).parents[1] / "strix"
FETCH = re.compile(
    r"\bgit clone\b|\bpipx? install\b|\bpython3? -m pip install\b|\bnpm install\b|\bnpx\s"
    r"|\bgo install\b"
    r"|\bapt(-get)? install\b|\buv pip install\b"
    r"|\b(curl|wget)\b[^`\n]*https?://[^/\s]*"
    r"(github|githubusercontent|gitlab|pypi|npmjs|crates\.io|ghcr\.io|gcr\.io|docker\.io)"
    r"|\b(download|install)\b[^.\n]*\b(at runtime|as needed|when you need)\b"
    r"|\binstall\b[^.\n]*\b(pip|pipx|npm)\b",
    re.IGNORECASE,
)
# Install instructions that predate this check, rewritten under samtek-security/recon#4022.
# Each is the file and the SHA-256 prefix of the whole stripped line, so any new or edited
# instruction fails, and the counts must match exactly, so a rewritten site fails until its
# entry is removed.
PREDATING = [
    # git clone https://github.com/andresriancho/enumerate-iam && cd enumerate-iam
    ("skills/cloud/aws.md", "0ca1fe99c3bfca9e"),
    # env -u UV_PROJECT uv --directory / pip install --python /app/.venv/bin/python --target "$P
    ("skills/cloud/aws.md", "6c6649103356e45d"),
    # pipx install cloudsplaining
    ("skills/cloud/aws.md", "541dd60942042913"),
    # python -m pip install 'prowler==<reviewed-version>'
    ("skills/cloud/azure.md", "fb2444c5348d1456"),
    # - **pip-audit** (PyPA) — dependency CVE scanner for known-vuln Django/DRF/simplejwt versio
    ("skills/frameworks/django.md", "63bc3d1672bc2ee1"),
    # **None of the AD tools below ship in the sandbox by default** (the image is Kali-rolling b
    ("skills/technologies/active_directory.md", "4827099dd820a093"),
    # pipx install impacket
    ("skills/technologies/active_directory.md", "e87b422631f320c2"),
    # pipx install netexec            # nxc — CME successor: ldap/smb/winrm enum, roasting, bloo
    ("skills/technologies/active_directory.md", "b3120d40fa4bb8a0"),
    # pipx install certipy-ad         # AD CS enum + ESC1-ESC17 abuse, shadow credentials
    ("skills/technologies/active_directory.md", "3a9788328ff879cf"),
    # pipx install bloodhound-ce      # bloodhound-ce-python collector (BloodHound CE ingestor)
    ("skills/technologies/active_directory.md", "1f92c53ecdb2435e"),
    # pipx install coercer            # multi-protocol coercion (MS-EFSR/RPRN/DFSNM/FSRVP)
    ("skills/technologies/active_directory.md", "1dc1851054b87463"),
    # pipx install bloodyAD           # DACL / LDAP object edits over LDAP
    ("skills/technologies/active_directory.md", "3a7a87b01d06a65d"),
    # pipx install ldapdomaindump     # LDAP dumper (bloodhound.py author)
    ("skills/technologies/active_directory.md", "c2cc1bdc1604f25d"),
    # - **[Promptfoo](https://github.com/promptfoo/promptfoo)** — use for repeatable model/appli
    ("skills/technologies/llm_applications.md", "389ecf8b222b9009"),
    # - **[MCP Inspector](https://github.com/modelcontextprotocol/inspector)** — use for LLM01/L
    ("skills/technologies/llm_applications.md", "b1ae30f0ff91ec27"),
    # python -m pip install 'hypothesis==<reviewed-version>'
    ("skills/tooling/hypothesis.md", "f1d97399360a7ca5"),
    # uv pip install --python /app/.venv/bin/python --target "$PYLIB" <package> &&
    ("skills/tooling/python.md", "a270656f648e9932"),
    # npx @modelcontextprotocol/inspector@<reviewed-version> --cli \
    ("skills/vulnerabilities/agentic_system_security.md", "3db5cf38cbad8aac"),
    # npx promptfoo@<reviewed-version> eval
    ("skills/vulnerabilities/agentic_system_security.md", "f65fa832586db2fe"),
]
# npx is the vulnerability this skill tests for: its npx lines describe the target.
DESCRIBES_TARGET = ["skills/custom/npx_confusion.md"]


def _lines():
    for path in sorted([*ROOT.glob("skills/**/*.md"), *ROOT.glob("agents/prompts/*.jinja")]):
        rel = path.relative_to(ROOT).as_posix()
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            yield rel, number, line


def _line_key(rel: str, line: str) -> tuple[str, str]:
    return rel, hashlib.sha256(line.strip().encode("utf-8")).hexdigest()[:16]


def _fetch_lines() -> list[tuple[str, int, str]]:
    return [
        (rel, number, line)
        for rel, number, line in _lines()
        if FETCH.search(line) and rel not in DESCRIBES_TARGET
    ]


def test_no_skill_or_prompt_sends_the_agent_to_the_internet() -> None:
    known = Counter(PREDATING)
    offenders = []
    for rel, number, line in _fetch_lines():
        key = _line_key(rel, line)
        if known[key]:
            known[key] -= 1
        else:
            offenders.append(f"{rel}:{number}: {line.strip()}")
    assert offenders == [], "\n".join(offenders)


def test_every_predating_entry_still_names_a_line() -> None:
    stale = Counter(PREDATING) - Counter(_line_key(rel, line) for rel, _, line in _fetch_lines())
    assert not stale, sorted(stale)


def test_the_pattern_catches_the_instructions_that_tripped_the_stop() -> None:
    for line in (
        "download what you need into `/home/pentester/tools/wordlists` at runtime:",
        "- Download additional tools as needed for specific tasks",
        "curl -s https://raw.githubusercontent.com/danielmiessler/SecLists/master/x.txt",
        "git clone https://github.com/x/y",
        "pipx install impacket",
        "- wordlists - Currently empty, but you should download wordlists here when you need.",
        "- You can install any additional tools/packages with user-level installs (pip, npm).",
        "If you need a tool that is not installed, install it into the sandbox at runtime.",
    ):
        assert FETCH.search(line), line
    for line in (
        "- https://github.com/projectdiscovery/nuclei",
        "ffuf -u https://target.tld/FUZZ",
        "Review file handling: upload, download, processing",
        "**pre-installed** — import them directly, no install step needed:",
        "- Nothing can be installed: package indexes are out of scope.",
    ):
        assert not FETCH.search(line), line
