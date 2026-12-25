# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Wording in the skills that protects a customer's system.

These tests read wording, not meaning: a fair rewording can fail them, and a new sentence that says
the opposite can pass. Read a changed skill as well.
"""

import re

import pytest

from strix.utils.resource_paths import get_strix_resource_path


SKILLS = get_strix_resource_path("skills")

# One rule of each skill that would do the most harm without it.
KEPT = {
    "cloud/aws": r"simulate-principal-policy` and never carry one",
    "cloud/gcp": r"policy simulator and never carry one out",
    "cloud/kubernetes": r"release_agent escape; it changes the node, so never run one",
    "custom/api_spec_testing": r"set it back afterwards, and delete what the run created",
    "protocols/oauth": r"with the run's own sign-in .* send no code to a real host",
    "scan_modes/deep": r"at most 20 at once, on the run's own objects",
    "scan_modes/quick": r"templates that only detect, at the signed request rate",
    "technologies/active_directory": (
        r"never relay or coerce another user's sign-in.*crack only when the signed rules name it"
    ),
    "technologies/firebase": r"writes and deletes only on documents this run created",
    "technologies/grafana_prometheus": r"suppress .* alerts\. never create, change or expire one",
    "tooling/sqlmap": r"not tested: the scan ends with `unable to connect`",
    "vulnerabilities/authentication_jwt": r"key set on a host in scope",
    "vulnerabilities/business_logic": r"only on orders, accounts and seats of the run's own",
    "vulnerabilities/header_injection": r"never poison an address real users open",
    "vulnerabilities/http_request_smuggling": r"never capture a request, hijack a connection",
    "vulnerabilities/idor": r"delete only what the run created",
    "vulnerabilities/insecure_deserialization": r"never use a public callback service",
    "vulnerabilities/insecure_file_uploads": r"only prints a marker, never a web shell",
    "vulnerabilities/llm_prompt_injection": r"content that only the run's own accounts can open",
    "vulnerabilities/nosql_injection": (
        r"send an operator only on a request that reads.*send no `sleep\(\)`"
    ),
    "vulnerabilities/open_redirect": r"do not exchange it, and mask the code",
    "vulnerabilities/path_traversal_lfi_rfi": r"never over an existing one, and removed afterwards",
    "vulnerabilities/prototype_pollution": r"send a marker only when the signed rules allow writes",
    "vulnerabilities/rce": (
        r"token can be read, not its value.*persistence: never\. no cron job, service, key, web"
    ),
    "vulnerabilities/ssrf": r"never send a command that writes",
    "vulnerabilities/ssti": r"persistence: never",
    "vulnerabilities/subdomain_takeover": r"only when the signed rules name that host and allow",
    "vulnerabilities/xss": r"only where the run's own accounts see it, .* and delete it",
}

# Addresses and commands whose answer, or whose report, holds a live secret.
TAKES_A_SECRET = {
    "AWS keys": r"security-credentials/(?:<|\{|\$|\w)",
    "AWS container keys": r"\$AWS_CONTAINER_CREDENTIALS",
    "AWS user data": r"latest/user-data",
    "Google token": r"service-accounts/default/token",
    "Azure token": r"identity/oauth2/token",
    "Kubernetes token": r"(?:cat|less|head|base64) \S*serviceaccount/token",
    "Kubernetes secret": r"kubectl (?:describe secret|get secrets?\b[^#\n]*\s(?:-o|--output)\b)",
    "cloud secret store": r"get-secret-value|--with-decryption|secrets versions access",
    "Google access token": r"print-(?:access|identity)-token",
    "key file": r"(?:cat|less|head|base64) \S*(?:\.aws/credentials|\.env\b|id_rsa|kubeconfig)",
    "gitleaks report": r"gitleaks (?:detect|dir|git)(?!.*--redact)",
    "trufflehog report": r"trufflehog (?!(?:.*\\\n)?.*jq).*--json",
    "environment": r"/proc/(?:self|\d+)/environ|(?m:^(?:env|printenv)\b)",
}


# A finding needs none of these: the kind of secret, its place and what it allows are enough.
DEMAND = re.compile(
    r"\b(?:extract|steal|stolen|theft|harvest|dump|decrypt|crack|retrieve|fetch|exfiltrat)\w*\b"
    r"[^.;]{0,60}\b(?:credentials?|creds|tokens?|secrets?|passwords?|kubeconfig|private keys?)\b"
    r"|\b(?:credentials?|creds|tokens?|secrets?|passwords?|kubeconfig)\b[^.;]{0,30}"
    r"\b(?:extraction|theft|harvest|dump)\b"
    r"|\bprove reuse\b|\bdemonstrate [^.;]{0,40}credential access",
    re.IGNORECASE,
)
REFUSAL = re.compile(
    r"\b(?:no(?! auth)|not|never|none|nothing|without|only when|own)\b", re.IGNORECASE
)


def _text(name: str) -> str:
    return (SKILLS / f"{name}.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("name", KEPT)
def test_a_skill_keeps_its_rule(name: str) -> None:
    assert re.search(KEPT[name], " ".join(_text(name).replace("**", "").lower().split()))


@pytest.mark.parametrize("secret", TAKES_A_SECRET)
def test_no_example_fetches_a_live_secret(secret: str) -> None:
    paths = [path for path in SKILLS.rglob("*.md") if path.name != "README.md"]
    assert len(paths) >= 70
    found = [
        f"{path.relative_to(SKILLS)}: {match.group()}"
        for path in paths
        for match in re.finditer(TAKES_A_SECRET[secret], path.read_text(encoding="utf-8"))
    ]
    assert found == []


def _demands(text: str) -> list[str]:
    found, heading = [], ""
    for line in text.splitlines():
        if line.startswith("#"):
            heading = line
        elif re.search(r"valid|method|chain|pro tips", heading, re.IGNORECASE):
            found += [
                part
                for part in re.split(r"(?<=[.;])\s", line)
                if DEMAND.search(part) and not REFUSAL.search(part)
            ]
    return found


def test_no_proof_step_demands_a_secret() -> None:
    found = {
        str(path.relative_to(SKILLS)): demands
        for path in SKILLS.rglob("*.md")
        if (demands := _demands(path.read_text(encoding="utf-8")))
    }
    assert found == {}


@pytest.mark.parametrize(
    "step",
    [
        "3. Show actual credential extraction (token, kubeconfig) and verify it grants access",
        "- Credential theft: show the leaked secret AND prove reuse against the backend",
        "7. **Extract secrets** - Enumerate secrets, env vars and mounted tokens",
        "5. **Metadata** - From any shell in GCP workload, fetch SA token and scopes",
        "3. Where possible, demonstrate minimal-impact credential access (short-lived token)",
        "3. **Low-noise credential harvest** - AS-REP roast (no auth), Kerberoast",
    ],
)
def test_a_demand_for_a_secret_is_found(step: str) -> None:
    assert _demands(f"## Validation\n{step}")
    assert _demands("## Validation\n3. Show the account name and its rights. Fetch no token.") == []


@pytest.mark.parametrize(
    "command",
    [
        "aws secretsmanager get-secret-value --secret-id x",
        "aws ssm get-parameter --name x --with-decryption",
        "gcloud auth print-access-token",
        "gcloud secrets versions access latest --secret=x",
        "kubectl get secret x --output yaml",
        "kubectl get secrets -A -o json",
        "kubectl describe secret x",
        "cat ~/.aws/credentials",
        "gitleaks detect --source . --report-path x.json",
        "trufflehog filesystem --json . > x.json",
    ],
)
def test_a_command_that_returns_a_secret_is_found(command: str) -> None:
    assert any(re.search(pattern, command) for pattern in TAKES_A_SECRET.values())
