# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Rules that protect a customer's system stay in the skills, by meaning, not by exact wording."""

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

# Addresses and commands whose answer is a live credential or the values of the environment.
TAKES_A_SECRET = {
    "AWS keys": r"security-credentials/(?:<|\{|\$|\w)",
    "AWS container keys": r"\$AWS_CONTAINER_CREDENTIALS",
    "AWS user data": r"latest/user-data",
    "Google token": r"service-accounts/default/token",
    "Azure token": r"identity/oauth2/token",
    "Kubernetes token": r"(?:cat|less|head|base64) \S*serviceaccount/token",
    "Kubernetes secret": r"kubectl get secrets? .*-o (?:json|yaml)",
    "environment": r"/proc/(?:self|\d+)/environ|(?m:^(?:env|printenv)\b)",
}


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
