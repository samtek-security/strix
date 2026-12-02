"""The sandbox image keeps its browser from calling anything on its own (recon#864)."""

from __future__ import annotations

import json
from pathlib import Path


CONTAINERS = Path(__file__).resolve().parents[1] / "containers"


def test_image_installs_both_files_where_chromium_reads_them() -> None:
    dockerfile = (CONTAINERS / "Dockerfile").read_text(encoding="utf-8")

    assert (
        "COPY --chmod=0644 containers/chromium-background /etc/chromium.d/recon-background"
        in dockerfile
    )
    assert (
        "COPY --chmod=0644 containers/chromium-policy.json "
        "/etc/chromium/policies/managed/recon.json" in dockerfile
    )


def test_component_updates_have_nowhere_to_go() -> None:
    # --disable-component-update alone still lets the updater call out.
    flags = (CONTAINERS / "chromium-background").read_text(encoding="utf-8")

    assert "--component-updater=url-source=http://127.0.0.1:1" in flags
    assert "--disable-background-networking" in flags


def test_managed_policy_turns_off_what_launch_arguments_cannot() -> None:
    policy = json.loads((CONTAINERS / "chromium-policy.json").read_text(encoding="utf-8"))

    for name in (
        "ComponentUpdatesEnabled",
        "BackgroundModeEnabled",
        "MetricsReportingEnabled",
        "BrowserNetworkTimeQueriesEnabled",
        "SearchSuggestEnabled",
        "DefaultSearchProviderEnabled",
        "DNSInterceptionChecksEnabled",  # startup lookups of random names
        "PasswordManagerEnabled",  # otherwise a login form is sent to the autofill service
        "UrlKeyedAnonymizedDataCollectionEnabled",
    ):
        assert policy[name] is False, name
    assert policy["SafeBrowsingProtectionLevel"] == 0
    assert policy["NewTabPageLocation"] == "about:blank"
