# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Class attribution agrees with the host's label table, so coverage is credited once."""

from __future__ import annotations

from strix.report.class_attribution import (
    ROE_EXCLUSION_CLASS,
    catalog_class_key,
    classes_for_risk_label,
    classes_for_row,
)


def test_query_language_injection_is_attributed_to_nosqli() -> None:
    """The host credits this label to nosqli, and a coverage check here has to agree.

    Without the alias this classifier returned no class for the label, so a Strix-side
    coverage check read nosqli as untested even where the host had recorded a row for it.
    """
    assert ROE_EXCLUSION_CLASS["QUERY_LANGUAGE_INJECTION"] == "nosqli"

    # Every spelling a row can carry: the exclusion name, the free-text label, the underscored
    # form, and a label with the trailing detail a finding adds.
    for label in (
        "QUERY_LANGUAGE_INJECTION",
        "query language injection",
        "query_language_injection",
        "Query Language Injection: MongoDB operator",
    ):
        assert classes_for_risk_label(label) == ("nosqli",), label

    # The attribution a coverage row gets, which is what the coverage check reads.
    assert "nosqli" in classes_for_row({"risk_area": "query language injection"})
    assert catalog_class_key("query language injection") == "nosqli"


def test_the_alias_credits_the_same_class_as_nosql_injection() -> None:
    """An alias that resolved to its own class would split one class's coverage in two."""
    assert classes_for_risk_label("query language injection") == classes_for_risk_label(
        "nosql injection"
    )
