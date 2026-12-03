"""The engine scrubs a fatal exception before it crosses to the control plane."""

from __future__ import annotations

import json
import logging
from typing import TYPE_CHECKING, Any

import httpx
import pytest
from openai import APIStatusError

from strix.core import runner
from strix.llm import redaction


if TYPE_CHECKING:
    from pathlib import Path


def test_sanitized_failure_redacts_message_and_preserves_type() -> None:
    exc = RuntimeError("provider rejected key sk-ant-api03-LEAK0123456789abcdef")
    out = runner._sanitized_failure(exc)
    assert isinstance(out, RuntimeError)
    assert "sk-ant-api03-LEAK0123456789abcdef" not in str(out)
    assert redaction.REDACTED in str(out)


def test_sanitized_failure_redacts_registered_literal() -> None:
    secret = "opaque-provider-literal-9f8e7d6c5b4a"  # noqa: S105 - fixture token
    redaction.register_secret(secret)
    try:
        out = runner._sanitized_failure(RuntimeError(f"auth failed for {secret}"))
        assert secret not in str(out)
    finally:
        redaction._literal_secrets.discard(secret)


def test_sanitized_failure_falls_back_for_uninstantiable_types() -> None:
    # APIStatusError cannot be rebuilt from a bare message; fall back to a
    # RuntimeError that still names the original type, with the secret gone.
    request = httpx.Request("POST", "https://api.openai.com/v1/responses")
    response = httpx.Response(401, request=request, text="bad key sk-proj-LEAK0123456789abcdef")
    exc: Any = APIStatusError("bad key sk-proj-LEAK0123456789abcdef", response=response, body=None)
    out = runner._sanitized_failure(exc)
    assert isinstance(out, RuntimeError)
    assert "sk-proj-LEAK0123456789abcdef" not in str(out)
    assert "APIStatusError" in str(out)


def test_sanitized_failure_from_none_drops_the_cause_chain() -> None:
    # The call site raises `... from None`; the stand-in itself carries no cause.
    out = runner._sanitized_failure(RuntimeError("boom"))
    assert out.__cause__ is None

    def _raise() -> None:
        raise out from None

    with pytest.raises(RuntimeError) as caught:
        _raise()
    assert caught.value.__cause__ is None
    assert caught.value.__suppress_context__ is True


def test_persisted_log_scrubs_legacy_headers_assignments_and_bare_digest(tmp_path: Path) -> None:

    path = tmp_path / "diagnostic.log"
    tag = "ab" * 32
    with path.open("w", encoding="utf-8") as stream:
        handler = logging.StreamHandler(stream)
        handler.addFilter(redaction.RedactingFilter())
        record = logging.makeLogRecord(
            {
                "msg": "X-Recon-Execution-Tag: %s\nexecution_tag=%s\nfree text %s",
                "args": ("legacy-header-sentinel", "assignment-sentinel", tag),
            }
        )
        handler.handle(record)
    text = path.read_text()
    assert text.splitlines() == [
        f"X-Recon-Execution-Tag: {redaction.REDACTED}",
        f"execution_tag={redaction.REDACTED}",
        f"free text {redaction.REDACTED}",
    ]


def test_failure_payload_scrubs_named_and_unlabelled_execution_tags() -> None:
    legacy = "c0" * 32
    exc = RuntimeError(
        f"execution_tag={legacy}\nX-Recon-Execution-Tag: {legacy}\n"
        f"diagnostic {legacy} rtag1_{legacy}"
    )
    safe = str(runner._sanitized_failure(exc))
    assert legacy not in safe
    assert safe.count(redaction.REDACTED) == 4


def test_serialized_failure_redacts_decoded_multiline_names_and_typed_tags():

    tag = "ab" * 32
    source = '{"rows":[{"execution\\u005ftag"\n:\n"legacy sentinel"}],"typed":"rtag1_' + tag + '"}'
    outgoing = str(runner._sanitized_failure(RuntimeError(source)))
    assert json.loads(outgoing) == {
        "rows": [{"execution_tag": redaction.REDACTED}],
        "typed": redaction.REDACTED,
    }


def test_diagnostic_collisions_and_prefixed_multiline_tags_are_safe():

    ambiguous = '{"execution_tag=one":1,"execution_tag=two":2}'
    assert json.loads(str(runner._sanitized_failure(RuntimeError(ambiguous)))) == redaction.REDACTED
    record = logging.makeLogRecord({"msg": 'traceback\n{"execution_tag"\n:\n"legacy sentinel"}'})
    redaction.RedactingFilter().filter(record)
    assert "legacy sentinel" not in record.getMessage()


def test_registered_literal_in_numeric_json_at_final_log_sink(tmp_path):
    path = tmp_path / "diagnostics.log"
    literal = "1234567890"
    redaction.register_secret(literal)
    try:
        with path.open("w") as stream:
            handler = logging.StreamHandler(stream)
            handler.addFilter(redaction.RedactingFilter())
            handler.handle(logging.makeLogRecord({"msg": '{"value":912345678901}'}))
            for message in ('"file missing" while reading config', "[404] resource missing"):
                handler.handle(logging.makeLogRecord({"msg": message}))
    finally:
        redaction._literal_secrets.discard(literal)
    encoded, quoted, bracketed = path.read_text().splitlines()
    assert literal not in encoded
    assert json.loads(encoded) == redaction.REDACTED
    assert quoted == '"file missing" while reading config'
    assert bracketed == "[404] resource missing"
