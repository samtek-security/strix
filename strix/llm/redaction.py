# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Enclave redaction for engine telemetry.

Recon runs each engagement inside a FedRAMP-High boundary where a provider
secret must not reach disk. A secret can escape three ways, and this module
closes all three:

* **The log file / stderr.** Anything written to ``reconcore.log`` -
  ``_log_line_sink``, a provider failure logged with ``logger.exception`` in
  the agent run loop, a sink that raised - can carry an exception message or a
  full traceback that echoes a key. :class:`RedactingFilter`, attached to every
  scan/console handler, scrubs the final formatted record (merged args and
  folded traceback) whatever logger produced it.
* **The structured request-log event.** The run.json timing sink and any
  deployment sink receive an :class:`~strix.llm.request_log.LlmRequestEvent`.
  :func:`enclave_safe`, applied once at :func:`strix.llm.request_log.emit`,
  scrubs its free-form fields (message, headers, details, ids) on the delivered
  copy. Event construction stays faithful so the capture layer is still
  testable as written.
* **The agent's failure reason.** ``failure_text`` feeds ``set_status`` and is
  snapshotted to disk and surfaced to the control plane; it is scrubbed at the
  source with :func:`redact_text`.
* **The agent coordinator's resume snapshot.** ``AgentCoordinator.snapshot()``
  writes agent-controlled free text (a spawned agent's name and task, and
  inter-agent mailbox messages, which the agent tools explicitly invite for
  sharing a discovered credential) to ``agents.json`` on every status change.
  :func:`redact_structure` scrubs that copy before it is serialized, leaving
  the coordinator's own in-memory state untouched so a live agent still acts
  on the real value.

Scrubbing keeps the operator's triage handles (error type, status code,
provider request id) and follows the "class names only" rule the rest of Recon
telemetry already keeps. A registered literal (the configured api_key, the
subscription-backend access token) is redacted even when it matches no shape.
"""

from __future__ import annotations

import contextlib
import json
import logging
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import replace
from typing import TYPE_CHECKING, Any, cast


if TYPE_CHECKING:
    from strix.llm.request_log import LlmRequestEvent


REDACTED = "[redacted]"

_LITELLM_HEADER_PREFIX = "llm_provider-"

# Field and header names whose value is a credential or session token. Checked
# after normalizing: lowercase, strip a ``llm_provider-`` prefix, ``_`` -> ``-``.
_SENSITIVE_NAMES: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "www-authenticate",
        "cookie",
        "set-cookie",
        "api-key",
        "apikey",
        "x-api-key",
        "x-recon-execution-tag",
        "execution-tag",
        "x-goog-api-key",
        "x-goog-iam-authorization-token",
        "openai-api-key",
        "anthropic-api-key",
        "x-amz-security-token",
        "x-amzn-authorization",
        "access-token",
        "refresh-token",
        "id-token",
        "client-secret",
        "secret-key",
        "password",
        "passwd",
        "secret",
        "token",
    }
)

# A credential-bearing header in free text owns the rest of its line: a Cookie
# or Authorization value can hold several ``;``-separated secrets, so redact
# through end of line rather than stop at the first delimiter.
_CRED_HEADER_LINE_RE = re.compile(
    r"(?i)(?P<k>\b(?:set-cookie|cookie|authorization|proxy-authorization|x-recon-execution-tag)\b)"
    # Spaces/tabs only, so the separator never jumps to the next log line.
    r"(?P<sep>['\"]?[ \t]*[:=][ \t]*)"
    r"(?P<v>[^\r\n]+)"
)

# Other credential assignments inside free text: ``name: value`` / ``name=value``.
# The ``Bearer``/``Basic`` schemes are swallowed so the token after them is
# consumed, not stranded. A single or double quote may wrap the key or value
# (JSON and Python-dict reprs).
_ASSIGNMENT_RE = re.compile(
    r"(?i)(?P<k>\b(?:x-api-key|x-goog-api-key|x-amz-security-token|api[-_]?key|"
    r"access[-_]?token|refresh[-_]?token|id[-_]?token|client[-_]?secret|"
    r"execution[-_]tag|secret[-_]?key|password|passwd|secret|token)\b)"
    r"(?P<sep>['\"]?[ \t]*[:=][ \t]*['\"]?)"
    r"(?P<v>(?:bearer[ \t]+|basic[ \t]+)?[^\s,;\"']+)"
)

# Provider secret shapes. A left boundary keeps ``sk-`` out of ordinary words
# (``task-scheduling``, ``risk-level`` - the ``sk`` there follows a letter) while
# still catching an embedded key (``resp-sk-...``). The ``Bearer``/``Basic``
# lookaheads require a digit or punctuation so ``Bearer authentication required``
# survives.
_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?<![A-Za-z0-9/_])sk-(?:ant-|proj-)?[A-Za-z0-9_-]{8,}"),  # OpenAI/Anthropic
    re.compile(r"(?<![A-Za-z0-9/_])AIza[A-Za-z0-9_-]{10,}"),  # Google API key
    re.compile(r"(?<![A-Za-z0-9/_])ya29\.[A-Za-z0-9_-]{10,}"),  # Google OAuth token
    re.compile(r"(?<![A-Za-z0-9/_])A(?:KIA|SIA)[A-Z0-9]{12,}"),  # AWS access key id
    re.compile(r"(?<![A-Za-z0-9/_])gh[pousr]_[A-Za-z0-9]{20,}"),  # GitHub token
    re.compile(r"(?<![A-Za-z0-9/_])xox[baprs]-[A-Za-z0-9-]{10,}"),  # Slack token
    re.compile(r"(?i)\bbearer\s+(?=[A-Za-z0-9._~+/=-]*[0-9._/=+])[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"(?i)\bbasic\s+(?=[A-Za-z0-9+/]*[0-9+/=])[A-Za-z0-9+/]{8,}={0,2}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}"),  # JWT
)

# Exact literal secrets registered at config time (the configured api_key, the
# subscription-backend access token), redacted even when they match no shape.
_literal_secrets: set[str] = set()
BARE_EXECUTION_DIGEST = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")
_EXECUTION_TAG = re.compile(r"rtag1_[0-9a-f]{64}")


def redact_execution_tags(text: str) -> str:
    return _EXECUTION_TAG.sub(REDACTED, text)


_LEGACY_TAG_ASSIGNMENT = re.compile(
    r"""(?i)(?P<prefix>\b(?:x-recon-execution-tag|execution[-_]tag)\b['"]?[ \t]*[:=][ \t]*['"]?)"""
    r"""[^\s,;"']+"""
)


def is_execution_tag_name(key: str) -> bool:
    return _normalize_name(key) in {"x-recon-execution-tag", "execution-tag"}


def redact_storage_tags(text: str, *, redact_bare: bool = True) -> str:
    text = _LEGACY_TAG_ASSIGNMENT.sub(lambda m: m["prefix"] + REDACTED, text)
    text = redact_execution_tags(text)
    return BARE_EXECUTION_DIGEST.sub(REDACTED, text) if redact_bare else text


def register_secret(value: object) -> None:
    """Register an exact secret for redaction.

    Short values are ignored: a one- or two-character "key" would redact
    ordinary text wholesale and leak nothing worth hiding.

    Invariant this call site relies on: a registered secret must not
    contain a quote, backslash, or control character. ``_scrub_literals``
    only checks a secret's raw and canonically JSON-escaped forms
    (``json.dumps(secret)[1:-1]``), not every other valid-but-noncanonical
    JSON escape spelling of the same bytes (e.g. ``\\u0070`` for a plain
    "p"); that bypass stays theoretical only because every secret actually
    registered today (broker tokens, provider API keys) is an opaque
    alphanumeric/base64-shaped string with nothing in it that JSON would
    ever need to escape. If a future caller ever registers a secret that
    does contain one of those characters, this bypass becomes live.
    """
    if isinstance(value, str) and len(value.strip()) >= 8:
        _literal_secrets.add(value.strip())


def _normalize_name(key: object) -> str:
    return str(key).lower().removeprefix(_LITELLM_HEADER_PREFIX).replace("_", "-").strip()


def is_sensitive_name(name: object) -> bool:
    """True when a header/field named ``name`` carries a credential or token."""
    return _normalize_name(name) in _SENSITIVE_NAMES


def _scrub_literals(text: str) -> str:
    """Replace every registered literal, in both its raw and JSON-escaped
    forms.

    A secret containing a quote, backslash, control character, or
    non-ASCII character comes out differently once embedded in a serialized
    JSON blob (e.g. an ``arguments``/``output`` string that failed to parse
    as JSON, so there is no decoded value to redact instead - see
    :func:`_redact_literal_json_string`). Searching only the raw form misses
    that encoded occurrence entirely, leaving a fully reconstructable secret
    on disk.
    """
    for secret in _literal_secrets:
        if secret in text:
            text = text.replace(secret, REDACTED)
        escaped = json.dumps(secret)[1:-1]
        if escaped != secret and escaped in text:
            text = text.replace(escaped, REDACTED)
    return redact_execution_tags(text)


def redact_text(text: str) -> str:
    """Replace every registered literal, credential assignment, and secret shape."""
    if not text:
        return text
    text = _scrub_literals(text)
    text = _CRED_HEADER_LINE_RE.sub(lambda m: f"{m.group('k')}{m.group('sep')}{REDACTED}", text)
    text = _ASSIGNMENT_RE.sub(lambda m: f"{m.group('k')}{m.group('sep')}{REDACTED}", text)
    for pattern in _SECRET_PATTERNS:
        text = pattern.sub(REDACTED, text)
    return text


def _escaped_tag(text: str, *, redact_bare: bool) -> bool:
    """Inspect escape spellings for credentials without modifying benign prose."""
    for _ in range(8):
        decoded = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m[1], 16)), text)
        if decoded == text:
            return False
        if redact_storage_tags(decoded, redact_bare=redact_bare) != decoded:
            return True
        if "execution_tag" in decoded.lower() or "execution-tag" in decoded.lower():
            return True
        text = decoded
    return True


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("ambiguous JSON fields")
    return fields


def _invalid_json_constant(_token: str) -> Any:
    raise ValueError("non-finite JSON number")


def _serialized(text: str) -> bool:
    stripped = text.lstrip()
    if stripped == REDACTED:
        return False
    if stripped.startswith('"'):
        try:
            _, end = json.JSONDecoder().raw_decode(stripped)
        except ValueError:
            return True
        return not (stripped[end : end + 1].isspace() and stripped[end:].strip())
    if stripped.startswith("{"):
        return True
    # Bracketed diagnostic labels can also be numeric, e.g. [404].
    return stripped.startswith("[") and not re.match(r"^\[[^\[\]{}\r\n]+\]\s+\S", stripped)


def _scrub_json(text: str, *, redact_bare: bool) -> str:
    changed_number = False

    def number(token: str) -> str | float | int:
        nonlocal changed_number
        if redact_bare and BARE_EXECUTION_DIGEST.search(token):
            changed_number = True
            return REDACTED
        if not any(c in token for c in ".eE"):
            return int(token)
        value = float(token)
        if not math.isfinite(value):
            raise ValueError("unrepresentable JSON number")
        return value

    try:
        decoded = json.loads(
            text,
            object_pairs_hook=_unique_fields,
            parse_int=number,
            parse_float=number,
            parse_constant=_invalid_json_constant,
        )
        safe = scrub_storage_item(decoded, redact_bare=redact_bare)
        if changed_number or safe != decoded:
            return json.dumps(safe, allow_nan=False)
    except (ValueError, RecursionError, OverflowError):
        return json.dumps(REDACTED)
    else:
        return text


_EMBEDDED_TAG_FIELD = re.compile(r"""(?i)["'](?:execution[-_]tag|x-recon-execution-tag)["']\s*:""")


def _scrub_storage_text(value: str, *, redact_bare: bool) -> str:
    if _serialized(value):
        return _scrub_json(value, redact_bare=redact_bare)
    if _escaped_tag(value, redact_bare=redact_bare) or _EMBEDDED_TAG_FIELD.search(value):
        return REDACTED
    return redact_storage_tags(value, redact_bare=redact_bare)


def scrub_storage_item(value: Any, *, redact_bare: bool) -> Any:
    """Inspect decoded field names and values before persistence."""
    if isinstance(value, str):
        return _scrub_storage_text(value, redact_bare=redact_bare)
    if redact_bare and isinstance(value, int) and 10**63 <= abs(value) < 10**64:
        return REDACTED
    if isinstance(value, list):
        return [scrub_storage_item(item, redact_bare=redact_bare) for item in value]
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            clean = scrub_storage_item(key, redact_bare=redact_bare)
            if clean in result:
                raise ValueError("credential redaction would overwrite a session field")
            result[clean] = (
                REDACTED
                if is_execution_tag_name(key)
                else scrub_storage_item(item, redact_bare=redact_bare)
            )
        return result
    return value


def redact_diagnostic(text: str) -> str:
    """Scrub credentials before persisting a diagnostic, including unlabelled legacy tags."""
    if _serialized(text):
        if any(secret in text for secret in _literal_secrets):
            return json.dumps(REDACTED)
        try:
            scrubbed = _scrub_json(text, redact_bare=True)
            decoded = json.loads(scrubbed)
            return json.dumps(redact_structure_json_aware(decoded), allow_nan=False)
        except (ValueError, RecursionError, OverflowError):
            return json.dumps(REDACTED)
    if _EMBEDDED_TAG_FIELD.search(text):
        return json.dumps(REDACTED)
    if _escaped_tag(text, redact_bare=True):
        return REDACTED
    return BARE_EXECUTION_DIGEST.sub(REDACTED, redact_text(text))


def _dedupe_key(key: str, out: dict[Any, Any]) -> str:
    """Return ``key`` unchanged, or a disambiguated variant if ``key`` is
    already in ``out``.

    Two different original keys can redact to the same placeholder (each
    entirely a different registered secret, or each matching the same
    shape pattern); overwriting one under the shared key would silently
    drop its value, which is exactly the fidelity this redaction exists to
    protect.
    """
    if key not in out:
        return key
    suffix = 2
    candidate = f"{key}#{suffix}"
    while candidate in out:
        suffix += 1
        candidate = f"{key}#{suffix}"
    return candidate


def _redact_value(value: Any, depth: int) -> Any:
    """Recursively redact every string leaf and credential-named field in
    ``value`` - used for arbitrary nested data with no fixed shape (unlike
    :func:`enclave_safe`'s other fields, which know their own exact type).
    """
    if isinstance(value, str):
        return redact_text(value)
    if value is None or isinstance(value, bool | int | float) or depth >= 8:
        return value
    if isinstance(value, Mapping):
        out: dict[Any, Any] = {}
        for key, item in cast("Mapping[Any, Any]", value).items():
            safe_key = redact_text(key) if isinstance(key, str) else key
            if isinstance(safe_key, str):
                safe_key = _dedupe_key(safe_key, out)
            if is_sensitive_name(key):
                out[safe_key] = REDACTED
            else:
                out[safe_key] = _redact_value(item, depth + 1)
        return out
    if isinstance(value, Sequence | set | frozenset):
        return [_redact_value(item, depth + 1) for item in cast("Sequence[Any]", value)]
    return value


def redact_structure(value: Any) -> Any:
    """Scrub secrets from every string inside a JSON-like dict/list/str value.

    Shape-based only, like :func:`redact_text`: a credential-shaped or
    credential-named value is replaced, ordinary prose (a target hostname, a
    plain discovered password with no recognizable shape) survives. Used for
    persisted agent state where a whole free-form structure, not one message
    string, needs scrubbing before it reaches disk.
    """
    return _redact_value(value, 0)


def _safe_json_loads(text: str) -> Any:
    """Parse ``text`` as JSON, or ``None`` if it isn't - including inputs
    CPython's own parser refuses (too deeply nested, an integer with too
    many digits). Those are still just ordinary text to redact as a string,
    not a reason to abort the write a secret may be waiting in.
    """
    with contextlib.suppress(json.JSONDecodeError, TypeError, ValueError, RecursionError):
        return json.loads(text)
    return None


def _redact_json_string_shape_aware(text: str, depth: int) -> str:
    parsed = _safe_json_loads(text) if depth < 8 else None
    if isinstance(parsed, dict | list):
        return json.dumps(_redact_value_json_aware(parsed, depth + 1))
    if isinstance(parsed, str):
        # The decoded value, not the still-escaped source text: a secret
        # containing a quote or backslash only matches shape patterns in its
        # raw form, which the JSON encoding of this very string hid.
        return json.dumps(redact_text(parsed))
    return redact_text(text)


def _redact_value_json_aware(value: Any, depth: int) -> Any:
    if isinstance(value, str):
        return _redact_json_string_shape_aware(value, depth)
    if value is None or isinstance(value, bool | int | float):
        return value
    # A compound value past the depth cutoff is never returned as-is: unlike
    # a scalar, it could still hold a secret in an unvisited leaf, and
    # "stop descending" must not mean "stop redacting."
    if depth >= 8:
        return REDACTED
    if isinstance(value, Mapping):
        out: dict[Any, Any] = {}
        for key, item in cast("Mapping[Any, Any]", value).items():
            safe_key = redact_text(key) if isinstance(key, str) else key
            if isinstance(safe_key, str):
                safe_key = _dedupe_key(safe_key, out)
            if is_sensitive_name(key):
                out[safe_key] = REDACTED
            else:
                out[safe_key] = _redact_value_json_aware(item, depth + 1)
        return out
    if isinstance(value, Sequence | set | frozenset):
        return [_redact_value_json_aware(item, depth + 1) for item in cast("Sequence[Any]", value)]
    return value


def redact_structure_json_aware(value: Any) -> Any:
    """Like :func:`redact_structure`, but a string leaf that itself parses as
    JSON is redacted as structured data and re-serialized, not scrubbed as
    opaque text.

    A persisted session item's ``arguments``/``output`` fields are often a
    JSON-encoded blob, not already-parsed data. Running the plain-text
    scrubbers over that blob risks corrupting its syntax: a credential-header
    match in :data:`_CRED_HEADER_LINE_RE` consumes text "to end of line" by
    design (a ``Cookie`` value can hold several ``;``-separated secrets), but
    a single-line JSON blob has no internal line breaks, so that consumes
    everything after the match - the rest of the object, not just one field.
    Parsing first and redacting the structure avoids that.
    """
    return _redact_value_json_aware(value, 0)


def redact_literals_only(text: str) -> str:
    """Replace only the exact registered literals in ``text`` - nothing
    shape-based, no credential-header or assignment matching.

    Safe to run even over target-sourced content that must otherwise stay
    untouched: an exact literal match is Recon's own registered credential by
    construction, not a shape a target's own secret could coincidentally
    share, so there is no ambiguity to weigh here the way there is for
    :func:`redact_text`'s other three layers. A plain substring replace can't
    corrupt surrounding JSON (unlike the shape-based layer): it never
    consumes anything beyond the literal itself.
    """
    if not text:
        return text
    return _scrub_literals(text)


_LITERAL_REDACTION_MAX_DEPTH = 64
REDACTED_SUBTREE = "[redacted-subtree]"


def _duplicate_key_count(text: str) -> int | None:
    """Count repeated object members in ``text`` (``None`` if it won't parse).

    ``json.loads`` keeps the last of a repeated member, so a plain parse hides
    exactly the collision a placeholder replacement can create.
    """
    repeats = 0

    def count(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        nonlocal repeats
        keys = [k for k, _ in pairs]
        repeats += len(keys) - len(set(keys))
        return dict(pairs)

    with contextlib.suppress(json.JSONDecodeError, TypeError, ValueError, RecursionError):
        json.loads(text, object_pairs_hook=count)
        return repeats
    return None


def _scrub_literals_no_new_duplicates(text: str) -> str | None:
    """Blind-scrub ``text`` unless that creates a repeated object member.

    Two different registered secrets used as sibling keys both become the same
    placeholder; the reparse then keeps one value and silently drops the other.
    Returns ``None`` when the scrub would do that, or when the result is no
    longer parseable JSON.
    """
    scrubbed = _scrub_literals(text)
    if scrubbed == text:
        return text
    before = _duplicate_key_count(text)
    after = _duplicate_key_count(scrubbed)
    if before is None or after is None or after > before:
        return None
    return scrubbed


def _scrub_truncated_subtree(value: Any) -> tuple[Any, bool]:
    """Redact literals in a subtree the depth-bounded walk did not visit.

    Same rules as the walk (keys deduplicated with :func:`_dedupe_key`) but
    with no depth bound and no JSON-string re-parsing. A subtree too deep for
    the interpreter becomes :data:`REDACTED_SUBTREE`: fail closed, and visible.
    """
    try:
        return _scrub_subtree_inner(value)
    except RecursionError:
        return REDACTED_SUBTREE, True


def _scrub_subtree_string(value: str) -> str:
    """Scrub one string inside a truncated subtree.

    A string that is itself a JSON object or array gets the same collision
    care as the outer text: a plain replace could merge two secret keys.
    """
    parsed = _safe_json_loads(value)
    if isinstance(parsed, str):
        # A JSON string wrapping JSON: decode, scrub the inner text with the
        # same care, and re-encode.
        inner = _scrub_subtree_string(parsed)
        return json.dumps(inner) if inner != parsed else redact_literals_only(value)
    if parsed is None and value.lstrip()[:1] in ("{", "["):
        # Looks like JSON that CPython would not parse (a huge integer, extreme
        # nesting). Its keys cannot be checked for collisions, so a change
        # means the value is replaced rather than risk merging two keys.
        scrubbed = redact_literals_only(value)
        return scrubbed if scrubbed == value else REDACTED_SUBTREE
    if not isinstance(parsed, dict | list):
        return redact_literals_only(value)
    rebuilt, _ = _scrub_subtree_inner(parsed)
    # A text-level replace keeps the caller's formatting and repeated members,
    # but is trusted only when it parses to what the structural scrub made: it
    # cannot see a collision inside a nested JSON string.
    safe = _scrub_literals_no_new_duplicates(value)
    if safe is not None and _safe_json_loads(safe) == rebuilt:
        return safe
    if _duplicate_key_count(value):
        return REDACTED_SUBTREE
    safe_rebuilt = _scrub_literals_no_new_duplicates(json.dumps(rebuilt))
    return safe_rebuilt if safe_rebuilt is not None else REDACTED_SUBTREE


def _scrub_subtree_inner(value: Any) -> tuple[Any, bool]:
    if isinstance(value, str):
        scrubbed = _scrub_subtree_string(value)
        return scrubbed, scrubbed != value
    if isinstance(value, Mapping):
        out: dict[Any, Any] = {}
        changed = False
        for key, item in value.items():
            new_key = key
            if isinstance(key, str):
                new_key = redact_literals_only(key)
                changed = changed or new_key != key
                new_key = _dedupe_key(new_key, out)
            new_item, item_changed = _scrub_subtree_inner(item)
            changed = changed or item_changed
            out[new_key] = new_item
        return out, changed
    if isinstance(value, Sequence | set | frozenset):
        results = [_scrub_subtree_inner(item) for item in cast("Sequence[Any]", value)]
        return [r for r, _ in results], any(c for _, c in results)
    return value, False


def _scrub_truncated_result(
    text: str, candidate: str, parsed: Any, redacted: Any, depth: int
) -> tuple[str, bool]:
    # Scrub the original text first so repeated members the caller sent
    # survive. That is only trusted when it parses to what the structural
    # walk produced: a text-level replace cannot see a collision inside a
    # nested JSON string, or a literal that is double-encoded in one.
    scrubbed_text = _scrub_literals_no_new_duplicates(text)
    if scrubbed_text is not None and _safe_json_loads(scrubbed_text) == redacted:
        return scrubbed_text, scrubbed_text != text
    if _duplicate_key_count(text):
        # Reserializing would drop the caller's repeated member without a
        # trace, so the whole value becomes the marker instead.
        return json.dumps(REDACTED_SUBTREE), True
    scrubbed_safe = _scrub_literals_no_new_duplicates(candidate)
    if scrubbed_safe is not None:
        return scrubbed_safe, scrubbed_safe != text
    marked, _, _ = _redact_literals_in_structure(parsed, depth + 1, mark_truncated=True)
    fallback = _scrub_literals_no_new_duplicates(json.dumps(marked))
    return (fallback if fallback is not None else json.dumps(REDACTED_SUBTREE)), True


def _redact_literal_json_string(text: str, depth: int) -> tuple[str, bool]:
    # Parse first when possible: a registered literal containing a quote,
    # backslash, control character, or non-ASCII character comes out
    # JSON-escaped once embedded in a serialized blob, so a plain substring
    # search against the escaped text would never match the literal as
    # registered and the secret would survive intact. Redacting the decoded
    # value and re-serializing sidesteps that - but only when something
    # actually changed: reserializing unconditionally would silently drop
    # duplicate keys and renormalize number/non-ASCII formatting even when
    # there was nothing to redact, corrupting target evidence that must
    # survive byte-for-byte.
    #
    # Deliberately not "try a raw substring replace first, fall back to
    # parsing": a secret used as a JSON object key (round 4's finding) can
    # only be deduplicated against a same-placeholder collision inside the
    # structural walk, which knows it is rewriting a key, not a value. A
    # direct substring replace on raw text has no such notion and would
    # recreate the exact collision the dedup helper exists to prevent.
    parsed = _safe_json_loads(text) if depth < _LITERAL_REDACTION_MAX_DEPTH else None
    if isinstance(parsed, dict | list):
        redacted, changed, truncated = _redact_literals_in_structure(parsed, depth + 1)
        candidate = json.dumps(redacted) if changed else text
        # json.loads collapses a repeated JSON object member to its last
        # occurrence, so an earlier, shadowed member's secret was never visited
        # by the walk. A final text-level scrub catches it. With no truncated
        # subtree that scrub is the established behavior. With one, it must not
        # create a repeated member, and when it would, the truncated subtrees
        # are replaced by a visible marker instead of dropping a value.
        if not truncated:
            scrubbed = _scrub_literals(candidate)
            if changed:
                return scrubbed, True
            return (scrubbed, True) if scrubbed != text else (text, False)
        return _scrub_truncated_result(text, candidate, parsed, redacted, depth)
    if isinstance(parsed, str):
        redacted_str = redact_literals_only(parsed)
        return (json.dumps(redacted_str), True) if redacted_str != parsed else (text, False)
    redacted_text = redact_literals_only(text)
    return redacted_text, redacted_text != text


def _handle_depth_cutoff(value: Any, mark_truncated: bool) -> tuple[Any, bool, bool]:
    if not isinstance(value, Mapping | Sequence | set | frozenset):
        return value, False, False
    if mark_truncated:
        return REDACTED_SUBTREE, True, True
    scrubbed, changed = _scrub_truncated_subtree(value)
    return scrubbed, changed, True


def _redact_string_in_walk(value: str, depth: int, mark_truncated: bool) -> tuple[Any, bool, bool]:
    if depth < _LITERAL_REDACTION_MAX_DEPTH:
        text, text_changed = _redact_literal_json_string(value, depth)
        return text, text_changed, False
    # No further parsing past the bound, but the string may still be JSON
    # carrying two secret keys, so it gets the collision-safe scrub.
    if mark_truncated and isinstance(_safe_json_loads(value), dict | list):
        return REDACTED_SUBTREE, True, True
    try:
        scrubbed = _scrub_subtree_string(value)
    except RecursionError:
        scrubbed = REDACTED_SUBTREE
    return scrubbed, scrubbed != value, True


def _redact_literals_in_structure(
    value: Any, depth: int, *, mark_truncated: bool = False
) -> tuple[Any, bool, bool]:
    """Redact ``value`` for exact registered literals; returns ``(result,
    changed, truncated)``. ``changed`` lets a JSON-encoded string caller keep
    its exact original text when nothing was redacted inside it. ``truncated``
    reports that a subtree past the depth bound was scrubbed by
    :func:`_scrub_truncated_subtree` (or, with ``mark_truncated``, replaced by
    :data:`REDACTED_SUBTREE`) rather than walked.
    """
    if isinstance(value, str):
        return _redact_string_in_walk(value, depth, mark_truncated)
    # Unlike the shape-based cutoff, this never falls back to a blunt
    # REDACTED past the limit: this function runs on raw-carrier tool data
    # that must never be destroyed, only have an exact Recon literal removed.
    # A cutoff still exists purely as a recursion-safety bound, so it is set
    # far past any depth real HTTP/shell/MCP data plausibly nests at (a
    # pathologically deep structure stops getting scanned, but is returned
    # intact rather than redacted away).
    if value is None or isinstance(value, bool | int | float):
        return value, False, False
    if depth >= _LITERAL_REDACTION_MAX_DEPTH:
        return _handle_depth_cutoff(value, mark_truncated)
    if isinstance(value, Mapping):
        out: dict[Any, Any] = {}
        changed = False
        truncated = False
        for key, item in cast("Mapping[Any, Any]", value).items():
            new_key = key
            if isinstance(key, str):
                new_key = redact_literals_only(key)
                changed = changed or new_key != key
                new_key = _dedupe_key(new_key, out)
            new_item, item_changed, item_truncated = _redact_literals_in_structure(
                item, depth + 1, mark_truncated=mark_truncated
            )
            changed = changed or item_changed
            truncated = truncated or item_truncated
            out[new_key] = new_item
        return out, changed, truncated
    if isinstance(value, Sequence | set | frozenset):
        results = [
            _redact_literals_in_structure(item, depth + 1, mark_truncated=mark_truncated)
            for item in cast("Sequence[Any]", value)
        ]
        return (
            [r for r, _, _ in results],
            any(c for _, c, _ in results),
            any(t for _, _, t in results),
        )
    return value, False, False


def redact_literals_in_structure(value: Any) -> Any:
    """Recursively replace exact registered literals through ``value``,
    leaving shapes, header names, and all other content - including
    target-sourced data - untouched. See :func:`redact_literals_only`.

    When ``value`` is (or contains) a JSON-encoded string with no registered
    literal anywhere inside it, that exact original text is returned
    unchanged rather than a reformatted reserialization - duplicate keys,
    number formatting, and non-ASCII escaping all survive byte-for-byte.
    """
    redacted, _, _ = _redact_literals_in_structure(value, 0)
    return redacted


def _redact_headers(headers: Mapping[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, value in headers.items():
        safe_key = redact_text(key) if isinstance(key, str) else key
        if isinstance(safe_key, str):
            safe_key = _dedupe_key(safe_key, out)
        if _normalize_name(key) in _SENSITIVE_NAMES:
            out[safe_key] = REDACTED
        elif isinstance(value, str):
            out[safe_key] = redact_text(value)
        else:
            out[safe_key] = value
    return out


def enclave_safe(event: LlmRequestEvent) -> LlmRequestEvent:
    """Return a copy of ``event`` with every free-form field scrubbed of secrets.

    Fails closed: if scrubbing raises, the free-form fields are dropped rather
    than delivered raw. Scalar telemetry (status, timing, sizes, tokens, cost)
    and the error type (a class name) are never touched.
    """
    try:
        changed: dict[str, Any] = {}
        if event.error_message is not None:
            changed["error_message"] = redact_text(event.error_message)
        if event.response_headers:
            changed["response_headers"] = _redact_headers(event.response_headers)
        if event.details:
            changed["details"] = _redact_value(event.details, 0)
        if event.provider_request_id:
            changed["provider_request_id"] = redact_text(event.provider_request_id)
        if event.response_id:
            changed["response_id"] = redact_text(event.response_id)
        if event.finish_reason:
            changed["finish_reason"] = redact_text(event.finish_reason)
        if not changed:
            return event
        return replace(event, **changed)
    except Exception:  # noqa: BLE001 - fail closed: never deliver an unredacted event
        return replace(
            event,
            error_message=REDACTED,
            response_headers=None,
            details=None,
            provider_request_id=None,
            response_id=None,
            finish_reason=None,
        )


class RedactingFilter(logging.Filter):
    """Scrub secrets from every record a handler writes, whatever its source.

    Merges args into the message, folds any traceback/stack into it, scrubs the
    result, and clears ``exc_info`` so the handler cannot re-append the raw
    traceback. Fails closed: a redaction error drops the record's text rather
    than writing it raw.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
            if record.exc_info:
                message = f"{message}\n{logging.Formatter().formatException(record.exc_info)}"
            if record.stack_info:
                message = f"{message}\n{record.stack_info}"
            record.msg = redact_diagnostic(message)
            record.args = ()
            record.exc_info = None
            record.exc_text = None
            record.stack_info = None
        except Exception:  # noqa: BLE001 - fail closed: never write an unredacted record
            record.msg = "[log record redaction failed]"
            record.args = ()
            record.exc_info = None
            record.exc_text = None
            record.stack_info = None
        return True
