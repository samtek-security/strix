# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Keep replayed tool-call arguments valid JSON.

A model occasionally emits a tool call whose ``arguments`` string is not a
JSON object (truncated, unbalanced, empty). The call itself fails safely: the
tool reports the parse error and the run continues. But the raw string is
recorded in the session as-is, and strict OpenAI-compatible servers (vLLM,
SGLang, ...) validate every assistant tool call in the request, so from then
on each turn is rejected with ``Assistant tool call function.arguments must
be valid JSON`` and the agent can never recover. Rewriting the replayed
arguments to a JSON object that carries the original text keeps the history
valid while the model still sees what it sent.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any, cast

from openai.types.responses import ResponseFunctionToolCall


if TYPE_CHECKING:
    from collections.abc import Iterator


MALFORMED_ARGUMENTS_KEY = "malformed_arguments"


def _reject_constant(name: str) -> Any:
    raise ValueError(f"non-standard JSON constant {name}")


def _loads_strict(text: str) -> Any:
    try:
        return json.loads(text, parse_constant=_reject_constant)
    except RecursionError as exc:
        raise ValueError("arguments are nested too deeply to parse") from exc


def describe_malformed_arguments(tool_name: str, arguments: str) -> str | None:
    """Return a model-facing recovery message if ``arguments`` is not a JSON object.

    A tool call whose arguments do not parse is almost always one the stream cut
    off (the server flushed a prefix of the JSON, or the client closed early),
    so instead of the SDK's generic parse-error result the model is told the
    call never ran and must be re-issued whole.
    """
    if not arguments.strip():
        return None
    try:
        parsed = _loads_strict(arguments)
    except ValueError as exc:
        detail = str(exc)
    else:
        if isinstance(parsed, dict):
            return None
        detail = f"expected a JSON object, got {type(parsed).__name__}"
    return (
        f"{tool_name}: the tool call was not executed because its arguments were "
        f"truncated or otherwise not valid JSON ({detail}). The response was likely "
        "cut off mid-call. Re-issue the call with complete, valid JSON arguments."
    )


def describe_schema_faults(tool_name: str, arguments: str, schema: dict[str, Any]) -> str | None:
    """Name every missing or wrong field of a call the tool's schema refused, or ``None``.

    Only names and types from the schema appear, never anything the call holds.
    """
    try:
        payload = _loads_strict(arguments) if arguments.strip() else {}
    except ValueError:
        return None
    faults = list(dict.fromkeys(_schema_faults(payload, schema, schema, "")))
    if not faults:
        return None
    return (
        f"{tool_name}: the tool call was not executed. Its JSON is valid, but these fields are "
        f"not: {'; '.join(faults)}. Fix all of them and send the whole call again. "
        "Leave the other fields as they are."
    )


def _schema_faults(
    value: Any, spec: dict[str, Any], root: dict[str, Any], path: str
) -> Iterator[str]:
    spec = _resolve(spec, root)
    if isinstance(spec.get("anyOf"), list):
        yield from _variant_faults(value, spec, root, path)
        return
    if not _has_type(value, spec, root) or ("enum" in spec and value not in spec["enum"]):
        yield f"{path or 'the arguments'} must be {_expected(spec, root)}"
        return
    if isinstance(value, dict):
        properties = spec.get("properties") or {}
        extra = spec.get("additionalProperties")
        for key in spec.get("required") or ():
            if key not in value:
                wanted = _expected(properties.get(key) or {}, root)
                yield f"{_join(path, key)} is missing ({wanted})"
        for key, item in value.items():
            if key in properties:
                yield from _schema_faults(item, properties[key], root, _join(path, key))
            elif isinstance(extra, dict):
                yield from _schema_faults(item, extra, root, f"each value in {path}")
    elif isinstance(value, list) and isinstance(spec.get("items"), dict):
        for index, item in enumerate(value):
            yield from _schema_faults(item, spec["items"], root, f"{path}[{index}]")


def _variant_faults(value: Any, spec: dict[str, Any], root: dict[str, Any], path: str) -> list[str]:
    found = [list(_schema_faults(value, variant, root, path)) for variant in spec["anyOf"]]
    if not all(found):
        return []
    # The variant of the value's own type says what is wrong inside it.
    for faults, variant in zip(found, spec["anyOf"], strict=True):
        if _has_type(value, variant, root):
            return faults
    return [f"{path or 'the arguments'} must be {_expected(spec, root)}"]


def _join(path: str, key: str) -> str:
    return f"{path}.{key}" if path else key


def _resolve(spec: dict[str, Any], root: dict[str, Any]) -> dict[str, Any]:
    ref = spec.get("$ref")
    if not isinstance(ref, str):
        return spec
    return cast("dict[str, Any]", (root.get("$defs") or {}).get(ref.rsplit("/", 1)[-1]) or {})


_JSON_TYPES: dict[str, tuple[type, ...]] = {
    "string": (str,),
    "integer": (int,),
    "number": (int, float),
    "boolean": (bool,),
    "array": (list,),
    "object": (dict,),
    "null": (type(None),),
}


def _has_type(value: Any, spec: dict[str, Any], root: dict[str, Any]) -> bool:
    wanted = _JSON_TYPES.get(str(_resolve(spec, root).get("type")))
    if wanted is None:
        return True
    return isinstance(value, wanted) and (bool in wanted or not isinstance(value, bool))


def _expected(spec: dict[str, Any], root: dict[str, Any]) -> str:
    spec = _resolve(spec, root)
    if isinstance(spec.get("anyOf"), list):
        return " or ".join(_expected(variant, root) for variant in spec["anyOf"])
    if "enum" in spec:
        return "one of " + ", ".join(json.dumps(choice) for choice in spec["enum"])
    return str(spec.get("type") or "a value")


def repair_arguments(arguments: object) -> str | None:
    """Return replacement arguments a strict server accepts, or ``None`` if already valid."""
    if not isinstance(arguments, str) or not arguments.strip():
        return "{}"
    try:
        parsed = _loads_strict(arguments)
    except ValueError:
        parsed = None
    if isinstance(parsed, dict):
        return None
    return json.dumps({MALFORMED_ARGUMENTS_KEY: arguments}, ensure_ascii=False)


def repair_history_arguments(items: list[Any]) -> tuple[list[Any], bool]:
    """Rewrite function calls in a conversation history whose arguments are not a JSON object."""
    rebuilt: list[Any] = []
    changed = False

    for item in items:
        if isinstance(item, dict):
            if item.get("type") == "function_call":
                repaired = repair_arguments(item.get("arguments"))
                if repaired is not None:
                    item = {**item, "arguments": repaired}  # noqa: PLW2901
                    changed = True
        elif isinstance(item, ResponseFunctionToolCall):
            repaired = repair_arguments(item.arguments)
            if repaired is not None:
                item = item.model_copy(update={"arguments": repaired})  # noqa: PLW2901
                changed = True
        rebuilt.append(item)

    return rebuilt, changed


def repair_input(model_input: str | list[Any]) -> str | list[Any]:
    if isinstance(model_input, str):
        return model_input
    rebuilt, changed = repair_history_arguments(model_input)
    return rebuilt if changed else model_input
