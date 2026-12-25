"""The runtime's log names what happened, never what an agent, a tool or a target said."""

from __future__ import annotations

import ast
import logging
import sys
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from strix.telemetry import logging as strix_logging


if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

PLANTED = "q7Zk2mXw9LpR4tVb8NcY"  # made up; matches no credential shape
SOURCES = Path(strix_logging.__file__).parents[1]
# What a model chooses or a tool returns, as the lines about them name it.
AGENT_TEXT = {
    "delete_reason",
    "evidence",
    "final",
    "final_output",
    "name",
    "package_name",
    "parsed_cve",
    "query",
    "reason",
    "risk_area",
    "surface",
    "target",
    "task",
    "title",
}

log = logging.getLogger("strix.some_module")


class ProviderError(Exception):
    status_code = 429


@pytest.fixture
def written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> Iterator[Callable[[], list[str]]]:
    """What reached the run's file and stderr."""
    tracked = [logging.getLogger(name) for name in strix_logging._TRACKED_ROOTS]
    saved = [(logger.handlers[:], logger.level, logger.propagate) for logger in tracked]
    for logger in tracked:
        logger.handlers = []
    monkeypatch.setattr(sys, "unraisablehook", sys.unraisablehook)
    teardown = strix_logging.setup_scan_logging(tmp_path, debug=False)
    try:
        yield lambda: [
            (tmp_path / "reconcore.log").read_text(encoding="utf-8"),
            capsys.readouterr().err,
        ]
    finally:
        teardown()
        for logger, (handlers, level, propagate) in zip(tracked, saved, strict=True):
            logger.handlers, logger.propagate = handlers, propagate
            logger.setLevel(level)


def _fails() -> None:
    raise ProviderError(f"the agent sent\n{PLANTED}")


def _with_traceback() -> None:
    log.exception("it failed")


def _as_an_argument() -> None:
    log.error("it failed: %s, %r", sys.exc_info()[1], sys.exc_info()[1])


def _as_text() -> None:
    log.error("it failed: %s", str(sys.exc_info()[1]))


@pytest.mark.parametrize("say", [_with_traceback, _as_an_argument, _as_text])
def test_a_line_names_the_exception_and_leaves_its_text_out(
    written: Callable[[], list[str]], say: Callable[[], None]
) -> None:
    try:
        _fails()
    except ProviderError:
        say()
    for shown in written():
        assert PLANTED not in shown
        assert "it failed" in shown
        assert "ProviderError(status_code=429)" in shown
        assert ("in _fails" in shown) == (say is _with_traceback)


def test_exceptions_behind_and_inside_it_are_named_too(written: Callable[[], list[str]]) -> None:
    try:
        try:
            _fails()
        except ProviderError:
            group = ExceptionGroup(PLANTED, [ValueError(PLANTED)])
            raise group from OSError(28, PLANTED)
    except ExceptionGroup:
        log.exception("it failed")
    log.error("later: %s", KeyError(PLANTED))
    for shown in written():
        assert PLANTED not in shown
        for kind in ("ExceptionGroup", "ValueError", "OSError(errno=28)", "KeyError"):
            assert f"builtins.{kind}" in shown
        assert "ProviderError" in shown


def test_a_text_that_begins_like_another_is_left_out_whole(
    written: Callable[[], list[str]],
) -> None:
    short = ValueError("the agent sent")
    long = ValueError(f"the agent sent {PLANTED}")
    long.__cause__ = short
    log.error("it failed: %s", str(long), exc_info=long)
    for shown in written():
        assert PLANTED not in shown
        assert "it failed: builtins.ValueError" in shown


def _quotes(node: ast.AST) -> Iterator[str]:
    """The agent text a logged value is made of: a variable, or a field by its key. A length
    says nothing of the text."""
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "len":
        return
    if isinstance(node, ast.Name) and node.id in AGENT_TEXT:
        yield node.id
    key = None
    if isinstance(node, ast.Subscript):
        key = node.slice
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.args:
        key = node.args[0] if node.func.attr == "get" else None
    if isinstance(key, ast.Constant) and key.value in AGENT_TEXT:
        yield str(key.value)
    for child in ast.iter_child_nodes(node):
        yield from _quotes(child)


def _quoting_lines(source: str) -> tuple[int, list[str]]:
    """How many log calls ``source`` has, and the line and text of each that quotes."""
    calls = [
        node
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "logger"
    ]
    given = [
        (call.lineno, value)
        for call in calls
        for value in [*call.args, *(keyword.value for keyword in call.keywords)]
    ]
    return len(calls), [f"{line} {text}" for line, value in given for text in _quotes(value)]


def test_no_line_quotes_what_a_model_chose() -> None:
    lines, quoted = 0, []
    # Elsewhere a logged name is a model's, a container's, a server's or a tool's.
    for part in ("agents", "core", "report", "tools"):
        for path in (SOURCES / part).rglob("*.py"):
            where = path.relative_to(SOURCES)
            if {"mcp", "proxy"} & set(where.parts):
                continue
            count, found = _quoting_lines(path.read_text(encoding="utf-8"))
            lines += count
            quoted += [f"{where}:{one}" for one in found]
    assert lines > 150, lines
    assert quoted == []


@pytest.mark.parametrize(
    "given",
    [
        "title",
        "title[:200]",
        "title.strip()",
        "str(final)[:300]",
        'f"{title[:200]}"',
        'entry["surface"]',
        'report.get("title")',
        'extra={"shown": title}',
    ],
)
def test_a_line_that_quotes_is_found(given: str) -> None:
    assert _quoting_lines(f'logger.info("it is %s", {given})')[1]


@pytest.mark.parametrize("given", ["len(title)", 'len(str(entry["surface"] or ""))', "report_id"])
def test_a_line_without_the_text_is_not(given: str) -> None:
    assert _quoting_lines(f'logger.info("it is %s", {given})') == (1, [])
