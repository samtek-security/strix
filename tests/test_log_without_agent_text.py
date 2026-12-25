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
AGENT_TEXT = {"query", "title", "delete_reason", "name", "package_name", "parsed_cve", "task"}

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


def test_no_line_quotes_what_a_model_chose() -> None:
    lines, quoted = 0, []
    # Elsewhere a logged name is a model's, a container's, a server's or a tool's.
    paths = [
        p for part in ("agents", "core", "report", "tools") for p in (SOURCES / part).rglob("*.py")
    ]
    for path in (p for p in paths if p.parent.name not in {"mcp", "proxy"}):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "logger"
            ):
                continue
            lines += 1
            for arg in node.args:
                shown = arg.value if isinstance(arg, ast.Subscript) else arg
                parts = shown.values if isinstance(shown, ast.JoinedStr) else [shown]
                for part in parts:
                    value = part.value if isinstance(part, ast.FormattedValue) else part
                    if isinstance(value, ast.Name) and value.id in AGENT_TEXT:
                        quoted.append(f"{path.relative_to(SOURCES)}:{node.lineno} {value.id}")
    assert lines > 150, lines
    assert quoted == []
