# Added by Samtek for Recon. See NOTICE.
"""A direct ``os.environ`` write must not outlive its test.

The two tests run in file order: the first leaks, the second looks.
"""

from __future__ import annotations

import os
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    import pytest


_ADDED = "STRIX_TEST_LEAKED_ADDITION"
_CHANGED = "TERM"


def test_leaks_directly_into_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    os.environ[_ADDED] = "1"
    os.environ[_CHANGED] = "leaked"
    # monkeypatch records the leaked value as the one to put back.
    monkeypatch.setenv(_ADDED, "2")


def test_the_next_test_sees_none_of_it() -> None:
    assert _ADDED not in os.environ
    assert os.environ[_CHANGED] != "leaked"
