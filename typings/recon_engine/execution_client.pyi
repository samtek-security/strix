from collections.abc import Callable
from typing import Any

class ExecutionUnavailable(Exception):  # noqa: N818  # Match the broker interface name.
    status: int
    code: str
    def __init__(self, message: str, *, status: int = ..., code: str = ...) -> None: ...

class ExecutionBounds(Exception):  # noqa: N818  # Match the broker interface name.
    ...

class ExecutionConflict(Exception):  # noqa: N818  # Match the broker interface name.
    code: str
    def __init__(self, message: str, *, code: str = ...) -> None: ...

class ExecutionStale(Exception):  # noqa: N818  # Match the broker interface name.
    status: int
    code: str
    def __init__(self, message: str, *, status: int = ..., code: str = ...) -> None: ...

class AgentExecutionClient:
    def __init__(
        self,
        engagement_id: str,
        token: str,
        owner: str,
        base_url: str | None = ...,
        *,
        _urlopen: Callable[..., Any] | None = ...,
    ) -> None: ...
