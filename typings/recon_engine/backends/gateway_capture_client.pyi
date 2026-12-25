from collections.abc import Awaitable, Callable
from os import PathLike
from typing import Any

class GatewayCaptureClient:
    proof_browser: Any
    def __init__(
        self,
        exec_fn: Callable[..., Awaitable[Any]],
        *,
        gateway_pod: str,
        container: str = ...,
        replay_transport: Any = ...,
    ) -> None: ...

async def persist_gateway_coverage(scan_id: str, run_dir: str | PathLike[str]) -> str: ...
