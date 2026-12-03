# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Storage-only client for a single authenticated, fresh writer session."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Protocol, cast
from uuid import uuid4

from agents.items import TResponseInputItem
from pydantic import TypeAdapter, ValidationError


if TYPE_CHECKING:
    from strix.core.protected_storage import ProtectedSessionStorage


_ITEM: TypeAdapter[TResponseInputItem] = TypeAdapter(TResponseInputItem)
_REQUIRED = frozenset({"add", "get", "pop", "clear", "replace", "protected_add"})


class WriterChannel(Protocol):
    """Supervisor-bound channel. Each reply comes from the same verified writer.

    The transport binds the launch and session, authenticates replies, enforces
    frame limits, and returns mutation results only after durable commit.
    """

    @property
    def capabilities(self) -> frozenset[str]: ...

    async def call(
        self, operation_id: str, operation: str, arguments: dict[str, object]
    ) -> object: ...


class StorageUnavailableError(RuntimeError):
    """The adapter cannot establish the outcome with its original writer."""


class ProtectedStorageAdapter:
    def __init__(self, channel: WriterChannel) -> None:
        if not _REQUIRED.issubset(channel.capabilities):
            raise StorageUnavailableError("writer lacks required storage operations")
        self._channel = channel
        self._available = True
        self._lock = asyncio.Lock()

    async def _call(
        self, operation: str, arguments: dict[str, object], *, max_items: int | None = None
    ) -> object:
        async with self._lock:
            if not self._available:
                raise StorageUnavailableError("writer unavailable")
            try:
                result = await self._channel.call(uuid4().hex, operation, arguments)
                if _valid_result(operation, result, max_items):
                    return result
            except BaseException as exc:
                # A lost reply or cancellation can follow a durable commit.
                self._available = False
                if not isinstance(exc, Exception):
                    raise
            self._available = False
            raise StorageUnavailableError("writer failed to acknowledge the storage operation")

    async def add_items(self, items: list[TResponseInputItem]) -> None:
        await self._call("add", {"items": items})

    async def get_items(self, limit: int | None = None) -> list[TResponseInputItem]:
        return cast(
            "list[TResponseInputItem]", await self._call("get", {"limit": limit}, max_items=limit)
        )

    async def pop_item(self) -> TResponseInputItem | None:
        return cast("TResponseInputItem | None", await self._call("pop", {}))

    async def clear_session(self) -> None:
        await self._call("clear", {})

    async def replace_protected_items(self, items: list[TResponseInputItem]) -> None:
        await self._call("replace", {"items": items})

    async def add_protected_messages(
        self, items: list[TResponseInputItem], message_ids: list[str | None]
    ) -> list[TResponseInputItem]:
        if len(items) != len(message_ids) or any(
            not isinstance(key, str) or not key for key in message_ids
        ):
            raise ValueError("each protected message requires a stable delivery ID")
        result = await self._call(
            "protected_add", {"items": items, "message_ids": message_ids}, max_items=len(items)
        )
        return cast("list[TResponseInputItem]", result)


def _valid_result(operation: str, result: object, max_items: int | None) -> bool:
    if operation in {"add", "replace", "clear"}:
        return result is None
    if operation == "pop":
        if result is None:
            return True
        items = [result]
    elif isinstance(result, list) and (max_items is None or len(result) <= max_items):
        items = result
    else:
        return False
    try:
        for item in items:
            _ITEM.validate_python(item, strict=True)
    except ValidationError:
        return False
    return True


if TYPE_CHECKING:
    _storage_adapter: type[ProtectedSessionStorage] = ProtectedStorageAdapter
