# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Storage-only client for a single authenticated, fresh writer session."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Iterator
from typing import TYPE_CHECKING, Protocol, cast
from uuid import uuid4

from agents.items import TResponseInputItem
from pydantic import TypeAdapter


if TYPE_CHECKING:
    from strix.core.protected_storage import ProtectedSessionStorage


logger = logging.getLogger(__name__)
_ITEM: TypeAdapter[TResponseInputItem] = TypeAdapter(TResponseInputItem)
_MAX_PROVIDER_DEPTH = 16
_REQUIRED = frozenset({"add", "get", "pop", "clear", "replace", "protected_add"})


class WriterChannel(Protocol):
    """Supervisor-bound channel. Each reply comes from the same verified writer.

    The transport binds the launch and session, authenticates replies, enforces
    frame limits, and returns mutation results only after durable commit.
    protected_add acknowledges each inserted record with {delivery_id, item}.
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
        self,
        operation: str,
        arguments: dict[str, object],
        *,
        max_items: int | None = None,
        delivery_ids: tuple[str, ...] = (),
    ) -> object:
        async with self._lock:
            if not self._available:
                raise StorageUnavailableError("writer unavailable")
            try:
                result = await self._channel.call(uuid4().hex, operation, arguments)
                return _checked_result(operation, result, max_items, delivery_ids)
            except BaseException as exc:
                # A lost reply or cancellation can follow a durable commit. Every failure after the
                # call starts is an unknown outcome, even a writer's refusal that changed nothing,
                # because the channel does not yet mark a reply as a clean refusal.
                self._available = False
                if not isinstance(exc, Exception):
                    raise
                # The exception text can hold item content, so only its type is logged.
                logger.warning(
                    "protected storage operation %s failed: %s", operation, type(exc).__name__
                )
                raise StorageUnavailableError(
                    "writer failed to acknowledge the storage operation"
                ) from None

    async def add_items(self, items: list[TResponseInputItem]) -> None:
        await self._call("add", {"items": items})

    async def get_items(self, limit: int | None = None) -> list[TResponseInputItem]:
        if limit is not None and limit < 0:
            raise ValueError("read limit must be nonnegative")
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
        self, items: list[TResponseInputItem], message_ids: list[str]
    ) -> list[TResponseInputItem]:
        if len(items) != len(message_ids) or any(
            not isinstance(key, str) or not key for key in message_ids
        ):
            raise ValueError("each protected message requires a stable delivery ID")
        ids = tuple(message_ids)
        result = await self._call(
            "protected_add", {"items": items, "message_ids": list(ids)}, delivery_ids=ids
        )
        return cast("list[TResponseInputItem]", result)


def _materialize(value: object) -> object:
    # SDK Iterable fields validate their members only when consumed.
    if isinstance(value, dict):
        return {k: _materialize(v) for k, v in value.items()}
    if isinstance(value, (list, Iterator)):
        return [_materialize(v) for v in value]
    return value


def _plain(value: object, depth: int = 0) -> bool:
    # The shapes JSON can carry, bounded so a hostile reply cannot recurse without end.
    if depth > _MAX_PROVIDER_DEPTH:
        return False
    if value is None or isinstance(value, (str, bool, int, float)):
        return True
    if isinstance(value, list):
        return all(_plain(v, depth + 1) for v in value)
    if isinstance(value, dict):
        return all(isinstance(k, str) and _plain(v, depth + 1) for k, v in value.items())
    return False


def _checked_item(raw: object) -> TResponseInputItem:
    # The SDK's own item types have no provider_data field, but LiteLLM models attach one to the
    # items they return and the runner stores them as they are. Validate the item without it, then
    # hand it back unchanged, so a record that was written is a record that can be read.
    provider_data = None
    candidate = raw
    if isinstance(raw, dict) and "provider_data" in raw:
        provider_data = raw["provider_data"]
        if not isinstance(provider_data, dict) or not _plain(provider_data):
            raise ValueError("invalid storage item")
        candidate = {k: v for k, v in raw.items() if k != "provider_data"}
    checked = _materialize(_ITEM.validate_python(candidate, strict=True))
    if checked != candidate:
        raise ValueError("invalid storage item")
    if provider_data is not None:
        checked = {**cast("dict[str, object]", checked), "provider_data": provider_data}
    return cast("TResponseInputItem", checked)


def _checked_result(
    operation: str, result: object, max_items: int | None, delivery_ids: tuple[str, ...]
) -> object:
    if operation in {"add", "replace", "clear"} and result is None:
        return None
    if operation == "pop":
        return None if result is None else _checked_item(result)
    if not isinstance(result, list):
        raise TypeError("invalid writer reply")
    if operation == "get" and (max_items is None or len(result) <= max_items):
        return [_checked_item(item) for item in result]
    if operation != "protected_add" or len(result) > len(delivery_ids):
        raise ValueError("invalid writer reply")
    requested = dict.fromkeys(delivery_ids)
    acknowledged: dict[str, TResponseInputItem] = {}
    for entry in result:
        if not isinstance(entry, dict) or entry.keys() != {"delivery_id", "item"}:
            raise ValueError("invalid mailbox acknowledgement")
        key = entry["delivery_id"]
        if not isinstance(key, str) or key not in requested or key in acknowledged:
            raise ValueError("invalid acknowledged delivery ID")
        acknowledged[key] = _checked_item(entry["item"])
    return [acknowledged[key] for key in requested if key in acknowledged]


if TYPE_CHECKING:
    _storage_adapter: type[ProtectedSessionStorage] = ProtectedStorageAdapter
