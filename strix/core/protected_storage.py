# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Storage operations for one session already bound to its protected writer."""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol


if TYPE_CHECKING:
    from agents.items import TResponseInputItem

    from strix.core.sessions import _PooledConnectionSession


class ProtectedSessionStorage(Protocol):
    """A storage contract. Method availability does not authenticate the writer."""

    async def add_items(self, items: list[TResponseInputItem]) -> None:
        """Append ordinary records. By convention mailbox delivery uses add_protected_messages."""
        ...

    async def get_items(self, limit: int | None = None) -> list[TResponseInputItem]: ...

    async def pop_item(self) -> TResponseInputItem | None:
        """Remove and return the last record. A read check on the popped item runs on the writer's
        side and is not part of this interface."""
        ...

    async def clear_session(self) -> None: ...

    async def replace_protected_items(self, items: list[TResponseInputItem]) -> None:
        """Replace history atomically, preserving the old history on failure."""
        ...

    async def add_protected_messages(
        self, items: list[TResponseInputItem], message_ids: list[str]
    ) -> list[TResponseInputItem]:
        """Deliver mailbox items with one stable, nonempty string ID per item.

        The adapter rejects invalid batches before RPC. The writer independently
        rejects them before mutation. Commit new items and markers together and
        return only newly delivered items in input order.
        """
        ...


if TYPE_CHECKING:
    _sqlite_storage: type[ProtectedSessionStorage] = _PooledConnectionSession
