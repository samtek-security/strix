# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Exercise the fork adapter against the actual SQLite writer with synthetic messages."""

from __future__ import annotations

import sqlite3
from contextlib import closing

import pytest
from agents.models.chatcmpl_converter import Converter
from openai.types.chat import ChatCompletionMessage, ChatCompletionMessageToolCall
from openai.types.chat.chat_completion_message_tool_call import Function

from strix.core.protected_storage_rpc import ProtectedStorageAdapter, StorageUnavailableError
from strix.core.sealed_state import protect_state
from strix.core.sessions import open_agent_session
from tests.test_sealed_state import Sealer


class Channel:
    capabilities = frozenset({"add", "get", "pop", "clear", "replace", "protected_add"})

    def __init__(self, writer):
        self.writer = writer
        self.calls = []
        self.failure = None

    async def call(self, operation_id, operation, arguments):
        self.calls.append((operation_id, operation))
        if self.writer is None:
            raise ConnectionError("writer lost")
        handlers = {
            "add": self.writer.add_items,
            "get": self.writer.get_items,
            "pop": self.writer.pop_item,
            "clear": self.writer.clear_session,
            "replace": self.writer.replace_protected_items,
        }
        try:
            if operation == "protected_add":
                inserted = await self.writer.insert_protected_deliveries(**arguments)
                return [{"delivery_id": key, "item": item} for key, item in inserted]
            return await handlers[operation](**arguments)
        except sqlite3.IntegrityError as exc:
            self.failure = exc
            raise


@pytest.fixture
def writer(tmp_path):
    with (
        protect_state(tmp_path, Sealer(), run_id="offline"),
        closing(open_agent_session("root", tmp_path / "agents.db")) as session,
    ):
        yield session


@pytest.mark.parametrize("missing", ["protected_add", "replace"])
def test_missing_capability_refuses_before_any_call(missing):
    channel = Channel(None)
    channel.capabilities -= {missing}
    with pytest.raises(StorageUnavailableError):
        ProtectedStorageAdapter(channel)
    assert channel.calls == []


async def test_lost_writer_refuses_without_local_fallback(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    channel = Channel(None)
    storage = ProtectedStorageAdapter(channel)
    with pytest.raises(StorageUnavailableError):
        await storage.replace_protected_items([])
    with pytest.raises(StorageUnavailableError):
        await storage.clear_session()
    assert [op for _, op in channel.calls] == ["replace"]
    assert list(tmp_path.iterdir()) == []


async def test_a_failed_call_logs_its_type_and_never_its_text(caplog):
    class Refusing(Channel):
        async def call(self, _operation_id, operation, _arguments):
            self.calls.append(operation)
            raise OSError("secret item content")

    storage = ProtectedStorageAdapter(Refusing(None))
    with (
        caplog.at_level("WARNING", logger="strix.core.protected_storage_rpc"),
        pytest.raises(StorageUnavailableError) as raised,
    ):
        await storage.clear_session()
    assert raised.value.__cause__ is None
    assert "clear failed: OSError" in caplog.text
    assert "secret item content" not in caplog.text


@pytest.mark.parametrize(
    ("operation", "table"),
    [
        ("replace", "agent_messages"),
        ("protected_add", "agent_messages"),
        ("protected_add", "sealed_chat_delivery"),
    ],
)
async def test_interruption_rolls_back_history_and_delivery(writer, tmp_path, operation, table):
    channel = Channel(writer)
    storage = ProtectedStorageAdapter(channel)
    original = {"role": "user", "content": "prior"}
    batch = [{"role": "user", "content": value} for value in ["first", "second"]]
    await storage.add_protected_messages([original], ["prior-id"])
    with closing(sqlite3.connect(tmp_path / "agents.db")) as observer:

        def rows():
            return (
                observer.execute("SELECT * FROM agent_messages ORDER BY id").fetchall(),
                observer.execute(
                    "SELECT * FROM sealed_chat_delivery ORDER BY message_hash"
                ).fetchall(),
            )

        before = rows()
        count = 2 if operation == "replace" else 3
        observer.execute(
            f"CREATE TRIGGER interrupt AFTER INSERT ON {table} "  # noqa: S608 - fixture constants
            f"WHEN (SELECT count(*) FROM {table}) = {count} "
            "BEGIN SELECT RAISE(FAIL, 'synthetic interruption'); END"
        )
        with pytest.raises(StorageUnavailableError):
            if operation == "replace":
                await storage.replace_protected_items(batch)
            else:
                await storage.add_protected_messages(batch, ["first-id", "second-id"])
        assert str(channel.failure) == "synthetic interruption"
        assert rows() == before
    assert await writer.get_items() == [original]


async def test_mailbox_retry_and_six_storage_operations(writer):
    storage = ProtectedStorageAdapter(Channel(writer))
    original = {"role": "user", "content": "prior"}
    delivery = {"role": "user", "content": "delivery"}
    await storage.add_items([original])
    assert await storage.add_protected_messages([delivery], ["same-id"]) == [delivery]
    assert await storage.add_protected_messages([delivery], ["same-id"]) == []
    assert await storage.get_items() == [original, delivery]
    assert await storage.pop_item() == delivery
    await storage.replace_protected_items([delivery])
    assert await storage.get_items(limit=1) == [delivery]
    await storage.clear_session()
    assert await storage.pop_item() is None


async def test_lost_ack_leaves_committed_delivery_and_refuses_retry(writer):
    class LostAck(Channel):
        async def call(self, operation_id, operation, arguments):
            await super().call(operation_id, operation, arguments)
            raise ConnectionError("synthetic lost acknowledgement")

    channel = LostAck(writer)
    storage = ProtectedStorageAdapter(channel)
    delivery = {"role": "user", "content": "delivery"}
    for _ in range(2):
        with pytest.raises(StorageUnavailableError):
            await storage.add_protected_messages([delivery], ["stable"])
    assert [op for _, op in channel.calls] == ["protected_add"]
    assert await writer.get_items() == [delivery]


@pytest.mark.parametrize("op", ["pop", "get", "protected_add"])
async def test_malformed_acknowledgement_disables_adapter(op):
    item = {"role": "user", "content": "one"}

    class InvalidReply(Channel):
        async def call(self, _operation_id, operation, _arguments):
            self.calls.append(operation)
            return {} if operation == "pop" else [item, item]

    channel = InvalidReply(None)
    storage = ProtectedStorageAdapter(channel)
    with pytest.raises(StorageUnavailableError):
        if op == "pop":
            await storage.pop_item()
        elif op == "get":
            await storage.get_items(limit=1)
        else:
            await storage.add_protected_messages([item], ["one"])
    with pytest.raises(StorageUnavailableError):
        await storage.clear_session()
    assert channel.calls == [op]


@pytest.mark.parametrize("ids", [["first"], ["first", None], ["first", ""], ["first", 7]])
async def test_invalid_delivery_ids_refuse_entire_batch(writer, tmp_path, ids):
    batch = [{"role": "user", "content": value} for value in ["first", "second"]]
    channel = Channel(writer)
    with pytest.raises(ValueError, match="stable delivery ID"):
        await ProtectedStorageAdapter(channel).add_protected_messages(batch, ids)
    assert channel.calls == []

    with pytest.raises(ValueError):
        await writer.add_protected_messages(batch, ids)
    assert await writer.get_items() == []
    with closing(sqlite3.connect(tmp_path / "agents.db")) as observer:
        assert observer.execute("SELECT COUNT(*) FROM sealed_chat_delivery").fetchone() == (0,)


async def test_negative_limit_leaves_verified_writer_usable(writer):
    channel = Channel(writer)
    storage = ProtectedStorageAdapter(channel)
    with pytest.raises(ValueError, match="nonnegative"):
        await storage.get_items(-1)
    assert channel.calls == []
    assert await storage.get_items() == []


async def test_reordered_sparse_delivery_acknowledgement_uses_ids(writer):
    class Reordered(Channel):
        async def call(self, operation_id, operation, arguments):
            return list(reversed(await super().call(operation_id, operation, arguments)))

    storage = ProtectedStorageAdapter(Reordered(writer))
    items = [{"role": "user", "content": value} for value in ("a", "b", "c")]
    await storage.add_protected_messages([items[1]], ["two"])
    assert await storage.add_protected_messages(items, ["one", "two", "three"]) == [
        items[0],
        items[2],
    ]


@pytest.mark.parametrize("op", ["get", "pop", "protected_add"])
async def test_malformed_nested_item_disables_writer_before_use(op):
    class Bad(Channel):
        async def call(self, _id, operation, _args):
            self.calls.append(operation)
            item = {"type": "shell_call_output", "call_id": "x", "output": [7]}
            if operation == "protected_add":
                return [{"delivery_id": "one", "item": item}]
            return item if operation == "pop" else [item]

    channel = Bad(None)
    storage = ProtectedStorageAdapter(channel)
    with pytest.raises(StorageUnavailableError):
        if op == "get":
            await storage.get_items()
        elif op == "pop":
            await storage.pop_item()
        else:
            await storage.add_protected_messages([{"role": "user", "content": "one"}], ["one"])
    with pytest.raises(StorageUnavailableError):
        await storage.clear_session()
    assert channel.calls == [op]


@pytest.mark.parametrize("ids", [["other"], ["one", "one"]])
async def test_unrecognized_or_duplicate_ack_id_disables_writer(ids):
    item = {"role": "user", "content": "one"}

    class BadIDs(Channel):
        async def call(self, _id, operation, _args):
            self.calls.append(operation)
            return [{"delivery_id": key, "item": item} for key in ids]

    channel = BadIDs(None)
    storage = ProtectedStorageAdapter(channel)
    with pytest.raises(StorageUnavailableError):
        await storage.add_protected_messages([item, item], ["one", "two"])
    with pytest.raises(StorageUnavailableError):
        await storage.get_items()
    assert channel.calls == ["protected_add"]


_META = {"model": "litellm/example", "response_id": "r1", "extra": {"n": [1, 2.5, None, True]}}
_PROVIDER_ITEMS = [
    {
        "id": "m1",
        "type": "message",
        "role": "assistant",
        "status": "completed",
        "content": [{"type": "output_text", "text": "hi", "annotations": []}],
        "provider_data": _META,
    },
    {
        "type": "function_call",
        "call_id": "c1",
        "name": "tool",
        "arguments": "{}",
        "provider_data": _META,
    },
    {"type": "reasoning", "id": "x1", "summary": [], "provider_data": _META},
]


async def test_supported_provider_data_survives_get_and_pop(writer):
    storage = ProtectedStorageAdapter(Channel(writer))
    await storage.add_items(_PROVIDER_ITEMS)
    assert await storage.get_items() == _PROVIDER_ITEMS
    assert await storage.pop_item() == _PROVIDER_ITEMS[-1]
    assert await storage.get_items(limit=1) == _PROVIDER_ITEMS[1:2]
    assert await storage.add_protected_messages(
        [{"role": "user", "content": "d", "provider_data": _META}], ["id-1"]
    ) == [{"role": "user", "content": "d", "provider_data": _META}]


class _Reply(Channel):
    """A writer that answers every call with one fixed reply."""

    def __init__(self, reply):
        super().__init__(None)
        self.reply = reply

    async def call(self, *_):
        return self.reply


@pytest.mark.parametrize(
    "bad",
    [
        {"type": "reasoning", "id": "x", "summary": [], "provider_data": "text"},
        {"type": "reasoning", "id": "x", "summary": [], "provider_data": {"k": object()}},
        {"type": "reasoning", "id": "x", "summary": [], "provider_data": {1: "k"}},
        {"type": "reasoning", "id": "x", "summary": [], "provider_data": {"a": {"a": {}}}, "x": 1},
    ],
)
async def test_unsupported_provider_data_or_extra_fields_still_disable_the_adapter(bad):
    storage = ProtectedStorageAdapter(_Reply([bad]))
    with pytest.raises(StorageUnavailableError):
        await storage.get_items()
    with pytest.raises(StorageUnavailableError):
        await storage.get_items()


async def test_deeply_nested_provider_data_is_refused():
    deep: dict[str, object] = {}
    for _ in range(40):
        deep = {"k": deep}

    reply = [{"type": "reasoning", "id": "x", "summary": [], "provider_data": deep}]
    with pytest.raises(StorageUnavailableError):
        await ProtectedStorageAdapter(_Reply(reply)).get_items()


async def test_items_built_by_the_sdk_converter_survive_a_read(writer):
    # The next SDK bump that changes what the converter attaches fails here, not in a session.
    message = ChatCompletionMessage(
        role="assistant",
        content="hello",
        tool_calls=[
            ChatCompletionMessageToolCall(
                id="call_1", type="function", function=Function(name="tool", arguments="{}")
            )
        ],
    )
    built = Converter.message_to_output_items(message, provider_data=_META)
    items = [item.model_dump(exclude_unset=True) for item in built]
    assert {item["type"] for item in items} == {"message", "function_call"}
    storage = ProtectedStorageAdapter(Channel(writer))
    await storage.add_items(items)
    assert await storage.get_items() == items
