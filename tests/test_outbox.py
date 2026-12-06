from __future__ import annotations

from typing import Any

from voron.bus.kafka import drain_outbox


class RecordingPublisher:
    def __init__(self, fail: bool = False) -> None:
        self.fail = fail
        self.published: list[tuple[str, str | None, dict[str, Any]]] = []

    async def publish(
        self,
        topic: str,
        key: str | None,
        payload: dict[str, Any],
        headers: dict[str, str] | None = None,
    ) -> None:
        if self.fail:
            raise RuntimeError("broker unavailable")
        self.published.append((topic, key, payload))


async def test_drain_outbox_publishes_and_marks(store) -> None:
    store.enqueue_outbox("ti.findings.v1", "key-1", {"hello": "world"})
    store.enqueue_outbox("ti.dlq.v1", "key-2", {"error": "x"})
    publisher = RecordingPublisher()
    result = await drain_outbox(store, publisher)
    assert result == {"published": 2, "failed": 0}
    assert len(publisher.published) == 2
    assert store.outbox_pending_count() == 0


async def test_drain_outbox_records_failure(store) -> None:
    store.enqueue_outbox("ti.findings.v1", "key-1", {"hello": "world"})
    publisher = RecordingPublisher(fail=True)
    result = await drain_outbox(store, publisher)
    assert result == {"published": 0, "failed": 1}
    pending = store.pending_outbox()
    assert len(pending) == 1
    assert pending[0]["attempts"] == 1
