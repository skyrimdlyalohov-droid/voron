"""Kafka producer, consumer and outbox relay.

Messages carry CloudEvents with metadata and masked evidence only. Raw
fragments never enter Kafka.
"""
from __future__ import annotations

import json
import logging
from collections.abc import AsyncIterator
from typing import Any

from aiokafka import AIOKafkaConsumer, AIOKafkaProducer
from aiokafka.admin import AIOKafkaAdminClient, NewTopic

from ..metrics import OUTBOX_PENDING
from ..storage.sqlite_store import SQLiteStore

log = logging.getLogger(__name__)

DEFAULT_TOPIC_CONFIG = {"cleanup.policy": "delete", "retention.ms": "604800000"}


def _json_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str).encode()


def _key_bytes(value: str | None) -> bytes | None:
    return value.encode() if value else None


def _header_pairs(headers: dict[str, str] | None) -> list[tuple[str, bytes]]:
    return [(key, str(value).encode()) for key, value in (headers or {}).items()]


async def ensure_topics(
    bootstrap_servers: str,
    topics: list[str],
    partitions: int = 3,
    replication_factor: int = 1,
) -> dict[str, str]:
    """Create missing topics. Existing topics are left untouched."""
    admin = AIOKafkaAdminClient(bootstrap_servers=bootstrap_servers)
    await admin.start()
    try:
        existing = set(await admin.list_topics())
        missing = [topic for topic in topics if topic not in existing]
        if missing:
            await admin.create_topics(
                [
                    NewTopic(
                        name=topic,
                        num_partitions=partitions,
                        replication_factor=replication_factor,
                        topic_configs=DEFAULT_TOPIC_CONFIG,
                    )
                    for topic in missing
                ],
                timeout_ms=30_000,
            )
        return {topic: ("created" if topic in missing else "exists") for topic in topics}
    finally:
        await admin.close()


class KafkaPublisher:
    def __init__(
        self,
        bootstrap_servers: str,
        client_id: str = "voron",
        acks: int = -1,
        enable_idempotence: bool = True,
    ) -> None:
        self.bootstrap_servers = bootstrap_servers
        self._producer = AIOKafkaProducer(
            bootstrap_servers=bootstrap_servers,
            client_id=client_id,
            acks=acks,
            enable_idempotence=enable_idempotence,
            key_serializer=_key_bytes,
            value_serializer=_json_bytes,
            compression_type="gzip",
        )

    async def start(self) -> None:
        await self._producer.start()

    async def stop(self) -> None:
        await self._producer.stop()

    async def publish(
        self,
        topic: str,
        key: str | None,
        payload: dict[str, Any],
        headers: dict[str, str] | None = None,
    ) -> None:
        await self._producer.send_and_wait(
            topic,
            value=payload,
            key=key,
            headers=_header_pairs(headers),
        )


class KafkaArtifactConsumer:
    def __init__(
        self,
        bootstrap_servers: str,
        topic: str,
        group_id: str,
        client_id: str = "voron-analyzer",
        auto_offset_reset: str = "earliest",
    ) -> None:
        self._consumer = AIOKafkaConsumer(
            topic,
            bootstrap_servers=bootstrap_servers,
            group_id=group_id,
            client_id=client_id,
            auto_offset_reset=auto_offset_reset,
            enable_auto_commit=False,
            value_deserializer=lambda raw: json.loads(raw.decode()),
            key_deserializer=lambda raw: raw.decode() if raw else None,
        )

    async def start(self) -> None:
        await self._consumer.start()

    async def stop(self) -> None:
        await self._consumer.stop()

    async def commit(self) -> None:
        await self._consumer.commit()

    def __aiter__(self) -> AsyncIterator[Any]:
        return self._consumer.__aiter__()


async def drain_outbox(
    store: SQLiteStore,
    publisher: KafkaPublisher,
    limit: int = 100,
) -> dict[str, int]:
    """Publish pending outbox rows. Returns published/failed counts."""
    published = 0
    failed = 0
    for row in store.pending_outbox(limit=limit):
        try:
            await publisher.publish(
                topic=row["topic"],
                key=row["key"],
                payload=row["payload"],
                headers=row["headers"],
            )
        except Exception as exc:  # noqa: BLE001 - relay records and retries later
            failed += 1
            store.mark_failed(row["id"], f"{type(exc).__name__}: {exc}")
            log.error("outbox_publish_failed", extra={"topic": row["topic"]})
            break
        store.mark_published(row["id"])
        published += 1
    OUTBOX_PENDING.set(store.outbox_pending_count())
    return {"published": published, "failed": failed}
