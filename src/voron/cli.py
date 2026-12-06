"""Operator CLI."""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import shutil
import socket
import sqlite3
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .bus.kafka import KafkaPublisher, drain_outbox, ensure_topics
from .config import Settings
from .detection.synthetic import DEMO_TEMPLATES, demo_event
from .detection.yara_scanner import YaraScanner
from .errors import PlatformError
from .logging import configure_logging
from .models import artifact_to_cloudevent
from .pipeline.analyzer import AnalyzerService, run_consumer
from .pipeline.stix import findings_to_stix_bundle
from .storage.sqlite_store import SQLiteStore

log = logging.getLogger(__name__)


def _settings() -> Settings:
    settings = Settings.from_env()
    settings.ensure_dirs()
    return settings


def _services(settings: Settings) -> tuple[SQLiteStore, YaraScanner, AnalyzerService]:
    store = SQLiteStore(settings.database_path)
    scanner = YaraScanner(settings.rules_dir)
    return store, scanner, AnalyzerService(settings, store, scanner)


def _kafka_reachable(settings: Settings, timeout: float = 2.0) -> tuple[bool, str]:
    first = settings.kafka_bootstrap_servers.split(",", 1)[0].strip()
    host, _, port_text = first.rpartition(":")
    if not host or not port_text.isdigit():
        return False, f"invalid bootstrap server: {first}"
    try:
        with socket.create_connection((host, int(port_text)), timeout=timeout):
            return True, f"{host}:{port_text}"
    except OSError as exc:
        return False, f"{host}:{port_text} ({exc})"


def _fts5_available() -> bool:
    try:
        with sqlite3.connect(":memory:") as conn:
            conn.execute("CREATE VIRTUAL TABLE probe USING fts5(x)")
        return True
    except sqlite3.OperationalError:
        return False


def cmd_doctor(args: argparse.Namespace) -> int:
    settings = _settings()
    failures = 0

    def check(name: str, ok: bool, detail: str, critical: bool = False) -> None:
        nonlocal failures
        print(f"[{'PASS' if ok else 'FAIL'}] {name:24} {detail}")
        if not ok and critical:
            failures += 1

    bad = 0
    check("python", sys.version_info >= (3, 12), sys.version.split()[0], critical=True)
    check(
        "database-dir",
        os.access(settings.database_path.parent, os.W_OK),
        str(settings.database_path.parent),
        critical=True,
    )
    fts_ok = _fts5_available()
    check("sqlite-fts5", fts_ok, "available" if fts_ok else "LIKE fallback", critical=False)

    rules_ok = False
    rule_count = 0
    try:
        scanner = YaraScanner(settings.rules_dir)
        rules_ok = True
        rule_count = len(scanner.rule_sources)
        detail = f"{rule_count} rule file(s) in {settings.rules_dir}"
    except PlatformError as exc:
        detail = str(exc)
    check("yara-rules", rules_ok, detail, critical=True)

    try:
        store = SQLiteStore(settings.database_path)
        stats = store.stats()
        db_ok = True
        detail = f"{stats['findings']} findings, FTS={'on' if stats['fts_enabled'] else 'off'}"
    except Exception as exc:  # noqa: BLE001
        db_ok = False
        detail = str(exc)[:160]
        bad += 1
    check("sqlite-store", db_ok, detail, critical=True)

    if settings.authorized_input_dir is not None:
        check(
            "authorized-input-dir",
            settings.authorized_input_dir.is_dir(),
            str(settings.authorized_input_dir),
            critical=False,
        )
    else:
        print("[INFO] authorized-input-dir     not set (synthetic demo only)")

    reachable, detail = _kafka_reachable(settings)
    check("kafka-bootstrap", reachable, detail, critical=False)
    if args.strict and not reachable:
        failures += 1

    check("docker", shutil.which("docker") is not None, shutil.which("docker") or "missing")
    print(f"\nversion={__version__} demo_mode={settings.demo_mode} tlp={settings.tlp}")
    if bad:
        failures += bad
    return 1 if failures else 0


def cmd_migrate(args: argparse.Namespace) -> int:
    settings = _settings()
    store = SQLiteStore(settings.database_path)
    print(json.dumps(store.stats(), indent=2))
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    settings = _settings()
    store, _, service = _services(settings)
    print(f"{'template':18} {'severity':9} {'rules':>5}  finding_id")
    for index, template in enumerate(DEMO_TEMPLATES):
        result = service.process_demo(template, sequence=index)
        if result.finding is None:
            print(f"{template:18} {'-':9} {0:>5}  no finding ({result.origin})")
            continue
        finding = result.finding
        print(
            f"{template:18} {finding.severity.value:9} {len(finding.yara_hits):>5}  "
            f"{finding.finding_id}{'' if result.created else ' (duplicate)'}"
        )
    stats = store.stats()
    print(
        f"\nfindings={stats['findings']} artifacts={stats['artifacts']} "
        f"outbox_pending={stats['outbox_pending']} fts={stats['fts_enabled']}"
    )
    if stats["outbox_pending"]:
        print(
            "Outbox is pending. Start Kafka and run `voron consume` "
            "or `voron outbox-drain`."
        )
    return 0


def cmd_analyze(args: argparse.Namespace) -> int:
    settings = _settings()
    _, _, service = _services(settings)
    if args.demo_template:
        result = service.process_demo(args.demo_template, sequence=0)
    else:
        if not args.input:
            print("error: pass --input FILE|- or --demo-template NAME", file=sys.stderr)
            return 2
        try:
            raw = sys.stdin.read() if args.input == "-" else Path(args.input).read_text()
            payload: dict[str, Any] = json.loads(raw)
        except (OSError, ValueError) as exc:
            print(f"error: cannot read event: {exc}", file=sys.stderr)
            return 2
        result = service.process_cloudevent(payload)
    if result.finding is None:
        print(json.dumps({"finding": None, "origin": result.origin}, indent=2))
    else:
        print(
            json.dumps(
                {
                    "created": result.created,
                    "origin": result.origin,
                    "finding": result.finding.model_dump(mode="json"),
                },
                indent=2,
                ensure_ascii=False,
            )
        )
    return 0


def cmd_api(args: argparse.Namespace) -> int:
    import uvicorn

    from .api.app import create_app

    settings = _settings()
    configure_logging(settings.log_level)
    app = create_app(settings)
    uvicorn.run(app, host=args.host or settings.api_host, port=args.port or settings.api_port)
    return 0


def cmd_stats(args: argparse.Namespace) -> int:
    settings = _settings()
    store = SQLiteStore(settings.database_path)
    print(json.dumps(store.stats(), indent=2, ensure_ascii=False))
    return 0


def cmd_export_stix(args: argparse.Namespace) -> int:
    settings = _settings()
    store = SQLiteStore(settings.database_path)
    findings, total = store.list_findings(limit=args.limit)
    bundle = findings_to_stix_bundle(findings)
    text = json.dumps(bundle, indent=2, ensure_ascii=False)
    if args.output == "-":
        print(text)
    else:
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(text + "\n", encoding="utf-8")
        print(f"wrote {len(bundle['objects'])} STIX objects from {total} finding(s) to {output}")
    return 0


async def _publish_demo(args: argparse.Namespace) -> int:
    settings = _settings()
    topics = [
        settings.kafka_topic_artifacts,
        settings.kafka_topic_findings,
        settings.kafka_topic_dlq,
    ]
    created = await ensure_topics(settings.kafka_bootstrap_servers, topics)
    print("topics:", created)
    publisher = KafkaPublisher(
        settings.kafka_bootstrap_servers, client_id=settings.kafka_client_id
    )
    await publisher.start()
    try:
        for index in range(args.count):
            template = DEMO_TEMPLATES[index % len(DEMO_TEMPLATES)]
            event = demo_event(template, sequence=index)
            envelope = artifact_to_cloudevent(event)
            await publisher.publish(
                settings.kafka_topic_artifacts,
                key=event.sha256,
                payload=envelope.model_dump(mode="json"),
                headers={"ce-type": envelope.type, "ce-source": envelope.source},
            )
            print(f"published {template:18} {event.sha256[:16]}… event={event.event_id}")
            if args.delay:
                await asyncio.sleep(args.delay)
    finally:
        await publisher.stop()
    return 0


async def _consume(args: argparse.Namespace) -> int:
    settings = _settings()
    configure_logging(settings.log_level)
    if settings.analyzer_metrics_port > 0:
        from prometheus_client import start_http_server

        start_http_server(settings.analyzer_metrics_port)
        log.info("analyzer_metrics_started", extra={"port": settings.analyzer_metrics_port})
    processed = await run_consumer(settings, max_messages=args.max_messages)
    print(f"processed {processed} message(s)")
    return 0


async def _outbox_drain(args: argparse.Namespace) -> int:
    settings = _settings()
    store = SQLiteStore(settings.database_path)
    publisher = KafkaPublisher(
        settings.kafka_bootstrap_servers, client_id=settings.kafka_client_id
    )
    await publisher.start()
    try:
        result = await drain_outbox(store, publisher, limit=args.limit)
    finally:
        await publisher.stop()
    print(json.dumps({**result, "pending": store.outbox_pending_count()}, indent=2))
    return 0 if result["failed"] == 0 else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="voron",
        description="Metadata-only defensive leak intelligence platform",
    )
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    doctor = sub.add_parser("doctor", help="check local prerequisites")
    doctor.add_argument("--strict", action="store_true", help="fail when Kafka is unreachable")
    doctor.set_defaults(func=cmd_doctor)

    migrate = sub.add_parser("migrate", help="apply SQLite migrations")
    migrate.set_defaults(func=cmd_migrate)

    demo = sub.add_parser("demo", help="run synthetic findings through the analyzer")
    demo.set_defaults(func=cmd_demo)

    seed = sub.add_parser("seed", help="alias for demo")
    seed.set_defaults(func=cmd_demo)

    analyze = sub.add_parser("analyze", help="analyze an event JSON or synthetic template")
    analyze.add_argument("--input", help="event JSON file or - for stdin")
    analyze.add_argument("--demo-template", choices=DEMO_TEMPLATES)
    analyze.set_defaults(func=cmd_analyze)

    api = sub.add_parser("api", help="run the FastAPI service")
    api.add_argument("--host")
    api.add_argument("--port", type=int)
    api.set_defaults(func=cmd_api)

    stats = sub.add_parser("stats", help="print store statistics")
    stats.set_defaults(func=cmd_stats)

    stix = sub.add_parser("export-stix", help="export findings as a STIX 2.1 bundle")
    stix.add_argument("--output", default="-", help="output file or - for stdout")
    stix.add_argument("--limit", type=int, default=1000)
    stix.set_defaults(func=cmd_export_stix)

    init = sub.add_parser("kafka-init", help="create Kafka topics")
    init.set_defaults(func=lambda args: asyncio.run(_kafka_init()))

    publish = sub.add_parser("publish-demo", help="publish synthetic artifacts to Kafka")
    publish.add_argument("--count", type=int, default=len(DEMO_TEMPLATES))
    publish.add_argument("--delay", type=float, default=0.0)
    publish.set_defaults(func=lambda args: asyncio.run(_publish_demo(args)))

    consume = sub.add_parser("consume", help="run the Kafka analyzer consumer")
    consume.add_argument("--max-messages", type=int, default=None)
    consume.set_defaults(func=lambda args: asyncio.run(_consume(args)))

    outbox = sub.add_parser("outbox-drain", help="publish pending outbox rows")
    outbox.add_argument("--limit", type=int, default=500)
    outbox.set_defaults(func=lambda args: asyncio.run(_outbox_drain(args)))
    return parser


async def _kafka_init() -> int:
    settings = _settings()
    result = await ensure_topics(
        settings.kafka_bootstrap_servers,
        [
            settings.kafka_topic_artifacts,
            settings.kafka_topic_findings,
            settings.kafka_topic_dlq,
        ],
    )
    print(json.dumps(result, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    configure_logging(os.getenv("LOG_LEVEL", "INFO"))
    try:
        return int(args.func(args))
    except PlatformError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
