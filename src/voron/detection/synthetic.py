"""Synthetic fragments for demos and tests.

Every value is fake: domains are example.com/example.net, phone numbers are
reserved, and hashes are structurally valid but generated from obvious filler.
No third-party data is downloaded or stored.
"""
from __future__ import annotations

import hashlib
from datetime import UTC, datetime

from ..models import ArtifactEvent

DEMO_TEMPLATES = (
    "mysql_dump",
    "credential_pairs",
    "config_leak",
    "safe_text",
)

_BCRYPT = "$2b$12$" + ("x" * 53)
_ARGON2 = "$argon2id$v=19$m=65536,t=3,p=4$" + ("c29tZXNhbHQ" * 3) + "$" + ("A" * 43)


def _mysql_dump() -> bytes:
    rows = []
    for index in range(1, 7):
        rows.append(
            "INSERT INTO `users` VALUES "
            f"({index},'user{index}@example.com','{_BCRYPT}','Customer {index}');"
        )
    return (
        "-- MySQL dump 10.13  Distrib 8.0.36, for Linux (x86_64)\n"
        "-- Host: db.example.com    Database: shop_demo\n"
        "-- ------------------------------------------------------\n"
        "/*!40101 SET NAMES utf8mb4 */;\n"
        "CREATE TABLE `users` (\n"
        "  `id` int NOT NULL,\n"
        "  `email` varchar(255) NOT NULL,\n"
        "  `password_hash` varchar(255) NOT NULL,\n"
        "  `name` varchar(255) DEFAULT NULL\n"
        ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;\n"
        "LOCK TABLES `users` WRITE;\n" + "\n".join(rows) + "\nUNLOCK TABLES;\n"
    ).encode()


def _credential_pairs() -> bytes:
    lines = [
        f"user{index}@example.com:DemoPass!{index}{index}{index}" for index in range(1, 8)
    ]
    return (
        "# synthetic credential pairs for detector tests only\n" + "\n".join(lines) + "\n"
    ).encode()


def _config_leak() -> bytes:
    return (
        b"# synthetic application configuration\n"
        b"APP_ENV=production\n"
        b"DB_HOST=db.example.com\n"
        b"DB_PASSWORD=DemoOnlyPassword123\n"
        b"DATABASE_URL=postgresql://demo:DemoOnlyPassword123@db.example.com:5432/shop\n"
        b"REDIS_URL=redis://:DemoOnlyRedis123@cache.example.com:6379/0\n"
        b"STRIPE_SECRET_KEY=sk_test_EXAMPLE_NOT_A_REAL_KEY\n"
        b"JWT_SECRET=DemoOnlyJwtSecret\n"
    )


def _safe_text() -> bytes:
    return (
        b"Quarterly status report\n"
        b"All systems operational. No customer records are included in this file.\n"
        b"Contact the security team through the internal ticketing system.\n"
    )


_BUILDERS = {
    "mysql_dump": _mysql_dump,
    "credential_pairs": _credential_pairs,
    "config_leak": _config_leak,
    "safe_text": _safe_text,
}


def build_synthetic_fragment(template: str) -> bytes:
    try:
        return _BUILDERS[template]()
    except KeyError as exc:
        raise KeyError(f"unknown synthetic template: {template}") from exc


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def demo_event(template: str = "mysql_dump", sequence: int = 0) -> ArtifactEvent:
    """Build an event that points at a locally generated synthetic fragment."""
    if template not in _BUILDERS:
        raise KeyError(f"unknown synthetic template: {template}")
    data = build_synthetic_fragment(template)
    return ArtifactEvent(
        source="demo.synthetic",
        url=f"demo://synthetic/{template}",
        retrieved_at=datetime.now(UTC),
        kind="synthetic_fragment",
        sha256=sha256_hex(data),
        size=len(data),
        metadata={"demo_template": template, "synthetic": True, "sequence": sequence},
        fragment_ref=f"demo.synthetic:{template}",
    )
