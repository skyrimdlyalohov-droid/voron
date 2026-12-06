from __future__ import annotations

from voron.security.sanitizer import (
    REDACTED_HASH,
    REDACTED_KEY,
    sanitize_lines,
    sanitize_sample,
)


def test_email_is_reduced_to_initial_and_domain() -> None:
    masked = sanitize_sample("owner alice.smith@example.com wrote")
    assert masked == "owner a***@example.com wrote"


def test_bcrypt_argon2_and_sha256_are_redacted() -> None:
    bcrypt = "$2b$12$" + "x" * 53
    argon2 = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$" + "A" * 43
    sha = "a" * 64
    masked = sanitize_sample(f"{bcrypt} {argon2} {sha}")
    assert masked.count(REDACTED_HASH) == 3
    assert bcrypt not in masked
    assert sha not in masked


def test_key_value_secret_is_redacted() -> None:
    masked = sanitize_sample("DB_PASSWORD=SuperSecret123")
    assert masked == f"DB_PASSWORD={REDACTED_HASH}"
    assert "SuperSecret123" not in masked


def test_credential_pair_secret_is_redacted() -> None:
    masked = sanitize_sample("alice@example.com:hunter2")
    assert "hunter2" not in masked
    assert "a***@example.com" in masked
    assert REDACTED_HASH in masked


def test_private_key_block_is_redacted() -> None:
    text = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEA\n"
        "-----END RSA PRIVATE KEY-----"
    )
    assert sanitize_sample(text) == REDACTED_KEY


def test_card_ip_and_phone_are_masked() -> None:
    assert sanitize_sample("4111 1111 1111 1111") == "4111****1111"
    assert sanitize_sample("client 10.20.30.40") == "client 10.20.*.*"
    assert sanitize_sample("call +1 (555) 123-4567") == "call +1***67"


def test_sql_literal_is_replaced() -> None:
    masked = sanitize_sample("INSERT INTO t VALUES ('plainsecret')")
    assert masked == "INSERT INTO t VALUES ('***')"
    assert "plainsecret" not in masked


def test_sanitize_lines_caps_and_drops_empty() -> None:
    text = (
        "\nfirst alice@example.com"
        "\nsecond"
        "\nthird"
        "\nfourth"
        "\nfifth"
        "\nsixth"
    )
    lines = sanitize_lines(text, max_lines=5)
    assert len(lines) == 5
    assert all(line.strip() for line in lines)
    assert lines[0] == "first a***@example.com"
