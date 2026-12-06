from __future__ import annotations

from fastapi.testclient import TestClient

from voron.api.app import create_app
from voron.detection.synthetic import demo_event


def _client(settings, store, scanner) -> TestClient:
    return TestClient(create_app(settings, store, scanner))


def test_health_readiness_and_metrics(settings, store, scanner) -> None:
    with _client(settings, store, scanner) as client:
        assert client.get("/healthz").json() == {"status": "ok"}
        assert client.get("/readyz").json() == {"status": "ready"}
        metrics = client.get("/metrics").text
        assert "voron_artifacts_processed_total" in metrics


def test_analyze_list_detail_stats_and_stix(settings, store, scanner) -> None:
    event = demo_event("mysql_dump")
    with _client(settings, store, scanner) as client:
        response = client.post("/v1/analyze", json=event.model_dump(mode="json"))
        assert response.status_code == 200
        body = response.json()
        assert body["finding"] is not None
        assert body["created"] is True
        finding = body["finding"]
        assert finding["evidence"]
        assert all("user1@example.com" not in line for line in finding["evidence"])
        finding_id = finding["finding_id"]

        again = client.post("/v1/analyze", json=event.model_dump(mode="json")).json()
        assert again["created"] is False

        listing = client.get("/v1/findings", params={"q": "dump"}).json()
        assert listing["total"] == 1
        assert listing["items"][0]["finding_id"] == finding_id

        detail = client.get(f"/v1/findings/{finding_id}")
        assert detail.status_code == 200
        assert detail.json()["finding_id"] == finding_id
        assert client.get("/v1/findings/fnd_missing").status_code == 404

        stats = client.get("/v1/stats").json()
        assert stats["findings"] == 1
        assert stats["outbox_pending"] == 1

        bundle = client.get("/v1/stix/bundle").json()
        types = {item["type"] for item in bundle["objects"]}
        assert bundle["type"] == "bundle"
        assert "indicator" in types
        assert "marking-definition" in types
        indicator = next(item for item in bundle["objects"] if item["type"] == "indicator")
        assert indicator["pattern"] == f"[file:hashes.'SHA-256' = '{event.sha256}']"


def test_analyze_safe_text_returns_no_finding(settings, store, scanner) -> None:
    event = demo_event("safe_text")
    with _client(settings, store, scanner) as client:
        body = client.post("/v1/analyze", json=event.model_dump(mode="json")).json()
        assert body["finding"] is None
        assert body["created"] is False


def test_analyze_rejects_invalid_event(settings, store, scanner) -> None:
    with _client(settings, store, scanner) as client:
        response = client.post(
            "/v1/analyze",
            json={
                "source": "unit-test",
                "url": "https://example.com/x",
                "retrieved_at": "2026-12-06T12:00:00Z",
                "sha256": "not-a-hash",
            },
        )
        assert response.status_code == 422


def test_severity_filter(settings, store, scanner) -> None:
    with _client(settings, store, scanner) as client:
        client.post("/v1/analyze", json=demo_event("config_leak").model_dump(mode="json"))
        high = client.get("/v1/findings", params={"severity": "high"}).json()
        assert high["total"] == 1
        low = client.get("/v1/findings", params={"severity": "low"}).json()
        assert low["total"] == 0
