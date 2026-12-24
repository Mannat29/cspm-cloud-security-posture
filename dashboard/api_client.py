"""Typed HTTP client for the CSPM FastAPI backend."""

from __future__ import annotations

from typing import Any

import httpx

DEFAULT_BASE_URL: str = "http://localhost:8000"


def _base_url() -> str:
    import os

    return os.environ.get("CSPM_API_URL", DEFAULT_BASE_URL)


def _get(path: str) -> Any:
    resp = httpx.get(f"{_base_url()}{path}", timeout=30.0)
    resp.raise_for_status()
    return resp.json()


def _post(path: str, body: dict[str, Any] | None = None) -> Any:
    resp = httpx.post(f"{_base_url()}{path}", json=body or {}, timeout=60.0)
    resp.raise_for_status()
    return resp.json()


# ── scan ────────────────────────────────────────────────────────────────
def trigger_scan(fixture_path: str | None = None, provider: str = "aws") -> dict[str, Any]:
    payload: dict[str, Any] = {"provider": provider}
    if fixture_path:
        payload["fixture_path"] = fixture_path
    return _post("/scan", payload)


# ── scans list ──────────────────────────────────────────────────────────
def list_scans() -> list[dict[str, Any]]:
    return _get("/scans")


# ── findings ────────────────────────────────────────────────────────────
def get_findings(scan_id: str) -> list[dict[str, Any]]:
    return _get(f"/findings/{scan_id}")


# ── score trend ─────────────────────────────────────────────────────────
def get_score_trend() -> list[dict[str, Any]]:
    return _get("/score-trend")


# ── drift ───────────────────────────────────────────────────────────────
def get_drift(scan_a: str, scan_b: str) -> dict[str, Any]:
    return _get(f"/drift/{scan_a}/{scan_b}")


# ── attack paths ────────────────────────────────────────────────────────
def get_attack_paths(fixture_path: str | None = None, provider: str = "aws") -> dict[str, Any]:
    payload: dict[str, Any] = {"provider": provider}
    if fixture_path:
        payload["fixture_path"] = fixture_path
    return _post("/attack-paths", payload)


# ── reports ─────────────────────────────────────────────────────────────
def get_report_html(scan_id: str) -> str:
    resp = httpx.get(f"{_base_url()}/reports/{scan_id}/html", timeout=30.0)
    resp.raise_for_status()
    return resp.text


def get_report_pdf(scan_id: str) -> bytes:
    resp = httpx.get(f"{_base_url()}/reports/{scan_id}/pdf", timeout=30.0)
    resp.raise_for_status()
    return resp.content

