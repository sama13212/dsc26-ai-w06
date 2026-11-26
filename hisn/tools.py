
"""Hisn's three tools: asset lookup, runbook search, related-alert count."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from hisn.retrieval import search_runbooks

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

__all__ = [
    "lookup_asset",
    "related_alerts",
    "search_runbooks",
    "TOOLS",
    "TOOL_SCHEMAS",
]


def _load_json(filename: str):
    with open(DATA_DIR / filename, encoding="utf-8") as f:
        return json.load(f)


def lookup_asset(host: str) -> dict:
    """Look up an asset by hostname, ignoring case and surrounding spaces."""

    assets = _load_json("assets.json")
    target = host.strip().casefold()

    if isinstance(assets, dict):
        assets = assets.get("assets", assets.get("hosts", []))

    if isinstance(assets, dict):
        assets = list(assets.values())

    for asset in assets:
        asset_host = asset.get("host", asset.get("hostname", ""))
        if asset_host.strip().casefold() == target:
            return {**asset, "known": True}

    return {"host": host, "known": False}


def related_alerts(
    rule_id: str,
    agent: str,
    around: str,
    window_minutes: int = 60,
) -> dict:
    """Count matching alerts within the inclusive time window."""

    if not 1 <= window_minutes <= 1440:
        raise ValueError("window_minutes must be between 1 and 1440")

    end_time = datetime.fromisoformat(around.replace("Z", "+00:00"))
    start_time = end_time - timedelta(minutes=window_minutes)

    alert_ids = []

    with open(DATA_DIR / "alerts.jsonl", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue

            alert = json.loads(line)

            if str(alert["rule"]["id"]) != str(rule_id):
                continue

            if alert["agent"]["name"].casefold() != agent.casefold():
                continue

            timestamp = datetime.fromisoformat(
                alert["timestamp"].replace("Z", "+00:00")
            )

            if start_time <= timestamp <= end_time:
                alert_ids.append(alert["id"])

    return {
        "count": len(alert_ids),
        "alert_ids": alert_ids,
    }


TOOLS = {
    "lookup_asset": lookup_asset,
    "search_runbooks": search_runbooks,
    "related_alerts": related_alerts,
}


TOOL_SCHEMAS = [
    {
        "name": "lookup_asset",
        "description": "Look up a host asset and return its owner, criticality, and environment.",
        "input_schema": {
            "type": "object",
            "properties": {
                "host": {"type": "string"},
            },
            "required": ["host"],
            "additionalProperties": False,
        },
    },
    {
        "name": "search_runbooks",
        "description": "Search SOC runbooks and return the most relevant procedures.",
        "input_schema": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "k": {"type": "integer"},
            },
            "required": ["query"],
            "additionalProperties": False,
        },
    },
    {
        "name": "related_alerts",
        "description": "Count related alerts for the same rule and agent within a time window.",
        "input_schema": {
            "type": "object",
            "properties": {
                "rule_id": {"type": "string"},
                "agent": {"type": "string"},
                "around": {"type": "string"},
                "window_minutes": {"type": "integer"},
            },
            "required": ["rule_id", "agent", "around"],
            "additionalProperties": False,
        },
    },
]
