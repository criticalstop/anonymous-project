from __future__ import annotations

import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any


AlertPredicate = Callable[[list[dict[str, Any]]], bool]


def read_new_alerts(path: Path, start_offset: int) -> list[dict[str, Any]]:
    """Read complete alert records appended after ``start_offset``."""
    try:
        size = path.stat().st_size
    except OSError:
        return []
    if size < start_offset:
        start_offset = 0

    try:
        with path.open("rb") as fp:
            fp.seek(start_offset)
            content = fp.read().decode("utf-8", errors="ignore")
    except OSError:
        return []

    alerts: list[dict[str, Any]] = []
    for line in content.splitlines():
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        if payload.get("event_type") == "alert":
            alerts.append(payload)
    return alerts


def wait_for_new_alerts(
    path: Path,
    start_offset: int,
    *,
    timeout: float,
    poll_interval: float = 0.25,
    predicate: AlertPredicate | None = None,
) -> tuple[list[dict[str, Any]], float]:
    """Poll a growing eve.json file until an alert predicate is satisfied.

    When no predicate is supplied, the function waits for the full timeout and
    returns every alert observed in the window. This avoids treating a fixed
    sleep as proof that an alert will never arrive.
    """
    started = time.monotonic()
    deadline = started + max(0.0, timeout)
    interval = max(0.01, poll_interval)

    while True:
        alerts = read_new_alerts(path, start_offset)
        elapsed = round(time.monotonic() - started, 3)
        if predicate is not None and predicate(alerts):
            return alerts, elapsed
        if time.monotonic() >= deadline:
            return alerts, elapsed
        time.sleep(min(interval, max(0.0, deadline - time.monotonic())))
