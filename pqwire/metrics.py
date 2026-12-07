"""Security metrics hooks.

Every component emits named events; subscribe to forward them to logs,
Prometheus, OpenTelemetry or anything else. Emission is a no-op when nobody
subscribed.

    from pqwire import metrics
    metrics.subscribe(lambda name, labels: log.info("pqc %s %s", name, labels))
    metrics.enable_prometheus()            # needs prometheus_client

Events (labels in brackets)
    handshake.ok          [transport, suite, mutual]
    handshake.fail        [transport, reason]
    handshake.reject      [transport, reason]          version / suite negotiation
    http.request.ok       []
    http.request.fail     [reason]  decrypt | replay | ticket | malformed
    http.stream.start     []
    udp.bad_mac1 / udp.cookie_sent / udp.rate_limited / udp.decrypt_fail
    ws.open / ws.fail     [reason]
Alert on rising *.fail / replay / bad_mac1 rates: they mean probing or attacks.
"""

from __future__ import annotations

import threading
from typing import Any, Callable

Subscriber = Callable[[str, dict[str, Any]], None]
_subs: list[Subscriber] = []
_lock = threading.Lock()


def subscribe(fn: Subscriber) -> Callable[[], None]:
    """Register a callback(name, labels). Returns an unsubscribe function."""
    with _lock:
        _subs.append(fn)

    def unsubscribe() -> None:
        with _lock:
            if fn in _subs:
                _subs.remove(fn)
    return unsubscribe


def emit(name: str, **labels: Any) -> None:
    if not _subs:
        return
    for fn in list(_subs):
        try:
            fn(name, labels)
        except Exception:  # nosec B110 - a broken exporter must never break crypto
            pass


class Counter:
    """Tiny in-process counter subscriber (useful in tests and health endpoints)."""

    def __init__(self) -> None:
        self.counts: dict[str, int] = {}
        self._unsub = subscribe(self)

    def __call__(self, name: str, labels: dict[str, Any]) -> None:
        self.counts[name] = self.counts.get(name, 0) + 1

    def close(self) -> None:
        self._unsub()


def enable_prometheus(registry: Any = None, prefix: str = "pqc") -> Callable[[], None]:
    """Export every event as a Prometheus counter `<prefix>_events_total{event=...,reason=...}`."""
    from prometheus_client import REGISTRY, Counter as PCounter

    c = PCounter(f"{prefix}_events", "pqwire security events", ["event", "reason", "transport"],
                 registry=registry or REGISTRY)

    def on(name: str, labels: dict[str, Any]) -> None:
        c.labels(event=name, reason=str(labels.get("reason", "")),
                 transport=str(labels.get("transport", ""))).inc()
    return subscribe(on)
