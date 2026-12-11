"""Standalone E3 telemetry ingestion server (no web UI).

Listens on TCP port 9000, receives packet fingerprints from probes
(``run_probe.py``), matches them with the same ``CorrelationHub`` the full
server uses, and stores correlation records and alerts in mini_shark.db.

Usage:
    python run_e3_server.py [--host 0.0.0.0] [--port 9000] [--timeout-ms 500]
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from backend.e3_flows.correlator import CorrelationHub
from backend.e4_query.diagnostics import run_diagnostics
from backend.e4_query.engine import QueryEngine
from backend.models import CorrelationRecord

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
)
logger = logging.getLogger("minishark.e3.server")

FLUSH_EVERY = 10
DIAG_WINDOW = 100

_LABELS = {
    "matched": "[MATCHED]",
    "unmatched": "[LOST]   ",
    "late": "[LATE]   ",
    "probe2_only": "[P2-ONLY]",
}


class _Recorder:
    """Prints, persists (in batches) and diagnoses correlation records."""

    def __init__(self, engine: QueryEngine) -> None:
        self.engine = engine
        self.pending: list[CorrelationRecord] = []
        self.window: list[CorrelationRecord] = []

    def __call__(self, rec: CorrelationRecord) -> None:
        delay = ""
        if rec.delay_ns is not None:
            delay = f"  delay={rec.delay_ns / 1_000_000:.3f}ms"
            if rec.flags & 1:
                delay += " (skew flag)"
        link = f"  drop={rec.drop_link}" if rec.drop_link else ""
        print(f"  {_LABELS.get(rec.match_state, '[?]      ')} "
              f"{rec.proto:<4} fp=0x{rec.fingerprint:016X}{delay}{link}", flush=True)

        self.pending.append(rec)
        self.window = (self.window + [rec])[-DIAG_WINDOW:]
        if len(self.pending) >= FLUSH_EVERY:
            self.flush()
            self.diagnose()

    def flush(self) -> None:
        if not self.pending:
            return
        batch, self.pending = self.pending, []
        try:
            self.engine.store_correlations(batch)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Storage error: %s", exc)
            self.pending[:0] = batch  # retry on the next flush

    def diagnose(self) -> None:
        try:
            alerts = run_diagnostics(self.window)
            if alerts:
                self.engine.repo.store_alerts(alerts)
                for a in alerts:
                    print(f"  [ALERT] {a.category} ({a.severity}): "
                          f"{a.recommended_action[:60]}...", flush=True)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Diagnostics error: %s", exc)


async def _flush_loop(recorder: _Recorder) -> None:
    while True:
        await asyncio.sleep(1.0)
        recorder.flush()


async def serve(hub: CorrelationHub, recorder: _Recorder, host: str, port: int) -> None:
    print(f"Mini-Shark E3 Telemetry Server listening on {host}:{port} "
          f"(match timeout {hub.timeout_ms} ms)", flush=True)
    await asyncio.gather(
        hub.start_server(host=host, port=port),
        hub.run_expiry_loop(0.1),
        _flush_loop(recorder),
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Mini-Shark standalone E3 hub")
    parser.add_argument("--host", default=os.getenv("MINISHARK_TELEMETRY_HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int,
                        default=int(os.getenv("MINISHARK_TELEMETRY_PORT", "9000")))
    parser.add_argument("--timeout-ms", type=int,
                        default=int(os.getenv("MINISHARK_MATCH_TIMEOUT_MS", "500")))
    parser.add_argument("--db", default=os.getenv("MINI_SHARK_DB", "mini_shark.db"))
    args = parser.parse_args()

    engine = QueryEngine(args.db)
    recorder = _Recorder(engine)
    hub = CorrelationHub(timeout_ms=args.timeout_ms, on_record=recorder)

    try:
        asyncio.run(serve(hub, recorder, args.host, args.port))
    except KeyboardInterrupt:
        pass
    finally:
        print("\nShutting down E3 server...")
        hub.flush_all()
        recorder.flush()
        s = hub.stats
        total = s["matched"] + s["unmatched"]
        loss_pct = s["unmatched"] / max(1, total) * 100
        print(f"Summary: Matched={s['matched']} Lost={s['unmatched']} "
              f"({loss_pct:.1f}% loss) Server-only={s['probe2_only']} "
              f"Duplicates={s['duplicate_t2']}")
        engine.close()


if __name__ == "__main__":
    main()
