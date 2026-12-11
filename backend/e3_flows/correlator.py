"""E3 multi-point packet correlation hub.

Matches invariant packet fingerprints between ingress (client), transit
(router) and egress (server) probes, schedules timeouts on a min-heap,
computes transit delay (ΔT = T2 - T1) and emits correlation records.

Matching rules
--------------
* Observations are queued FIFO per fingerprint, so a retransmitted packet
  (same fingerprint, seen twice) is matched in order instead of discarded.
* An exact replay of a record (same probe, seq, fingerprint and timestamp,
  e.g. a batch re-sent after a reconnect) is ignored as a duplicate.
* Heartbeats (record type 3 with fingerprint 0 and length 0) only keep the
  probe alive; they never enter the matching tables.
* Unmatched client observations are classified by drop link: if the router
  saw the packet it was lost on Link 2 (router → server), otherwise Link 1.

This is the hub used by ``backend.main`` (port 9000) and ``run_e3_server.py``.
It accepts the wire format produced by ``run_probe.py`` /
``backend.probe.client`` (probe id carried in preamble bytes 6-7).
"""

from __future__ import annotations

import asyncio
import heapq
import itertools
import logging
import time
from collections import OrderedDict, deque
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from backend.models import CorrelationRecord, ProbeTelemetry

logger = logging.getLogger(__name__)

# Protocol & correlation flags
CLOCK_SKEW_SUSPECT = 1
COLLISION_DISAMBIGUATED = 2
FRAGMENT = 4
DUPLICATE_T2_IGNORED = 8
FINGERPRINT_VERSION_MISMATCH = 16

_PREAMBLE_MAGIC = b"MSHK"
_PREAMBLE_SIZE = 16
_RECORD_SIZE = 24
_PREAMBLE_VERSION = 1
_MAX_IN_FLIGHT = 50_000
_RECENT_CACHE = 50_000
_CLOCK_SKEW_LIMIT_NS = 5_000_000_000

# Record-type nibble (type_flags & 0x0F) -> protocol label.
# 3 is the heartbeat type; ICMP uses 6 (older probes sent ICMP as 3 — those
# records still carry a real fingerprint and are treated as ICMP).
RECORD_TYPE_HEARTBEAT = 3
_PROTO_MAP: dict[int, str] = {
    1: "TCP",
    2: "UDP",
    3: "ICMP",
    4: "DNS",
    5: "HTTP",
    6: "ICMP",
}


def is_heartbeat(telemetry: ProbeTelemetry) -> bool:
    """True for keep-alive records that carry no packet observation."""
    return (
        telemetry.type_flags & 0x0F == RECORD_TYPE_HEARTBEAT
        and telemetry.fingerprint == 0
        and telemetry.captured_len == 0
    )


@dataclass
class _InFlight:
    """In-flight packet observation stored until paired or expired."""

    token: int
    side: str  # "ingress" (client/router table) or "egress" (server table)
    fingerprint: int
    probe_id: int
    timestamp_ns: int
    seq: int
    deadline_ns: int
    captured_len: int
    proto_code: int = 1
    router_ts: int | None = None
    router_probe_id: int | None = None
    # Server report that arrived while only the router had seen the packet;
    # held until the (slower) client report arrives or the deadline passes.
    server_ts: int | None = None
    server_seq: int | None = None


class CorrelationHub:
    """In-memory correlation hub for matching multi-probe packet telemetry."""

    def __init__(
        self,
        timeout_ms: int = 500,
        on_record: Callable[[CorrelationRecord], None] | None = None,
        probe1_id: int = 1,
        probe2_id: int = 2,
        router_probe_id: int = 10,
    ) -> None:
        self._timeout_ns = timeout_ms * 1_000_000
        self._on_record = on_record
        self._probe1_id = probe1_id
        self._probe2_id = probe2_id
        self._router_probe_id = router_probe_id

        # FIFO queues of in-flight observations, keyed by fingerprint
        self._table: dict[int, deque[_InFlight]] = {}  # client / router-first
        self._table_p2: dict[int, deque[_InFlight]] = {}  # server seen first
        self._live: dict[int, _InFlight] = {}  # token -> entry
        self._heap: list[tuple[int, int]] = []  # (deadline_ns, token)
        self._tokens = itertools.count(1)
        self._recent: OrderedDict[tuple[int, int, int, int], None] = OrderedDict()

        self.records: list[CorrelationRecord] = []
        self.connected_probes: dict[str, dict[str, Any]] = {}
        # probe id -> last IP it connected from (kept after disconnect, for labels)
        self.known_probes: dict[int, str] = {}

        self.stats: dict[str, int] = {
            "matched": 0,
            "late": 0,
            "unmatched": 0,
            "duplicate_t2": 0,
            "probe2_only": 0,
            "heartbeats": 0,
            "router_duplicates": 0,
        }
        # fingerprint -> expiry (ns) of recently completed matches, so a late
        # router copy of an already-delivered packet is not mistaken for a new one
        self._done: OrderedDict[int, int] = OrderedDict()

    @property
    def timeout_ms(self) -> int:
        return self._timeout_ns // 1_000_000

    @property
    def in_flight(self) -> int:
        return len(self._live)

    # ------------------------------------------------------------------
    # Core matching
    # ------------------------------------------------------------------

    def ingest(self, telemetry: ProbeTelemetry) -> CorrelationRecord | None:
        """Process one telemetry record; returns a record when a match completes."""
        self._expire_timeouts()

        if is_heartbeat(telemetry):
            self.stats["heartbeats"] += 1
            return None

        fp = telemetry.fingerprint
        ts = telemetry.timestamp_ns
        pid = telemetry.probe_id
        proto_code = (telemetry.type_flags & 0x0F) or 1

        # Exact replays (e.g. a batch re-sent after reconnect) are ignored.
        replay_key = (pid, telemetry.seq, fp, ts)
        if replay_key in self._recent:
            self.stats["duplicate_t2"] += 1
            return None
        self._recent[replay_key] = None
        if len(self._recent) > _RECENT_CACHE:
            self._recent.popitem(last=False)

        now = time.time_ns()

        if pid == self._probe2_id:
            # Egress (server) observation: match the oldest waiting client entry
            entry = self._oldest(
                self._table, fp,
                lambda e: e.probe_id != self._router_probe_id and e.server_ts is None,
            )
            if entry is not None:
                self._remove(entry)
                return self._complete(
                    p1=entry,
                    p2_ts=ts,
                    p2_seq=telemetry.seq,
                    proto_code=entry.proto_code if entry.proto_code != 1 else proto_code,
                )
            # Only the router has reported it so far: the client's batch may
            # simply be slower. Hold the server report on that entry.
            router_only = self._oldest(
                self._table, fp,
                lambda e: e.probe_id == self._router_probe_id and e.server_ts is None,
            )
            if router_only is not None:
                router_only.server_ts = ts
                router_only.server_seq = telemetry.seq
                return None
            self._push(self._new_entry("egress", telemetry, now, proto_code))
            return None

        if pid == self._router_probe_id:
            # Transit (router) observation: annotate the oldest un-routed entry
            entry = self._oldest(self._table, fp, lambda e: e.router_ts is None)
            if entry is not None:
                entry.router_ts = ts
                entry.router_probe_id = pid
                return None
            if fp in self._table or fp in self._table_p2 or self._recently_done(fp, now):
                # Second copy of a packet the router already reported (a
                # one-armed / ARP-spoofing router sees it arrive AND leave on
                # the same interface), or the server already reported it.
                self.stats["router_duplicates"] += 1
                return None
            router_first = self._new_entry("ingress", telemetry, now, proto_code)
            router_first.router_ts = ts
            router_first.router_probe_id = pid
            self._push(router_first)
            return None

        # Ingress (client) observation
        waiting = self._oldest(self._table_p2, fp)
        if waiting is not None:
            self._remove(waiting)
            client = self._new_entry("ingress", telemetry, now, proto_code)
            return self._complete(
                p1=client,
                p2_ts=waiting.timestamp_ns,
                p2_seq=waiting.seq,
                proto_code=proto_code if proto_code != 1 else waiting.proto_code,
                deadline_ns=waiting.deadline_ns,
            )

        router_first = self._oldest(
            self._table, fp, lambda e: e.probe_id == self._router_probe_id
        )
        if router_first is not None:
            # Router saw it before the client report arrived: bind client info
            router_first.probe_id = pid
            router_first.timestamp_ns = ts
            router_first.seq = telemetry.seq
            router_first.proto_code = proto_code
            if router_first.server_ts is not None:
                # Server already reported it too: the path is complete.
                self._remove(router_first)
                return self._complete(
                    p1=router_first,
                    p2_ts=router_first.server_ts,
                    p2_seq=router_first.server_seq or 0,
                    proto_code=proto_code,
                )
            return None

        self._push(self._new_entry("ingress", telemetry, now, proto_code))
        return None

    def flush_expired(self) -> list[CorrelationRecord]:
        """Expire entries whose deadline has passed (call periodically)."""
        return self._expire_timeouts(force_all=False)

    def flush_all(self) -> list[CorrelationRecord]:
        """Expire all in-flight entries immediately (shutdown / tests)."""
        return self._expire_timeouts(force_all=True)

    # ------------------------------------------------------------------
    # Table helpers
    # ------------------------------------------------------------------

    def _new_entry(
        self, side: str, telemetry: ProbeTelemetry, now: int, proto_code: int
    ) -> _InFlight:
        return _InFlight(
            token=next(self._tokens),
            side=side,
            fingerprint=telemetry.fingerprint,
            probe_id=telemetry.probe_id,
            timestamp_ns=telemetry.timestamp_ns,
            seq=telemetry.seq,
            deadline_ns=now + self._timeout_ns,
            captured_len=telemetry.captured_len,
            proto_code=proto_code,
        )

    def _table_for(self, entry: _InFlight) -> dict[int, deque[_InFlight]]:
        return self._table if entry.side == "ingress" else self._table_p2

    def _push(self, entry: _InFlight) -> None:
        if len(self._live) >= _MAX_IN_FLIGHT:
            self._evict_oldest()
        self._table_for(entry).setdefault(entry.fingerprint, deque()).append(entry)
        self._live[entry.token] = entry
        heapq.heappush(self._heap, (entry.deadline_ns, entry.token))

    def _remove(self, entry: _InFlight) -> None:
        table = self._table_for(entry)
        queue = table.get(entry.fingerprint)
        if queue is not None:
            try:
                queue.remove(entry)
            except ValueError:
                pass
            if not queue:
                del table[entry.fingerprint]
        self._live.pop(entry.token, None)
        # Lazy heap deletion; rebuild when stale nodes dominate.
        if len(self._heap) > 2 * len(self._live) + 64:
            self._heap = [(e.deadline_ns, t) for t, e in self._live.items()]
            heapq.heapify(self._heap)

    @staticmethod
    def _oldest(
        table: dict[int, deque[_InFlight]],
        fp: int,
        predicate: Callable[[_InFlight], bool] | None = None,
    ) -> _InFlight | None:
        queue = table.get(fp)
        if not queue:
            return None
        for entry in queue:
            if predicate is None or predicate(entry):
                return entry
        return None

    def _recently_done(self, fp: int, now: int) -> bool:
        while self._done:
            oldest_fp, expiry = next(iter(self._done.items()))
            if expiry > now:
                break
            self._done.popitem(last=False)
        return fp in self._done

    def _mark_done(self, fp: int) -> None:
        self._done.pop(fp, None)
        self._done[fp] = time.time_ns() + self._timeout_ns
        if len(self._done) > _RECENT_CACHE:
            self._done.popitem(last=False)

    def _evict_oldest(self) -> None:
        """Capacity guard: expire the entry with the earliest deadline."""
        while self._heap:
            _, token = heapq.heappop(self._heap)
            entry = self._live.get(token)
            if entry is not None:
                self._expire_entry(entry)
                return

    # ------------------------------------------------------------------
    # Record creation
    # ------------------------------------------------------------------

    def _complete(
        self,
        *,
        p1: _InFlight,
        p2_ts: int,
        p2_seq: int,
        proto_code: int,
        deadline_ns: int | None = None,
    ) -> CorrelationRecord:
        rec = self._make_record(
            fp=p1.fingerprint,
            p1_ts=p1.timestamp_ns,
            p2_ts=p2_ts,
            p1_seq=p1.seq,
            p2_seq=p2_seq,
            match_state="matched",
            deadline_ns=deadline_ns if deadline_ns is not None else p1.deadline_ns,
            flags=0,
            client_probe_id=p1.probe_id,
            proto_code=proto_code,
            router_observed=p1.router_ts is not None,
            router_ts=p1.router_ts,
        )
        self.stats["matched"] += 1
        self._mark_done(p1.fingerprint)
        self._emit(rec)
        return rec

    def _expire_entry(self, entry: _InFlight) -> CorrelationRecord:
        if entry.side == "ingress" and entry.server_ts is not None:
            # Router and server saw it but no client report arrived in time:
            # it was delivered, measured over the router -> server segment.
            self._remove(entry)
            return self._complete(
                p1=entry,
                p2_ts=entry.server_ts,
                p2_seq=entry.server_seq or 0,
                proto_code=entry.proto_code,
                deadline_ns=entry.deadline_ns,
            )
        self._remove(entry)
        if entry.side == "ingress":
            # Router saw it -> lost on Link 2 (router -> server); else Link 1
            drop_link = "link_2" if entry.router_ts is not None else "link_1"
            rec = self._make_record(
                fp=entry.fingerprint,
                p1_ts=entry.timestamp_ns,
                p2_ts=None,
                p1_seq=entry.seq,
                p2_seq=None,
                match_state="unmatched",
                deadline_ns=entry.deadline_ns,
                flags=0,
                client_probe_id=entry.probe_id,
                proto_code=entry.proto_code,
                router_observed=entry.router_ts is not None,
                router_ts=entry.router_ts,
                drop_link=drop_link,
            )
            self.stats["unmatched"] += 1
        else:
            rec = self._make_record(
                fp=entry.fingerprint,
                p1_ts=None,
                p2_ts=entry.timestamp_ns,
                p1_seq=None,
                p2_seq=entry.seq,
                match_state="probe2_only",
                deadline_ns=entry.deadline_ns,
                flags=0,
                client_probe_id=None,
                proto_code=entry.proto_code,
            )
            self.stats["probe2_only"] += 1
        self._emit(rec)
        return rec

    def _expire_timeouts(self, *, force_all: bool = False) -> list[CorrelationRecord]:
        """Expire and emit records that exceeded the correlation timeout."""
        now = time.time_ns()
        emitted: list[CorrelationRecord] = []
        while self._heap:
            deadline, token = self._heap[0]
            if not force_all and deadline > now:
                break
            heapq.heappop(self._heap)
            entry = self._live.get(token)
            if entry is None:
                continue
            emitted.append(self._expire_entry(entry))
        return emitted

    @staticmethod
    def _dt_flags(t1_ns: int, t2_ns: int) -> int:
        """Flag clock skew if delay is negative or exceeds 5s."""
        delay = t2_ns - t1_ns
        if delay < 0 or delay > _CLOCK_SKEW_LIMIT_NS:
            return CLOCK_SKEW_SUSPECT
        return 0

    def _make_record(
        self,
        *,
        fp: int,
        p1_ts: int | None,
        p2_ts: int | None,
        p1_seq: int | None,
        p2_seq: int | None,
        match_state: str,
        deadline_ns: int,
        flags: int,
        client_probe_id: int | None = 1,
        proto_code: int = 1,
        router_observed: bool = False,
        router_ts: int | None = None,
        drop_link: str | None = None,
    ) -> CorrelationRecord:
        """Construct a CorrelationRecord with delay and client attribution."""
        delay_ns = None
        if p1_ts is not None and p2_ts is not None:
            delay_ns = p2_ts - p1_ts
            flags |= self._dt_flags(p1_ts, p2_ts)

        return CorrelationRecord(
            fingerprint=fp,
            probe1_observed=p1_ts is not None,
            probe2_observed=p2_ts is not None,
            match_state=match_state,
            deadline_ns=deadline_ns,
            created_at_ns=time.time_ns(),
            t1_ns=p1_ts,
            t2_ns=p2_ts,
            delay_ns=delay_ns,
            flags=flags,
            probe1_seq=p1_seq,
            probe2_seq=p2_seq,
            proto=_PROTO_MAP.get(proto_code, "TCP"),
            router_observed=router_observed,
            router_ts=router_ts,
            drop_link=drop_link,
            client_probe_id=client_probe_id,
        )

    def _emit(self, record: CorrelationRecord) -> None:
        """Emit record to callback, or keep it in ``records`` when none is set."""
        if self._on_record:
            try:
                self._on_record(record)
            except Exception:  # noqa: BLE001 - a bad subscriber never stops matching
                logger.exception("Correlation callback failed")
        else:
            self.records.append(record)

    # ------------------------------------------------------------------
    # Ingestion server & probe connections
    # ------------------------------------------------------------------

    async def start_server(self, host: str = "0.0.0.0", port: int = 9000) -> None:
        """Run the asyncio TCP server receiving 24-byte probe telemetry."""
        server = await asyncio.start_server(
            self._handle_probe_connection,
            host=host,
            port=port,
            reuse_address=True,
        )
        addrs = ", ".join(str(s.getsockname()) for s in server.sockets)
        logger.info("E3 TCP server listening on %s", addrs)
        async with server:
            await server.serve_forever()

    async def run_expiry_loop(self, interval_s: float = 0.1) -> None:
        """Expire overdue observations even when no new telemetry arrives."""
        while True:
            await asyncio.sleep(interval_s)
            try:
                self.flush_expired()
            except Exception:  # noqa: BLE001
                logger.exception("Expiry loop error")

    async def _handle_probe_connection(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        """Handle individual probe TCP session and connection lifecycle."""
        peer = writer.get_extra_info("peername")
        peer_ip = str(peer[0]) if peer else "unknown"
        conn_key = f"{peer_ip}:{peer[1] if peer else id(writer)}"
        probe_id: int | None = None
        try:
            probe_id = await self._read_preamble(reader, peer)
            self.connected_probes[conn_key] = {
                "conn_key": conn_key,
                "peer": peer,
                "ip": peer_ip,
                "port": peer[1] if peer else 0,
                "probe_id": probe_id,
                "connected_at": time.time(),
                "last_seen": time.time(),
                "records": 0,
            }
            logger.info("Probe %d connected from %s", probe_id, peer_ip)
            await self._read_records(reader, peer, conn_key)
        except asyncio.IncompleteReadError:
            logger.info("Probe %s (probe_id=%s) disconnected", peer, probe_id)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Probe %s error: %s", peer, exc)
        finally:
            if conn_key in self.connected_probes:
                del self.connected_probes[conn_key]
                logger.info("Probe %s unregistered", probe_id)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def _read_preamble(self, reader: asyncio.StreamReader, peer: Any) -> int:
        """Read and validate the 16-byte MSHK connection preamble.

        Bytes 6-7 carry the probe id (``backend.probe.client``); strict
        contract clients send 0 there, in which case the id is learned from
        the first record.
        """
        data = await reader.readexactly(_PREAMBLE_SIZE)
        magic = data[0:4]
        version = data[4]
        rec_sz = data[5]
        probe_id = int.from_bytes(data[6:8], "big")

        if magic != _PREAMBLE_MAGIC:
            raise ValueError(f"Bad preamble magic from {peer}: {magic!r}")
        if version != _PREAMBLE_VERSION:
            raise ValueError(f"Unsupported preamble version {version} from {peer}")
        if rec_sz != _RECORD_SIZE:
            raise ValueError(f"Unexpected record size {rec_sz} from {peer}")
        return probe_id

    async def _read_records(
        self, reader: asyncio.StreamReader, peer: Any, conn_key: str = ""
    ) -> None:
        """Stream and unpack fixed 24-byte telemetry records."""
        while True:
            data = await reader.readexactly(_RECORD_SIZE)
            try:
                telemetry = ProbeTelemetry.unpack(data)
            except ValueError as exc:
                logger.warning("Malformed record from %s: %s", peer, exc)
                continue
            info = self.connected_probes.get(conn_key)
            if info is not None:
                info["last_seen"] = time.time()
                info["records"] += 1
                # The record's probe id is authoritative (preamble may say 0).
                info["probe_id"] = telemetry.probe_id
                self.known_probes[telemetry.probe_id] = info["ip"]
            self.ingest(telemetry)

    def probe_status(self) -> dict[str, Any]:
        """Return snapshot of active probe connections."""
        now = time.time()
        active = [
            p for p in self.connected_probes.values()
            if (now - p.get("last_seen", 0)) < 30.0
        ]
        # Deduplicate by probe_id, keeping most active connection
        by_probe_id: dict[int, dict[str, Any]] = {}
        for p in active:
            pid = p["probe_id"]
            if pid not in by_probe_id or p.get("records", 0) >= by_probe_id[pid].get("records", 0):
                by_probe_id[pid] = p

        deduped_active = list(by_probe_id.values())
        client_probes = [
            p
            for p in deduped_active
            if p["probe_id"] not in (self._probe2_id, self._router_probe_id)
        ]
        p1 = client_probes[0] if client_probes else None
        p2 = next((p for p in deduped_active if p["probe_id"] == self._probe2_id), None)
        r = next((p for p in deduped_active if p["probe_id"] == self._router_probe_id), None)

        active_list = [
            {
                "ip": p["ip"],
                "probe_id": p["probe_id"],
                "records": p.get("records", 0),
                "connected_at": p.get("connected_at", now),
                "last_seen": p.get("last_seen", now),
                "role": (
                    "server" if p["probe_id"] == self._probe2_id
                    else "router" if p["probe_id"] == self._router_probe_id
                    else "client"
                ),
            }
            for p in deduped_active
        ]
        return {
            "probe1_connected": p1 is not None,
            "probe1_ip": p1["ip"] if p1 else None,
            "probe2_connected": p2 is not None,
            "probe2_ip": p2["ip"] if p2 else None,
            "router_connected": r is not None,
            "router_ip": r["ip"] if r else None,
            "active_clients": active_list,
            "total_connected": len(deduped_active),
            "known_probes": {str(k): v for k, v in self.known_probes.items()},
        }
