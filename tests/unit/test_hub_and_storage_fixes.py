"""Regression tests for the production correlation hub, wire format and storage."""

from __future__ import annotations

import sqlite3
import struct
import time

from backend.e2_dissection import ProtocolDissector
from backend.e3_flows.correlator import CorrelationHub, is_heartbeat
from backend.e4_query.diagnostics import rule_bufferbloat
from backend.e4_query.storage import CaptureStore
from backend.models import CorrelationRecord, Packet, ProbeTelemetry
from run_probe import _CopyDeduplicator, _matches_filter, _parse_filter


def _rec(fp, ts, seq, probe, flags=0x11, length=100):
    return ProbeTelemetry(fp, ts, seq, probe, flags, length)


def _icmp_echo_frame() -> bytes:
    eth = b"\x00" * 12 + struct.pack("!H", 0x0800)
    icmp = struct.pack("!BBHHH", 8, 0, 0, 0x1234, 1)
    ip = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp), 7, 0, 64, 1, 0,
        bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]),
    )
    return eth + ip + icmp


# --- hub -------------------------------------------------------------------

def test_heartbeat_is_not_matched_as_a_packet():
    records = []
    hub = CorrelationHub(on_record=records.append)
    hub.ingest(_rec(0, time.time_ns(), 1, 1, flags=0x13, length=0))
    hub.ingest(_rec(0, time.time_ns(), 1, 2, flags=0x13, length=0))
    hub.flush_all()
    assert records == []
    assert hub.stats["heartbeats"] == 2
    assert hub.in_flight == 0


def test_icmp_records_use_type_6_not_the_heartbeat_type():
    dissector = ProtocolDissector()
    packet = Packet(0, time.time(), len(_icmp_echo_frame()), _icmp_echo_frame())
    decoded = dissector.dissect_one(packet)
    telemetry = dissector.make_telemetry(decoded, packet, probe_id=1)
    assert telemetry is not None
    assert telemetry.type_flags == 0x16
    assert not is_heartbeat(telemetry)

    records = []
    hub = CorrelationHub(on_record=records.append)
    hub.ingest(telemetry)
    hub.ingest(ProbeTelemetry(telemetry.fingerprint, telemetry.timestamp_ns + 1_000_000,
                              0, 2, 0x16, telemetry.captured_len))
    assert records[0].match_state == "matched"
    assert records[0].proto == "ICMP"


def test_retransmission_is_matched_fifo_not_dropped():
    records = []
    hub = CorrelationHub(on_record=records.append)
    base = time.time_ns()
    hub.ingest(_rec(0xAB, base, 1, 1))
    hub.ingest(_rec(0xAB, base + 10_000_000, 2, 1))  # retransmission
    hub.ingest(_rec(0xAB, base + 1_000_000, 1, 2))
    hub.ingest(_rec(0xAB, base + 11_000_000, 2, 2))
    hub.flush_all()
    assert [r.match_state for r in records] == ["matched", "matched"]
    assert [r.delay_ns for r in records] == [1_000_000, 1_000_000]
    assert hub.stats["duplicate_t2"] == 0


def test_exact_replay_is_ignored():
    records = []
    hub = CorrelationHub(on_record=records.append)
    t = _rec(0xCD, time.time_ns(), 5, 1)
    hub.ingest(t)
    hub.ingest(t)  # same batch re-sent after reconnect
    hub.flush_all()
    assert len(records) == 1
    assert hub.stats["duplicate_t2"] == 1


def test_client_probe_id_is_a_real_field():
    records = []
    hub = CorrelationHub(on_record=records.append)
    base = time.time_ns()
    hub.ingest(_rec(0xEF, base, 1, 11))
    hub.ingest(_rec(0xEF, base + 2_000_000, 1, 2))
    assert records[0].client_probe_id == 11


def test_router_after_server_does_not_create_false_drop():
    records = []
    hub = CorrelationHub(on_record=records.append)
    base = time.time_ns()
    hub.ingest(_rec(0x77, base + 2_000_000, 1, 2))   # server report first
    hub.ingest(_rec(0x77, base + 1_000_000, 1, 10))  # late router report
    hub.ingest(_rec(0x77, base, 1, 1))               # client report
    hub.flush_all()
    assert [r.match_state for r in records] == ["matched"]


def test_one_armed_router_double_copy_is_not_a_false_drop():
    """An ARP-spoofing router sees each packet twice (in and out on ens33)."""
    records = []
    hub = CorrelationHub(on_record=records.append)
    base = time.time_ns()
    # Router copies arrive before the client's batch, then after the server.
    hub.ingest(_rec(0x99, base + 300_000, 1, 10))
    hub.ingest(_rec(0x99, base + 400_000, 2, 10))
    hub.ingest(_rec(0x99, base, 1, 1))
    hub.ingest(_rec(0x99, base + 900_000, 1, 2))
    hub.ingest(_rec(0x98, base, 2, 1))
    hub.ingest(_rec(0x98, base + 800_000, 2, 2))
    hub.ingest(_rec(0x98, base + 300_000, 3, 10))  # late router copies after match
    hub.ingest(_rec(0x98, base + 400_000, 4, 10))
    hub.flush_all()
    assert [r.match_state for r in records] == ["matched", "matched"]
    assert records[0].router_observed is True
    assert hub.stats["router_duplicates"] == 3


def test_slow_client_report_after_router_and_server_is_matched():
    """Client batch arrives last: must not become a false Link-1 drop."""
    records = []
    hub = CorrelationHub(on_record=records.append)
    base = time.time_ns()
    hub.ingest(_rec(0x55, base + 300_000, 1, 10))   # router
    hub.ingest(_rec(0x55, base + 900_000, 1, 2))    # server
    assert records == []                            # waits for the client
    hub.ingest(_rec(0x55, base, 7, 129))            # slow client batch
    hub.flush_all()
    assert len(records) == 1
    rec = records[0]
    assert rec.match_state == "matched" and rec.client_probe_id == 129
    assert rec.router_observed and rec.delay_ns == 900_000


def test_router_and_server_without_client_is_delivered_not_lost():
    records = []
    hub = CorrelationHub(on_record=records.append)
    base = time.time_ns()
    hub.ingest(_rec(0x56, base, 1, 10))
    hub.ingest(_rec(0x56, base + 400_000, 1, 2))
    hub.flush_all()
    assert [(r.match_state, r.client_probe_id, r.delay_ns) for r in records] == [
        ("matched", 10, 400_000)
    ]


# --- storage ---------------------------------------------------------------

def test_correlation_roundtrip_keeps_multi_hop_fields():
    store = CaptureStore(":memory:")
    rec = CorrelationRecord(
        fingerprint=2**64 - 5, probe1_observed=True, probe2_observed=False,
        t1_ns=1, match_state="unmatched", deadline_ns=2, proto="UDP",
        router_observed=True, router_ts=3, drop_link="link_2", client_probe_id=11,
    )
    store.store_correlations([rec])
    (back,) = store.fetch_correlations()
    assert back.fingerprint == rec.fingerprint
    assert (back.proto, back.router_observed, back.router_ts) == ("UDP", True, 3)
    assert (back.drop_link, back.client_probe_id) == ("link_2", 11)
    stats = store.correlation_stats()
    assert stats["link_2_drops"] == 1 and stats["link_1_drops"] == 0
    store.store_correlations([
        CorrelationRecord(fingerprint=7, probe1_observed=True, probe2_observed=True,
                          t1_ns=1, t2_ns=2_000_001, delay_ns=2_000_000,
                          match_state="matched", client_probe_id=12, router_observed=True),
    ])
    by = {c["probe_id"]: c for c in store.correlation_stats()["by_client"]}
    assert by[11]["lost"] == 1 and by[11]["link_2_drops"] == 1 and by[11]["loss_rate"] == 1.0
    assert by[12]["matched"] == 1 and by[12]["avg_delay_ms"] == 2.0 and by[12]["via_router"] == 1
    assert store.clear_correlations() == {"correlations_deleted": 2, "alerts_deleted": 0}
    assert store.correlation_stats()["total_records"] == 0


def test_v2_database_is_migrated_to_v3(tmp_path):
    path = str(tmp_path / "old.db")
    store = CaptureStore(path)
    store.close()
    conn = sqlite3.connect(path)
    conn.execute("DROP TABLE correlation_records")
    conn.execute(
        "CREATE TABLE correlation_records (id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "fingerprint INTEGER NOT NULL, probe1_observed INTEGER NOT NULL DEFAULT 0, "
        "probe2_observed INTEGER NOT NULL DEFAULT 0, match_state TEXT NOT NULL, "
        "deadline_ns INTEGER NOT NULL, created_at_ns INTEGER NOT NULL, t1_ns INTEGER, "
        "t2_ns INTEGER, delay_ns INTEGER, flags INTEGER NOT NULL DEFAULT 0, "
        "probe1_seq INTEGER, probe2_seq INTEGER)"
    )
    conn.execute("INSERT INTO correlation_records (fingerprint, match_state, deadline_ns, "
                 "created_at_ns) VALUES (1, 'matched', 0, 0)")
    conn.execute("PRAGMA user_version = 2")
    conn.commit()
    conn.close()

    store = CaptureStore(path)
    (old,) = store.fetch_correlations()
    assert old.proto == "TCP" and old.drop_link is None
    assert store._conn.execute("PRAGMA user_version").fetchone()[0] == 3
    store.close()


# --- diagnostics -------------------------------------------------------------

def test_bufferbloat_needs_chronological_order():
    rising = [
        CorrelationRecord(fingerprint=i, probe1_observed=True, probe2_observed=True,
                          delay_ns=(1 + i) * 2_000_000, match_state="matched")
        for i in range(10)
    ]
    assert rule_bufferbloat(rising) is not None
    # Newest-first (as the DB returns them) hides the trend:
    assert rule_bufferbloat(list(reversed(rising))) is None


def test_loss_alert_names_link_and_client_and_is_not_repeated():
    from backend.e4_query.engine import QueryEngine

    recs = [CorrelationRecord(fingerprint=i, probe1_observed=True, probe2_observed=True,
                              delay_ns=1_000_000, match_state="matched", client_probe_id=11)
            for i in range(18)]
    recs += [CorrelationRecord(fingerprint=100 + i, probe1_observed=True, probe2_observed=False,
                               match_state="unmatched", client_probe_id=12,
                               drop_link="link_1" if i < 2 else "link_2")
             for i in range(3)]
    engine = QueryEngine(":memory:")
    first = engine.diagnose(recs)
    loss = next(a for a in first if a.category == "PACKET_LOSS")
    assert loss.metrics["link_1_drops"] == 2 and loss.metrics["link_2_drops"] == 1
    assert loss.metrics["worst_client_probe"] == 12
    assert engine.diagnose(recs) == []          # same problem again within a minute
    assert len(engine.alerts()) == 1
    assert engine.repo.clear_alerts() == 1 and engine.alerts() == []


def test_clock_skewed_records_do_not_distort_delay_stats():
    store = CaptureStore(":memory:")
    store.store_correlations([
        CorrelationRecord(fingerprint=1, probe1_observed=True, probe2_observed=True,
                          delay_ns=2_000_000, match_state="matched", client_probe_id=11),
        CorrelationRecord(fingerprint=2, probe1_observed=True, probe2_observed=True,
                          delay_ns=-23_000_000, flags=1, match_state="matched", client_probe_id=11),
        CorrelationRecord(fingerprint=3, probe1_observed=True, probe2_observed=True,
                          delay_ns=31_000_000_000, flags=1, match_state="matched", client_probe_id=11),
    ])
    stats = store.correlation_stats()
    assert stats["avg_delay_ms"] == 2.0 and stats["max_delay_ms"] == 2.0
    assert stats["clock_skew_records"] == 2 and stats["delay_samples"] == 1
    assert stats["by_client"][0]["clock_skew_records"] == 2


# --- probe filter ------------------------------------------------------------

def _decoded_udp(sport: int, dport: int):
    eth = b"\x00" * 12 + struct.pack("!H", 0x0800)
    udp = struct.pack("!HHHH", sport, dport, 8, 0)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28, 1, 0, 64, 17, 0,
                     bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]))
    raw = eth + ip + udp
    return ProtocolDissector().dissect_one(Packet(0, 0.0, len(raw), raw))


def test_probe_drops_forwarded_copy_but_keeps_retransmission():
    d = _CopyDeduplicator(50)
    assert not d.seen(0xAA, 100.000)
    assert d.seen(0xAA, 100.004)        # router's forwarded copy, 4 ms later
    assert not d.seen(0xAA, 100.400)    # retransmission after RTO is kept
    assert not d.seen(0xBB, 100.401)
    assert not _CopyDeduplicator(0).seen(0xAA, 1.0) and not _CopyDeduplicator(0).seen(0xAA, 1.0)


def test_probe_filter_port_is_not_treated_as_host():
    pkt = _decoded_udp(5000, 53)
    assert _matches_filter(pkt, _parse_filter("port 53"))
    assert _matches_filter(pkt, _parse_filter("udp and dst port 53"))
    assert not _matches_filter(pkt, _parse_filter("port 80"))
    assert _matches_filter(pkt, _parse_filter("host 10.0.0.2"))
    assert _matches_filter(pkt, _parse_filter("10.0.0.1"))
    assert not _matches_filter(pkt, _parse_filter("src host 10.0.0.2"))
    assert not _matches_filter(pkt, _parse_filter("tcp"))
    assert _matches_filter(pkt, _parse_filter("tcp or udp"))
    assert _matches_filter(pkt, _parse_filter("not tcp"))
    assert not _matches_filter(pkt, _parse_filter("udp and not port 53"))
    two_clients = ("host 192.168.130.129 and host 192.168.130.128 or "
                   "host 10.0.0.1 and host 10.0.0.2")
    assert _matches_filter(pkt, _parse_filter(two_clients))
    assert not _matches_filter(pkt, _parse_filter("host 192.168.130.129 or host 10.9.9.9"))
    assert _parse_filter("(tcp or udp)") is None  # brackets -> backend BPF decides
