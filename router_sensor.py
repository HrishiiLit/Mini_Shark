#!/usr/bin/env python3
"""Mini-Shark Remote Packet Sensor (Design B: Router Tap -> Server Hub).

Captures full raw Ethernet frames on the Router VM (via Linux AF_PACKET raw
sockets with zero external dependencies, or Scapy/Npcap on Windows) and
streams batched raw frames over WebSocket (``/ws/sensor``) to the central
Mini-Shark Server Hub for full E2 Wireshark dissection and live UI display.

Usage:
  sudo python3 router_sensor.py --server 192.168.20.2:8001 --iface eth0
  sudo python3 router_sensor.py --server 192.168.20.2:8001 --iface eth0,eth1 --dedup
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import platform
import queue
import socket
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from backend.e1_capture.live import get_live_capturer

_BATCH_MAX_PACKETS = 32
_BATCH_FLUSH_INTERVAL_S = 0.025
_DEDUP_WINDOW_S = 0.050


class _StdlibWebSocketClient:
    """Minimal RFC 6455 WebSocket client using Python stdlib sockets only."""

    def __init__(self, host: str, port: int, path: str) -> None:
        self.host = host
        self.port = port
        self.path = path
        self.sock: socket.socket | None = None
        self._send_lock = threading.Lock()

    def connect(self, timeout: float = 5.0) -> None:
        """Open TCP socket with TCP_NODELAY and perform HTTP/1.1 WS upgrade."""
        sock = socket.create_connection((self.host, self.port), timeout=timeout)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {self.path} HTTP/1.1\r\n"
            f"Host: {self.host}:{self.port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        sock.sendall(req.encode("ascii"))

        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                sock.close()
                raise ConnectionError("Server closed connection during WebSocket handshake")
            buf += chunk
        status_line = buf.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
        if "101" not in status_line:
            sock.close()
            raise ConnectionError(f"WebSocket handshake rejected: {status_line}")
        sock.settimeout(None)
        self.sock = sock
        self._closed = False
        t = threading.Thread(target=self._recv_loop, daemon=True)
        t.start()

    def _recv_exact(self, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            if self.sock is None:
                raise ConnectionError("Socket closed")
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("Peer closed WebSocket")
            buf.extend(chunk)
        return bytes(buf)

    def _recv_loop(self) -> None:
        """Respond to server WebSocket PING frames with PONG so uvicorn never times out."""
        try:
            while not self._closed and self.sock is not None:
                hdr = self._recv_exact(2)
                opcode = hdr[0] & 0x0F
                masked = bool(hdr[1] & 0x80)
                length = hdr[1] & 0x7F
                if length == 126:
                    length = struct.unpack("!H", self._recv_exact(2))[0]
                elif length == 127:
                    length = struct.unpack("!Q", self._recv_exact(8))[0]
                mask = self._recv_exact(4) if masked else b""
                payload = self._recv_exact(length) if length else b""
                if masked and payload:
                    payload = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
                if opcode == 0x9:  # PING -> send PONG
                    self._send_frame(0xA, payload)
                elif opcode == 0x8:  # CLOSE
                    break
        except Exception:
            pass

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        if self.sock is None:
            raise ConnectionError("WebSocket is not connected")
        mask_key = os.urandom(4)
        length = len(payload)
        header = bytearray([0x80 | opcode])
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask_key)

        masked = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
        with self._send_lock:
            self.sock.sendall(bytes(header) + masked)

    def send_text(self, text: str) -> None:
        """Send a masked UTF-8 text frame."""
        self._send_frame(0x1, text.encode("utf-8"))

    def send_binary(self, data: bytes) -> None:
        """Send a masked binary frame."""
        self._send_frame(0x2, data)

    def close(self) -> None:
        """Send close frame (best effort) and close underlying TCP socket."""
        self._closed = True
        if self.sock is not None:
            try:
                self._send_frame(0x8, b"")
            except Exception:
                pass
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None


def _extract_ports_and_dedup_key(raw: bytes) -> tuple[int, int, bytes | None]:
    """Return ``(src_port, dst_port, dedup_key)`` from a raw Ethernet frame.

    The dedup key hashes IPv4/IPv6 invariant header + transport bytes while
    skipping Ethernet MACs, IP TTL, and IP checksum so the exact same packet
    crossing two router NICs (or hairpin ARP-spoofed NIC) deduplicates cleanly.
    """
    if len(raw) < 14:
        return 0, 0, None
    ethertype = (raw[12] << 8) | raw[13]
    offset = 14
    if ethertype == 0x8100 and len(raw) >= 18:
        ethertype = (raw[16] << 8) | raw[17]
        offset = 18

    sport = dport = 0
    dedup_key: bytes | None = None

    if ethertype == 0x0800 and len(raw) >= offset + 20:
        ihl = (raw[offset] & 0x0F) * 4
        proto = raw[offset + 9]
        ip_id = raw[offset + 4 : offset + 6]
        src_dst = raw[offset + 12 : offset + 20]
        l4_off = offset + ihl
        if proto in (6, 17) and len(raw) >= l4_off + 4:
            sport, dport = struct.unpack_from("!HH", raw, l4_off)
        dedup_key = hashlib.blake2b(
            bytes([proto]) + ip_id + src_dst + raw[l4_off : l4_off + 48],
            digest_size=8,
        ).digest()
    elif ethertype == 0x86DD and len(raw) >= offset + 40:
        nxt = raw[offset + 6]
        src_dst = raw[offset + 8 : offset + 40]
        l4_off = offset + 40
        if nxt in (6, 17) and len(raw) >= l4_off + 4:
            sport, dport = struct.unpack_from("!HH", raw, l4_off)
        dedup_key = hashlib.blake2b(
            bytes([nxt]) + src_dst + raw[l4_off : l4_off + 48],
            digest_size=8,
        ).digest()

    return sport, dport, dedup_key


def _capture_worker(
    iface: str | None,
    server_host: str,
    out_q: queue.Queue,
    stop_event: threading.Event,
    exclude_ports: frozenset[int],
    bpf_filter: str,
) -> None:
    """Capture frames from *iface* and push ``(ts, raw, key)`` tuples to *out_q*."""
    capturer = get_live_capturer(iface=iface, timeout=0.05, target_host=server_host)
    print(f"  [Sensor] Capturing on '{capturer.iface}' ({type(capturer).__name__})", flush=True)
    try:
        while not stop_event.is_set():
            try:
                pkts_iter = capturer.iter_capture(count=32, bpf_filter=bpf_filter)
                for pkt in pkts_iter:
                    if stop_event.is_set():
                        break
                    sport, dport, key = _extract_ports_and_dedup_key(pkt.raw_bytes)
                    if sport in exclude_ports or dport in exclude_ports:
                        continue
                    try:
                        out_q.put_nowait((pkt.timestamp, pkt.raw_bytes, key))
                    except queue.Full:
                        try:
                            out_q.get_nowait()
                        except queue.Empty:
                            pass
                        try:
                            out_q.put_nowait((pkt.timestamp, pkt.raw_bytes, key))
                        except queue.Full:
                            pass
            except Exception as exc:
                print(f"  [Sensor] Capture warning on {iface}: {exc}", flush=True)
                time.sleep(0.25)
                continue
    finally:
        if hasattr(capturer, "close"):
            capturer.close()


def run_sensor(args: argparse.Namespace) -> None:
    """Run capture worker threads and stream batched frames to Server WS."""
    host, port_str = args.server.rsplit(":", 1)
    port = int(port_str)

    ifaces = [i.strip() for i in args.iface.split(",") if i.strip()] if args.iface else [""]
    dedup_enabled = args.dedup or len(ifaces) > 1
    exclude_ports = {port, 9000, 9001, 5173}
    if not args.include_ssh:
        exclude_ports.add(22)
    exclude_fset = frozenset(exclude_ports)

    iface_label = ",".join(i or "auto" for i in ifaces)
    ws_path = (
        f"/ws/sensor?sensor_id={args.sensor_id}"
        f"&name={args.name.replace(' ', '%20')}"
        f"&iface={iface_label.replace(' ', '%20')}"
    )

    print("=" * 64, flush=True)
    print("  Mini-Shark Remote Packet Sensor (Design B)", flush=True)
    print("=" * 64, flush=True)
    print(f"  Sensor ID   : {args.sensor_id}", flush=True)
    print(f"  Name        : {args.name}", flush=True)
    print(f"  Interfaces  : {iface_label}", flush=True)
    print(f"  Server WS   : ws://{host}:{port}{ws_path}", flush=True)
    print(f"  Dedup       : {'enabled' if dedup_enabled else 'disabled'}", flush=True)
    print(f"  Skip Ports  : {sorted(exclude_fset)}", flush=True)
    print("=" * 64, flush=True)

    pkt_queue: queue.Queue = queue.Queue(maxsize=4096)
    stop_event = threading.Event()
    threads: list[threading.Thread] = []
    for ifc in ifaces:
        t = threading.Thread(
            target=_capture_worker,
            args=(ifc or None, host, pkt_queue, stop_event, exclude_fset, args.filter),
            daemon=True,
        )
        t.start()
        threads.append(t)

    recent_keys: dict[bytes, float] = {}
    sent_count = 0
    dedup_dropped = 0
    ws_client: _StdlibWebSocketClient | None = None

    def ensure_connected() -> _StdlibWebSocketClient:
        nonlocal ws_client
        while not stop_event.is_set():
            if ws_client is not None:
                return ws_client
            try:
                client = _StdlibWebSocketClient(host, port, ws_path)
                client.connect()
                client.send_text(json.dumps({
                    "type": "register",
                    "sensor_id": args.sensor_id,
                    "name": args.name,
                    "iface": iface_label,
                }))
                print(f"  [Sensor] Connected to Server ws://{host}:{port}/ws/sensor", flush=True)
                ws_client = client
                return client
            except Exception as exc:
                print(f"  [Sensor] Waiting for Server ({exc}) — retrying in 2s...", flush=True)
                time.sleep(2.0)
        raise KeyboardInterrupt

    batch = bytearray()
    batch_count = 0
    last_flush = time.time()
    last_stats = time.time()

    try:
        while not stop_event.is_set():
            client = ensure_connected()
            try:
                ts, raw, key = pkt_queue.get(timeout=_BATCH_FLUSH_INTERVAL_S)
                if dedup_enabled and key is not None:
                    now = time.time()
                    prev = recent_keys.get(key)
                    if prev is not None and (now - prev) < _DEDUP_WINDOW_S:
                        dedup_dropped += 1
                        continue
                    recent_keys[key] = now
                    if len(recent_keys) > 2048:
                        cutoff = now - _DEDUP_WINDOW_S
                        recent_keys = {k: v for k, v in recent_keys.items() if v >= cutoff}

                batch.extend(struct.pack("!dI", ts, len(raw)))
                batch.extend(raw)
                batch_count += 1
            except queue.Empty:
                pass

            now = time.time()
            if batch_count > 0 and (
                batch_count >= _BATCH_MAX_PACKETS or (now - last_flush) >= _BATCH_FLUSH_INTERVAL_S
            ):
                try:
                    client.send_binary(bytes(batch))
                    sent_count += batch_count
                    batch.clear()
                    batch_count = 0
                    last_flush = now
                except Exception as exc:
                    print(f"  [Sensor] Stream disconnected ({exc}), reconnecting...", flush=True)
                    client.close()
                    ws_client = None
                    batch.clear()
                    batch_count = 0

            if now - last_stats >= 10.0:
                print(
                    f"  [Sensor] Streamed {sent_count} frames"
                    + (f" (deduped {dedup_dropped})" if dedup_enabled else ""),
                    flush=True,
                )
                last_stats = now

    except KeyboardInterrupt:
        print("\n  [Sensor] Stopping...", flush=True)
    finally:
        stop_event.set()
        if ws_client is not None:
            ws_client.close()
        for t in threads:
            t.join(timeout=1.0)
        print(f"  [Sensor] Stopped. Total streamed: {sent_count} frames.", flush=True)


def main() -> None:
    """CLI entry point for Mini-Shark Remote Packet Sensor."""
    parser = argparse.ArgumentParser(description="Mini-Shark Remote Packet Sensor (Router Tap)")
    parser.add_argument(
        "--server",
        required=True,
        help="Central Server Hub host:port (e.g. 192.168.20.2:8001)",
    )
    parser.add_argument(
        "--iface",
        default="",
        help="Interface(s) to sniff, comma-separated (e.g. eth0 or eth0,eth1)",
    )
    parser.add_argument("--sensor-id", default="router", help="Unique sensor ID (default: router)")
    parser.add_argument("--name", default=platform.node() or "Router-VM", help="Display name in UI")
    parser.add_argument(
        "--dedup",
        action="store_true",
        help="Deduplicate identical L3/L4 packets seen across multiple NICs or ARP-spoof hairpin",
    )
    parser.add_argument(
        "--include-ssh",
        action="store_true",
        help="Include SSH (port 22) traffic (excluded by default)",
    )
    parser.add_argument("--filter", default="", help="Optional BPF filter (Scapy backends)")
    args = parser.parse_args()

    if ":" not in args.server or not args.server.rsplit(":", 1)[1].isdigit():
        print("Error: --server must be host:port, e.g. 192.168.20.2:8001")
        sys.exit(1)

    run_sensor(args)


if __name__ == "__main__":
    main()
