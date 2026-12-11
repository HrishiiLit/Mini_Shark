# Mini-Shark — Network Traffic Monitoring, Protocol Analysis & Multi-Point Latency Tracing

**Course project:** Network Traffic Monitoring & Protocol Analysis Mini-Project (`23ECNP301`)
**Department:** Computer Science & Engineering (Artificial Intelligence), KLE Technological University
**Team 07** · Guide: **Prof. Pooja Shettar** · Academic year 2026–2027

Mini-Shark is a Wireshark-style packet analyser that also does something Wireshark cannot do on its own:
it follows the **same packet** as it crosses several machines (client → router → server), measures the
one-way delay, and tells you **on which link** a packet was lost.

---

## 1. What it does

| Mode | Purpose | Example question it answers |
|---|---|---|
| **Packet Analyzer** | Capture live traffic or open a `.pcap/.pcapng`, decode every layer, inspect the protocol tree and raw bytes, filter, follow TCP streams, view statistics. | "Show me every HTTP request client 2 sent to port 8080." |
| **Distributed Tracing** | Probes on several machines report a compact fingerprint of every packet; a central hub matches the reports. | "Did this packet reach the server? How long did it take? If it was lost — between the client and the router, or between the router and the server?" |

Everything shown in the web UI comes from **real captured frames** — the UI contains no simulated or demo traffic.

---

## 2. Team and engines

| Engine | Name (course spec) | Owner | USN | Main code |
|:---:|---|---|:---:|---|
| **E1** | Capture & Ingestion | M Janaki | `01fe24bci067` | [`backend/e1_capture/`](backend/e1_capture/) |
| **E2** | Protocol Analysis & Packet Dissection | Chhavi Mishra | `01fe24bci066` | [`backend/e2_dissection/`](backend/e2_dissection/) |
| **E3** | Filtering & Query / Flows & Correlation | Hrishikesh Patil | `01fe24bci043` | [`backend/e3_flows/`](backend/e3_flows/) |
| **E4** | Statistics, Flow & Expert Analysis | Vaibhav Kumar | `01fe24bci0…` | [`backend/e4_query/`](backend/e4_query/) |

Shared pieces: data models ([`backend/models.py`](backend/models.py)), engine interfaces
([`backend/interfaces.py`](backend/interfaces.py)), typed errors ([`backend/errors.py`](backend/errors.py)),
the offline pipeline ([`backend/pipeline.py`](backend/pipeline.py)), the REST/WebSocket API
([`backend/api/routes.py`](backend/api/routes.py)) and the web UI ([`backend/static/index.html`](backend/static/index.html)).

---

## 3. Architecture

### Data flow through the engines

```
 NIC / PCAP ─► E1 Capture ─► E2 Dissection ─────────────► E3 Flows / Correlation ─► E4 Storage · Query · Diagnostics ─► Web UI
              (Packet)        (layers, BLAKE2b               (5-tuple flows,              (SQLite, filter language,
                               fingerprint, DNS entropy)      matched / lost packets)      alerts, statistics)
```

### Two data pipelines feed the web UI

```
 Pipeline A — full packets (Packet Analyzer)
   router NIC ─► router_sensor.py ─► WebSocket /ws/sensor ─► E2 on the server ─► SSE /captures/stream ─► browser

 Pipeline B — fingerprints (Distributed Tracing)
   every probe: capture ─► E2 ─► 64-bit fingerprint ─► 24-byte record ─► TCP :9000 ─► correlation hub ─► SQLite + WebSocket /ws/live ─► browser
```

### Processes and ports

| Component | Runs on | Port | File |
|---|---|---|---|
| Web UI + REST/SSE/WebSocket API | server | **8001** | [`backend/main.py`](backend/main.py) |
| Correlation hub (probe telemetry) | server (same process) | **9000/TCP** | [`backend/e3_flows/correlator.py`](backend/e3_flows/correlator.py) |
| Probe | each traced machine | → 9000 | [`run_probe.py`](run_probe.py) |
| Remote packet sensor | router | → 8001 `/ws/sensor` | [`router_sensor.py`](router_sensor.py) |
| ARP spoofer (lab only) | router | — | [`arp_spoof.py`](arp_spoof.py) |
| Test target app | server | 8080 HTTP, 9500 UDP | [`scripts/traffic_receiver.py`](scripts/traffic_receiver.py) |

---

## 4. The four engines in detail

### E1 — Capture & Ingestion · [`backend/e1_capture/`](backend/e1_capture/)
- **Linux:** raw `AF_PACKET` socket (`SOCK_RAW`, `ETH_P_ALL`) bound to an interface, **promiscuous mode** via
  `PACKET_ADD_MEMBERSHIP`, `select()` with short timeouts, one persistent socket (no frames lost between bursts).
  No third-party libraries; needs root or `CAP_NET_RAW`.
- **Windows:** Scapy + Npcap driver; kernel-side **BPF filters**.
- **PCAP/PCAPNG files:** format detected from the **magic number** (byte order and µs/ns timestamps), records
  streamed with a generator (large files never fully in memory), truncated records raise `CorruptCaptureError`.
  PCAPNG via `dpkt`.
- Output: `Packet(index, timestamp, length, raw_bytes)`.

### E2 — Protocol Analysis & Dissection · [`backend/e2_dissection/`](backend/e2_dissection/)
- **Layered parser driven by a dispatch table** (`DissectorRegistry`): `(namespace, id) → handler`, e.g.
  `ethertype 0x0800 → IPv4`, `ipproto 6 → TCP`, `port 53 → DNS`. Each handler returns
  `(layer, payload, next_dispatch)`; adding a protocol is one `register()` call.
- Protocols: Ethernet II, 802.1Q VLAN, ARP, IPv4 (incl. fragment detection), IPv6, TCP, UDP, ICMP/ICMPv6,
  DNS (with name-compression pointers, max 16 jumps), HTTP/1.x, TLS record/handshake, DHCP.
- **Error containment:** a damaged header never stops a capture — the packet keeps the layers decoded so far.
- **Path-invariant fingerprint:** BLAKE2b with an 8-byte digest over fields that routers do *not* change
  (IP src/dst/protocol/ID, TCP ports+seq, UDP ports+length, ICMP type/code/id/seq). TTL, checksums and MACs are
  excluded. Fields are name-tagged before hashing so different protocols cannot collide.
- **DNS Shannon entropy** of the query name (H > 4.2 bits ⇒ suspected DNS tunnelling).
- **Telemetry record:** 24 bytes, `struct "!QQIBBH"` (fingerprint, timestamp ns, seq, probe id, type flags,
  length). Record types: 1 TCP, 2 UDP, **3 heartbeat**, 4 DNS, 5 HTTP, 6 ICMP.

### E3 — Flows & Correlation · [`backend/e3_flows/`](backend/e3_flows/)
- **Offline flows** (`FlowGrouper`): conversations keyed by a **canonical 5-tuple** (endpoints sorted so A→B and
  B→A share one flow); packets without a 5-tuple go to an explicit "ungrouped" bucket.
- **Correlation hub** (`CorrelationHub`, asyncio TCP server on :9000):
  - **Hash table** `fingerprint → FIFO queue` of waiting observations — O(1) matching, retransmissions paired in order.
  - **Binary min-heap** of deadlines with lazy deletion — O(log n) expiry; a background task expires every 100 ms.
  - Match window **500 ms**; result per packet: *matched* (with delay T₂ − T₁), *lost on Link 1* (router never saw
    it), *lost on Link 2* (router saw it, server did not), or *server-only*.
  - Robust to real lab effects: heartbeats ignored, exact re-sends ignored (bounded `OrderedDict` cache), duplicate
    router copies ignored, slow client batches waited for, capacity cap of 50 000 in-flight entries.
- A stricter reference implementation (`CorrelationEngine` + `TelemetryServer`) documents the formal wire contract.

### E4 — Storage, Query, Statistics & Diagnostics · [`backend/e4_query/`](backend/e4_query/)
- **SQLite in WAL mode**, parameterised SQL only, batched writes, schema migrations via `PRAGMA user_version`
  (now v3: protocol, router-seen, drop link, client probe per record).
- **Flow query language** (`compile_filter`): regex **lexer** → **recursive-descent parser** (`&&` binds tighter
  than `||`) → AST → parameterised `WHERE` clause. Example: `protocol == "TCP" && bytes > 1000`.
- **Statistics:** totals, loss rate, delay (clock-skewed records excluded), Link 1/Link 2 drops, per-client health.
- **Diagnostic rules** (at most one alert per type per minute):

| Rule | Fires when |
|---|---|
| Packet loss | > 5 % of traced packets lost (critical > 20 %); reports Link 1/Link 2 split and worst client |
| Bufferbloat | least-squares slope of delay > 0.5 ms per packet (queue building up) |
| Application freeze | average one-way delay > 150 ms |
| DNS exfiltration | any DNS query name with entropy > 4.2 bits |

---

## 5. Subject concepts involved

### Computer networks
- **OSI / TCP-IP layering** — the dissector walks L2 → L7 exactly as the layers are encapsulated.
- **Ethernet & MAC addressing**, **ARP** (IP → MAC resolution) and **ARP spoofing** (used in the lab to place the
  router in the path of a same-subnet client).
- **IPv4/IPv6** headers, **TTL** decrement per hop, header checksums, **fragmentation**.
- **IP routing** (default gateway, return routes, `ip_forward`), **NAT / masquerading**.
- **TCP** (3-way handshake, sequence/ack numbers, flags, windows, retransmissions), **UDP**, **ICMP** echo.
- **Application protocols:** DNS (incl. name compression), HTTP/1.x, TLS records, DHCP.
- **MTU** (1500 B) and batching; **Nagle's algorithm** and `TCP_NODELAY`.
- **Packet capture:** raw sockets, promiscuous mode, **BPF** filters, PCAP/PCAPNG formats.
- **Network measurement:** one-way delay, loss localisation, clock synchronisation (NTP).

### Data structures & algorithms
| Concept | Where | Cost |
|---|---|---|
| Hash table (dict) | hub matching, decoder registry, flow grouping | O(1) |
| FIFO queue (deque) | packets with the same fingerprint | O(1) |
| Binary min-heap + lazy deletion | match deadlines / timeouts | O(log n) |
| LRU-style bounded cache (OrderedDict) | duplicate / replay detection | O(1) |
| B-tree indexes (SQLite) | stored records | O(log n) |
| Lexer + recursive-descent parser + AST | flow query language, probe filters | O(length) |
| Canonical keys (sorted endpoints) | bidirectional flows | — |

### Hashing & information theory
- **Cryptographic hash as an identifier:** BLAKE2b-64; collision probability ≈ n² / 2⁶⁵ (≈ 7·10⁻¹¹ for 50 000
  packets in flight).
- **Shannon entropy** H(X) = −Σ p(x) log₂ p(x) for DNS tunnelling detection.

### Statistics
- Loss rate, mean/max delay, **least-squares linear regression** (bufferbloat trend).

### Operating systems & concurrency
- **Event-loop concurrency** (`asyncio`): one thread serves all probe connections without locks.
- Threads for blocking capture calls (`run_in_executor`), processes/daemons (`setsid`), Linux capabilities.

### Databases
- SQLite, **write-ahead logging**, transactions, parameterised queries (**SQL-injection** defence), migrations.

### Web & software engineering
- REST, **Server-Sent Events**, **WebSockets** (text + binary frames), single-page UI.
- Engine interfaces/contracts, typed errors, unit + integration testing, CI.

---

## 6. Tech stack

```mermaid
flowchart TB
    subgraph L1["Capture & Protocol Analysis (E1 & E2)"]
        E1["Capture: Linux AF_PACKET (stdlib), Scapy >= 2.5 + Npcap (Windows), dpkt (PCAP/PCAPNG)"]
        E2["Dissection: DissectorRegistry (L2-L7), hashlib.blake2b (BLAKE2b-64), Shannon Entropy H(X)"]
    end

    subgraph L2["Correlation, Storage & Diagnostics (E3 & E4)"]
        E3["Correlation: asyncio TCP (:9000), Dict Queues + heapq Min-Heap (500ms window)"]
        E4["Storage & Query: SQLite 3 (WAL mode), SQLAlchemy, AST Filter Compiler, 4 Diagnostic Rules"]
    end

    subgraph L3["Backend API & Streaming"]
        API["FastAPI >= 0.109 + Uvicorn standard | REST, SSE (/captures/stream), WebSockets (/ws/live, /ws/sensor)"]
    end

    subgraph L4["User Interfaces"]
        UI1["Primary Web UI: Single-File HTML5 / CSS3 / Vanilla JS (3-Pane Wireshark, Inter + JetBrains Mono)"]
        UI2["Optional 3D UI: React 19 + TypeScript + Vite 8 + Tailwind CSS 4 + Three.js + Zustand 5"]
    end

    subgraph L5["Virtual Lab & QA"]
        LAB["VMware Workstation (vmrun), Ubuntu 22.04 VMs, nmcli, iptables NAT, tc netem, Paramiko SSH"]
        QA["QA & CI: pytest >= 8, httpx, anyio, Ruff, Black, oxlint, GitHub Actions"]
    end

    L1 --> L2 --> L3 --> L4
    LAB -. "Live Traffic & Telemetry" .-> L1
```

| Layer | Technology & Libraries | Purpose in Mini-Shark |
|---|---|---|
| **Core Language** | Python `3.10+` (`pyproject.toml` `>=3.11`) | Unified backend engines, probes, router sensor, and lab automation |
| **Packet Capture (E1)** | Linux `AF_PACKET` raw sockets (stdlib), `scapy>=2.5.0` + Npcap (Windows), `dpkt>=1.9.8` | Zero-dep promiscuous wire capture on Linux, BPF sniffing on Windows, streaming PCAP/PCAPNG parsing |
| **Dissection & Hashing (E2)** | Custom `DissectorRegistry`, `struct`, `hashlib.blake2b`, `math.log2` | Layer-by-layer L2–L7 decoding (Eth, VLAN, ARP, IPv4/v6, TCP/UDP, ICMP, DNS, HTTP, TLS, DHCP), path-invariant 64-bit fingerprints, DNS Shannon entropy |
| **Correlation & Flows (E3)** | `asyncio`, `collections.deque`, `heapq`, `OrderedDict` | Canonical 5-tuple flow grouping, `O(1)` fingerprint matching, `O(log n)` 500 ms deadline expiry, Link 1 vs Link 2 drop isolation |
| **Storage & Query (E4)** | SQLite 3 (`WAL` mode), `sqlalchemy>=2.0`, custom Lexer + Recursive-Descent AST Compiler | Parameterized SQL storage (schema v3), flow/packet query language, statistics, and 4 deterministic diagnostic rules |
| **Backend API & Streaming** | `fastapi>=0.109`, `uvicorn[standard]>=0.27`, `python-multipart` | REST API (`:8001`), SSE live packet stream (`/captures/stream`), WebSocket sensor ingestion (`/ws/sensor`) and metrics (`/ws/live`), TCP `:9000` E3 hub |
| **Primary Web UI** | Single-file HTML5 / CSS3 / Vanilla JavaScript (`backend/static/index.html`) | Classic 3-pane Wireshark analyzer, display filters, TCP stream follow, tracing, saved captures, and alerts |
| **Optional 3D Observatory** | `react` `^19.3`, `vite` `^8.3`, `three` `^0.187`, `@react-three/fiber`, `zustand` `^5.0`, `tailwindcss` `^4.3` | Interactive 3D WebGL distributed packet-flight topology canvas (`frontend/`) |
| **Virtual Lab & Automation** | VMware Workstation (`vmrun`), Ubuntu 22.04 VMs, `nmcli`, `iptables`, `tc netem`, `paramiko` | Multi-VM Client–Router–Server testbed (`start_3vm_lab.bat`, `arp_spoof.py`, `router_sensor.py`, fault injection) |
| **Testing & Code Quality** | `pytest>=8`, `httpx`, `anyio`, `ruff`, `black`, `pre-commit`, `oxlint`, GitHub Actions | 160+ unit/integration tests and automated CI lint/test checks |

---

## 7. Workflows

### End-to-End System Workflow Diagram

```mermaid
flowchart TD
    subgraph Sources["1. Traffic & Capture Sources"]
        PCAP["Offline PCAP / PCAPNG Upload (POST /captures)"]
        NIC["Local NIC (Windows Scapy/Npcap or Linux AF_PACKET)"]
        ROUTER["Router VM Sensor (router_sensor.py via AF_PACKET + --dedup)"]
        PROBES["Distributed Probes (run_probe.py on Client, Router #10, Server #2)"]
    end

    subgraph ServerEngines["2. Central Server Processing (server :8001 & :9000)"]
        E1["E1 Capture / File Reader"]
        WS_S["WS /ws/sensor (!dI binary batch unpacker)"]
        E2_P["E2 ProtocolDissector (L2-L7 layers, byte spans, BLAKE2b-64, DNS entropy)"]
        E3_F["E3 FlowGrouper (5-tuple flows)"]
        E3_H["E3 CorrelationHub (TCP :9000 | O(1) dict + 500ms min-heap)"]
        E4_DB[("E4 SQLite WAL DB (mini_shark.db)")]
        E4_DIAG["E4 QueryEngine & 4 Diagnostic Rules (PACKET_LOSS, BUFFERBLOAT, APP_FREEZE, DNS_EXFIL)"]
    end

    subgraph BrowserUI["3. Browser Web Interface (http://server:8001/)"]
        SSE["SSE Stream (/captures/stream) -> 3-Pane Wireshark Analyzer"]
        LIVE["WS /ws/live -> Tracing, Per-Client Health, Link 1/2 Drops & Alerts"]
        QUERY["REST /captures & /query -> Saved Captures, Flow Filters & Statistics"]
    end

    PCAP --> E1 --> E2_P --> E3_F --> E4_DB --> QUERY
    NIC --> E2_P
    ROUTER -- "Binary Frames (!dI + raw_bytes)" --> WS_S --> E2_P
    E2_P -- "Dissected JSON Events" --> SSE

    PROBES -- "16B MSHK + 24B Telemetry (!QQIBBH)" --> E3_H
    E3_H -- "Matched / Link 1 Drop / Link 2 Drop" --> E4_DB
    E3_H --> E4_DIAG --> E4_DB
    E3_H --> LIVE
    E4_DIAG --> LIVE
```

### Multi-VM Live Capture & Tracing Sequence (Client → Router → Server)

```mermaid
sequenceDiagram
    participant C1 as Client 1 / Client 2
    participant R as Router VM - Sensor & Probe 10
    participant S as Server Hub - Port 8001 & E3 9000
    participant UI as Browser UI - Port 8001

    Note over C1,R: Client 1 via ARP spoof (ens33), Client 2 via routed subnet (ens38)
    C1->>R: HTTP / Ping / DNS / TLS packet (TTL=64)
    R-->>S: Design B raw frame (!dI + bytes) over WS /ws/sensor
    R-->>S: E3 Trace 24B Telemetry (F, TR, probe=10) over TCP 9000
    R->>S: Forwarded IP packet (TTL=63) or NAT out ens37
    S-->>S: E3 Trace Probe 2 reports (F, T2, probe=2) -> Delta T = T2 - T1
    S->>UI: SSE /captures/stream (layers + Hex) & WS /ws/live (metrics + alerts)
```

### A. Analyse a PCAP file
1. *Packet Analyzer → Open PCAP* (or `POST /captures`).
2. E1 reads the file → E2 decodes every packet → E3 groups flows → E4 stores packets, layers and flows.
3. The UI loads the decoded packets: table, protocol tree (key facts per layer), hex dump, statistics.
4. *Saved Captures* lets you reopen it, list flows, run flow queries and run diagnostics.

### B. Live capture (local NIC or router sensor)
1. Pick a source (*Remote Sensor: Router-VM* in the lab) → *Start*.
2. Frames stream from `router_sensor.py` over `WS /ws/sensor` (`!dI` binary batches), get dissected once on the server, and stream to the browser over SSE (`/captures/stream`).
3. Use display filters (`ip.addr == 192.168.140.10`, `tcp.port == 8080`, `not arp`, …) or the *Protocol* dropdown.

### C. Distributed tracing (one HTTP request from client 2)
```
t=0       client 2 sends GET /item/5           → probe #12 reports fingerprint F, time T1
t≈0.6 ms  router forwards it (ens38 → ens33)   → probe #10 reports F, time TR   (sensor also streams the full frame)
t≈1.2 ms  server receives it                   → probe #2  reports F, time T2
hub: three reports with the same F → MATCHED, client #12, via router, delay = T2 − T1
```
If the server never reports F within 500 ms the packet is **lost** — on **Link 1** if the router never saw it,
on **Link 2** if it did. Results are stored, pushed live to the dashboard, and checked by the diagnostic rules.

---

## 8. Getting started

```bash
git clone https://github.com/Janaki1711/Minyaa.git
cd Minyaa
python -m venv .venv
# Windows: .\.venv\Scripts\Activate.ps1      Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt

python run_minishark.py            # UI + API on :8001, hub on :9000
```
Open **http://localhost:8001/** (also `/dashboard`; API docs at `/docs`). Deep links: `/#tracing`, `/#captures`,
`/#alerts`, `/#capture=<id>&frame=<n>&filter=<expr>`.

Live capture needs **Administrator** (Windows + Npcap) or **root / `CAP_NET_RAW`** (Linux).

**Run a probe** on any machine:
```bash
sudo python3 run_probe.py --role client --probe-id 11 --server <server-ip>:9000 --iface ens33 \
     --filter "host <client-ip> and host <server-ip>"
# roles: client | router (id 10) | server (id 2); --dedup-ms 50 drops forwarded copies on shared segments
```

**Standalone hub** (no web UI): `python run_e3_server.py --port 9000`

---

## 9. The VM lab (2 clients, router, server)

```
 client  192.168.130.129 ─(same subnet, ARP-spoofed)─┐
                                                       ├─ router ens33 192.168.130.130 ─► server 192.168.130.128
 client2 192.168.140.10  ─(own subnet, routed)── router ens38 192.168.140.254           (UI :8001, hub :9000, app :8080/:9500)
```

| Command (Windows) | What it does |
|---|---|
| `start_3vm_lab.bat` | Boots the VMs, starts Mini-Shark + target app on the server, ARP spoofer + NAT + sensor (ens33, ens38) on the router, probes #2/#10/#11/#12, opens the UI. **No traffic is generated.** |
| `start_3vm_lab.bat --traffic` | Additionally starts an automated load generator on both clients (off by default). |
| `stop_3vm_lab.bat [--shutdown-vms]` | Stops all Mini-Shark processes (and optionally the VMs). |

Mini-Shark does **not** auto-start after a VM reboot — run `start_3vm_lab.bat` again.

Fault injection on the router: `sudo tc qdisc add dev ens38 root netem loss 20%` (only client 2's link) —
remove with `sudo tc qdisc del dev ens38 root`.

Setup guides: [`docs/four_laptop_deployment_guide.md`](docs/four_laptop_deployment_guide.md),
[`docs/vm_network_setup.md`](docs/vm_network_setup.md), [`docs/physical_lab_setup.md`](docs/physical_lab_setup.md).

---

## 10. API reference (summary)

| Method & path | Purpose |
|---|---|
| `GET /health`, `GET /status` | Liveness, hub counters |
| `POST /captures` · `GET /captures` | Upload & analyse a PCAP · list stored captures |
| `GET /captures/{id}/inspector`, `/packets`, `/flows`, `/statistics` | Decoded packets, flows, protocol stats |
| `GET /captures/stream?iface=…` · `GET /captures/stream/stop` | Live capture over SSE (local NIC or `sensor:<id>`) |
| `GET /interfaces`, `GET /sensors` | Capture sources, connected router sensors |
| `POST /query`, `GET /query/fields` | Flow query language |
| `GET /probes`, `GET /hub/stats` | Connected probes, live hub counters |
| `GET /correlations`, `GET /correlations/stats`, `POST /correlations/reset` | Traced packets, per-client statistics, reset |
| `GET /alerts`, `POST /alerts/diagnose`, `POST /alerts/clear` | Diagnostic alerts |
| `WS /ws/live` | Metrics every second + live correlation and alert events |
| `WS /ws/sensor` | Remote sensor upload (binary `!dI` + raw frame) |
| TCP `:9000` | Probe telemetry: 16-byte `MSHK` preamble, then 24-byte records |

Full specification: [`docs/api_routes.md`](docs/api_routes.md) · data contracts: [`docs/data_contract.md`](docs/data_contract.md).

---

## 11. Testing

```bash
pytest -q                     # unit + integration tests
pytest --cov=backend tests/   # with coverage
```
160+ tests cover capture parsing, every dissector, fingerprints and wire formats, the correlation hub (matching,
expiry, retransmissions, heartbeats, router duplicates, slow clients), storage migrations, the filter language,
diagnostics and the API. The E1 PCAP tests need `dpkt` installed.

---

## 12. Implementation plan

| Phase | Scope | Status |
|---|---|---|
| 1 | **E1** PCAP/PCAPNG loader, live capture (AF_PACKET, Npcap) | ✅ Done |
| 2 | **E2** registry-based dissector for L2–L7, error containment | ✅ Done |
| 3 | **E2** path-invariant BLAKE2b fingerprint, DNS entropy, 24-byte telemetry format | ✅ Done |
| 4 | **E3** flows; asyncio correlation hub (hash table + min-heap, 500 ms window) | ✅ Done |
| 5 | **E4** SQLite storage, flow query language, four diagnostic rules | ✅ Done |
| 6 | API (REST/SSE/WebSocket) and web UI (analyzer, tracing, captures, alerts) | ✅ Done |
| 7 | Lab deployment: router sensor, ARP spoofing, 3-hop drop localisation | ✅ Done |
| 8 | Hardening: probe filter language, heartbeat/ICMP separation, retransmission FIFO, router-duplicate & slow-client handling, per-client health, alert de-duplication, clock-skew exclusion, schema v3 | ✅ Done |
| 9 | Second client on a routed subnet (VMnet2) + 4-VM launcher | ✅ Done |

---

## 13. Repository layout

```
backend/
  e1_capture/      engine.py (PCAP/PCAPNG), live.py (AF_PACKET, Scapy/Npcap)
  e2_dissection/   registry.py, protocols.py (dissectors, invariant fields), engine.py (fingerprint, entropy, telemetry)
  e3_flows/        engine.py (flows), correlator.py (production hub), correlation.py + ingestion.py (strict reference)
  e4_query/        storage.py (SQLite), filters.py (query language), diagnostics.py (rules), engine.py
  api/routes.py    REST / SSE / WebSocket endpoints
  probe/client.py  probe → hub TCP client (preamble, batching, heartbeats, reconnect)
  static/index.html  web UI
  main.py · models.py · interfaces.py · errors.py · pipeline.py
run_minishark.py · run_probe.py · run_e3_server.py · router_sensor.py · arp_spoof.py
scripts/           launch_3vm_lab.py, start_server_design_b.sh, start_router_design_b.sh, traffic_receiver.py, traffic_generator.py
frontend/          optional React + Three.js observatory
docs/              architecture, data contract, API, deployment guides
tests/unit/        pytest suite
```

---

## 14. Known limitations
- **One-way delay needs synchronised clocks.** Without lab-local NTP the VM clocks differ by tens of ms; records with
  impossible delays (< 0 or > 5 s) are flagged and excluded from delay statistics, and the UI says so.
- The probe-side filter supports `and`/`or`/`not` over host, port and protocol terms but not brackets
  (Scapy applies full BPF on Windows).
- ARP spoofing is used deliberately in the lab; on a real network it is an attack technique — run it only on
  networks you own.
- Captured data can contain sensitive information; protect `mini_shark.db` and exported files.
