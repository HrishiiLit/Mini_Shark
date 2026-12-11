#!/usr/bin/env python3
"""One-click launcher/controller for the Mini-Shark VM lab (Design B, 2 clients).

Topology
--------
  client  192.168.130.129 ─(same subnet, ARP-spoofed through router)─┐
                                                                      ├─ router ens33 192.168.130.130 ─► server 192.168.130.128
  client2 192.168.140.10  ─(routed subnet VMnet2)─ router ens38 192.168.140.254 ┘

What it does
------------
1. Boots any stopped VMs via VMware ``vmrun.exe`` (running VMs are left alone).
2. Waits for SSH on every VM (client2 is reached through the router as a jump host).
3. Server : Mini-Shark (:8001 UI/API, :9000 hub) + target app (:8080 HTTP, :9500 UDP).
4. Router : ARP spoofer for client 1, NAT, remote packet sensor on both LAN sides.
5. Probes : server (2), router (10), client (11), client2 (12) stream fingerprints to :9000.
6. No traffic is generated: only packets that people / the OS on the clients send
   are captured. ``--traffic`` optionally starts an automated load generator.
7. Opens http://192.168.130.128:8001/ .

Usage: start_3vm_lab.bat [--traffic] [--no-probes] [--no-browser] [--headless-all]
       stop_3vm_lab.bat  [--shutdown-vms]
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import time
import urllib.request
import webbrowser

try:
    import paramiko
except ImportError:
    print("[Setup] Installing paramiko for automated VM SSH...")
    subprocess.check_call([sys.executable, "-m", "pip", "install", "-q", "paramiko"])
    import paramiko

VMRUN = r"C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe"
VM_DIR = r"C:\Users\chhav\OneDrive\Documents\Virtual Machines"

SERVER_IP = "192.168.130.128"

VMS = {
    "server": {
        "vmx": rf"{VM_DIR}\Ubuntu 64-bit (3)\Ubuntu 64-bit (3).vmx",
        "ip": SERVER_IP,
        "user": "server",
        "password": "123",
        "gui": False,
    },
    "router": {
        "vmx": rf"{VM_DIR}\Clone of Ubuntu 64-bit (3)\Clone of Ubuntu 64-bit (3).vmx",
        "ip": "192.168.130.130",
        "user": "router",
        "password": "123",
        "gui": False,
    },
    "client": {
        "vmx": rf"{VM_DIR}\Ubuntu 64-bit\Ubuntu 64-bit.vmx",
        "ip": "192.168.130.129",
        "user": "client",
        "password": "123",
        "gui": True,
        "probe_id": 11,
    },
    "client2": {
        "vmx": rf"{VM_DIR}\client2\client2.vmx",
        "ip": "192.168.140.10",
        "user": "client",
        "password": "123",
        "gui": True,
        "probe_id": 12,
        "via": "router",  # not reachable from Windows directly; SSH through the router
    },
}
CLIENTS = [role for role in VMS if role.startswith("client")]

PY = {"server": ".venv/bin/python3"}  # everything else uses the system python3

# pkill patterns anchored at the start of the process command line, so they
# match the running python process but never the shell that issues the pkill
# (whose own command line also contains the script name).
KILL_PROBE = "pkill -f '^[^ ]*python[0-9.]*( -u)? [^ ]*run_probe[.]py'"
KILL_TRAFFIC = "pkill -f '^[^ ]*python[0-9.]*( -u)? [^ ]*traffic_generator[.]py'"
KILL_ROUTER = ("pkill -f '^[^ ]*python[0-9.]*( -u)? [^ ]*arp_spoof[.]py'; "
               "pkill -f '^[^ ]*python[0-9.]*( -u)? [^ ]*router_sensor[.]py'")
KILL_SERVER = ("pkill -f '^[^ ]*python[0-9.]*( -u)? -m uvicorn backend[.]main:app'; "
               "pkill -f '^[^ ]*python[0-9.]*( -u)? [^ ]*traffic_receiver[.]py'")


def _client_filter(role: str) -> str:
    return f"host {VMS[role]['ip']} and host {SERVER_IP}"


def _all_clients_filter() -> str:
    return " or ".join(_client_filter(r) for r in CLIENTS)


# ---------------------------------------------------------------------------
# VMware
# ---------------------------------------------------------------------------

def _norm(path: str) -> str:
    return os.path.normcase(os.path.normpath(path))


def _running_vmx_set() -> set[str]:
    if not os.path.exists(VMRUN):
        return set()
    res = subprocess.run([VMRUN, "list"], capture_output=True, text=True, check=False)
    return {_norm(line.strip()) for line in res.stdout.splitlines() if line.strip().lower().endswith(".vmx")}


def ensure_vms_started(headless_all: bool = False) -> None:
    if not os.path.exists(VMRUN):
        print(f"  [!] vmrun.exe not found at {VMRUN}; assuming VMs are already powered on.")
        return
    running = _running_vmx_set()
    for role, cfg in VMS.items():
        if _norm(cfg["vmx"]) in running:
            print(f"  [OK] {role:<7} VM is already running.")
            continue
        if not os.path.exists(cfg["vmx"]):
            print(f"  [!] {role:<7} VMX not found ({cfg['vmx']}); skipping.")
            continue
        mode = "gui" if (cfg["gui"] and not headless_all) else "nogui"
        print(f"  [*] Starting {role:<7} VM ({mode})...")
        res = subprocess.run([VMRUN, "-T", "ws", "start", cfg["vmx"], mode],
                             capture_output=True, text=True, check=False)
        if res.returncode != 0:
            raise RuntimeError(f"Failed to start {role} VM: {res.stderr.strip() or res.stdout.strip()}")


# ---------------------------------------------------------------------------
# SSH
# ---------------------------------------------------------------------------

def _connect(role: str) -> tuple[paramiko.SSHClient, list[paramiko.SSHClient]]:
    """Open an SSH session to *role*, tunnelling through its jump host if any."""
    cfg = VMS[role]
    hops: list[paramiko.SSHClient] = []
    sock = None
    if cfg.get("via"):
        jump, more = _connect(cfg["via"])
        hops = more + [jump]
        sock = jump.get_transport().open_channel("direct-tcpip", (cfg["ip"], 22), ("127.0.0.1", 0))
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(cfg["ip"], username=cfg["user"], password=cfg["password"], timeout=10,
                   look_for_keys=False, allow_agent=False, sock=sock)
    return client, hops


def ssh_exec(role: str, cmd: str, timeout: int = 45) -> tuple[int, str, str]:
    """Run *cmd* on *role* and return (exit_code, stdout, stderr)."""
    client, hops = _connect(role)
    try:
        _, stdout, stderr = client.exec_command(cmd, timeout=timeout)
        out = stdout.read().decode("utf-8", errors="replace")
        err = stderr.read().decode("utf-8", errors="replace")
        return stdout.channel.recv_exit_status(), out, err
    finally:
        client.close()
        for hop in hops:
            hop.close()


def sudo_cmd(role: str, inner: str) -> str:
    """Wrap *inner* so it runs as root (password fed to sudo -S)."""
    pw = VMS[role]["password"]
    return f"echo {pw} | sudo -S -p '' bash -c {json.dumps(inner)}"


def wait_for_ssh(timeout_s: int = 120) -> list[str]:
    """Wait for SSH on every running VM; returns the roles that are reachable."""
    print("\n[2/6] Waiting for SSH on the VMs...")
    deadline = time.time() + timeout_s
    pending = [r for r in VMS]
    ready: list[str] = []
    while pending and time.time() < deadline:
        for role in list(pending):
            try:
                if VMS[role].get("via") and VMS[role]["via"] not in ready:
                    continue  # its jump host must be up first
                rc, out, _ = ssh_exec(role, "hostname", timeout=10)
                if rc == 0:
                    print(f"  [OK] {role:<7} ({VMS[role]['ip']}) SSH ready ({out.strip()}).")
                    ready.append(role)
                    pending.remove(role)
            except Exception:
                pass
        if pending:
            time.sleep(2.0)
    for role in pending:
        print(f"  [!] {role:<7} ({VMS[role]['ip']}) not reachable over SSH; it will be skipped.")
    for required in ("server", "router"):
        if required not in ready:
            raise TimeoutError(f"{required} VM is required but SSH never became ready")
    return ready


def _http_json(url: str) -> dict | None:
    try:
        with urllib.request.urlopen(url, timeout=2.5) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Probes and traffic
# ---------------------------------------------------------------------------

def _probe_args(role: str) -> str:
    hub = "127.0.0.1:9000" if role == "server" else f"{SERVER_IP}:9000"
    if role == "server":
        return f"--role server --server {hub} --iface ens33 --filter \"{_all_clients_filter()}\""
    if role == "router":
        return f"--role router --server {hub} --iface ens33 --filter \"{_all_clients_filter()}\""
    pid = VMS[role]["probe_id"]
    return (f"--role client --probe-id {pid} --server {hub} --iface ens33 "
            f"--filter \"{_client_filter(role)}\"")


def start_probe(role: str) -> None:
    home = f"/home/{VMS[role]['user']}/Mini_Shark"
    py = PY.get(role, "python3")
    inner = (f"cd {home} && mkdir -p logs && {{ {KILL_PROBE}; true; }} && "
             f"setsid -f {py} -u run_probe.py {_probe_args(role)} </dev/null >logs/probe.log 2>&1")
    rc, _, err = ssh_exec(role, sudo_cmd(role, inner), timeout=30)
    status = "started" if rc == 0 else f"FAILED ({err.strip()[:120]})"
    print(f"  [{'OK' if rc == 0 else '!!'}] probe on {role:<7} {status}")


def start_traffic(role: str, rate: float) -> None:
    home = f"/home/{VMS[role]['user']}/Mini_Shark"
    cmd = (f"cd {home} && mkdir -p logs && {{ {KILL_TRAFFIC}; true; }} && "
           f"setsid -f python3 -u scripts/traffic_generator.py --target {SERVER_IP} --mode mixed "
           f"--http-port 8080 --udp-port 9500 --rate {rate} </dev/null >logs/traffic.log 2>&1")
    rc, _, err = ssh_exec(role, cmd, timeout=30)
    print(f"  [{'OK' if rc == 0 else '!!'}] traffic {role:<7} -> {SERVER_IP} "
          f"{'(HTTP :8080, UDP :9500, ICMP)' if rc == 0 else err.strip()[:120]}")


# ---------------------------------------------------------------------------
# Start / stop
# ---------------------------------------------------------------------------

def start_stack(args: argparse.Namespace) -> None:
    print("=" * 66)
    print("  MINI-SHARK VM LAB LAUNCHER (Design B · 2 clients)")
    print("=" * 66)
    print("\n[1/6] Checking / booting VMs...")
    ensure_vms_started(headless_all=args.headless_all)
    ready = wait_for_ssh()

    print(f"\n[3/6] Starting Mini-Shark server & target app on {SERVER_IP}...")
    rc, _, err = ssh_exec("server", "bash ~/Mini_Shark/scripts/start_server_design_b.sh", timeout=60)
    if rc not in (0, 7):
        print(err.strip())
    api_ok = False
    for _ in range(30):
        api_ok = _http_json(f"http://{SERVER_IP}:8001/health") is not None
        if api_ok:
            break
        time.sleep(1.0)
    if not api_ok:
        raise RuntimeError(f"Mini-Shark API did not come up on http://{SERVER_IP}:8001/health")
    print(f"  [OK] Mini-Shark UI/API live at http://{SERVER_IP}:8001/")

    print(f"\n[4/6] Starting ARP spoofer, NAT & remote sensor on router ({VMS['router']['ip']})...")
    inner = f"bash /home/router/Mini_Shark/scripts/start_router_design_b.sh ens33 {SERVER_IP} {VMS['client']['ip']}"
    rc, out, err = ssh_exec("router", sudo_cmd("router", inner), timeout=60)
    if rc != 0:
        raise RuntimeError(f"Router startup failed (rc={rc}): {err or out}")
    for _ in range(20):
        sensors = _http_json(f"http://{SERVER_IP}:8001/sensors")
        if sensors and sensors.get("count", 0) >= 1:
            print(f"  [OK] Router sensor connected (interfaces: {sensors['sensors'][0].get('iface')})")
            break
        time.sleep(0.5)
    else:
        print("  [!] Router sensor did not register at /sensors yet")

    if not args.no_probes:
        print("\n[5/6] Starting probes (server 2, router 10, clients 11/12)...")
        for role in ["server", "router", *CLIENTS]:
            if role in ready:
                start_probe(role)
        want = len([r for r in ["server", "router", *CLIENTS] if r in ready])
        for _ in range(20):
            probes = _http_json(f"http://{SERVER_IP}:8001/probes") or {}
            if probes.get("total_connected", 0) >= want:
                break
            time.sleep(1.0)
        print(f"  [OK] {probes.get('total_connected', 0)}/{want} probes connected to the hub")
    else:
        print("\n[5/6] Probes skipped (--no-probes)")

    if args.traffic:
        print("\n[6/6] Starting the automated traffic generator on the clients (--traffic)...")
        for role in CLIENTS:
            if role in ready:
                start_traffic(role, args.rate)
    else:
        print("\n[6/6] No automated traffic: only packets you send from the clients will flow.")
        for role in CLIENTS:
            if role in ready:
                try:
                    ssh_exec(role, f"{KILL_TRAFFIC}; true", timeout=20)
                except Exception:
                    pass

    url = f"http://{SERVER_IP}:8001/"
    print("\n" + "=" * 66)
    print("  LAB IS RUNNING")
    print(f"  Web UI   : {url}   (Distributed Tracing: {url}#tracing)")
    for role in ("server", "router", *CLIENTS):
        print(f"  {role:<8} : {VMS[role]['ip']}{'' if role in ready else '  (not reachable)'}")
    print("=" * 66)
    if not args.no_browser:
        webbrowser.open(url)


def stop_stack(shutdown_vms: bool = False) -> None:
    print("[*] Stopping Mini-Shark services on all VMs...")
    for role in CLIENTS:
        try:
            ssh_exec(role, sudo_cmd(role, f"{KILL_PROBE}; {KILL_TRAFFIC}; true"), timeout=20)
            print(f"  [OK] {role}: probe & traffic generator stopped.")
        except Exception as exc:
            print(f"  [!] {role}: {exc}")
    try:
        ssh_exec("router", sudo_cmd("router", f"{KILL_PROBE}; {KILL_ROUTER}; true"))
        print("  [OK] router: probe, ARP spoofer (ARP restored) & sensor stopped.")
    except Exception as exc:
        print(f"  [!] router: {exc}")
    try:
        ssh_exec("server", sudo_cmd("server", f"{KILL_PROBE}; true"))
        ssh_exec("server", f"{KILL_SERVER}; true")
        print("  [OK] server: probe, Mini-Shark UI & target app stopped.")
    except Exception as exc:
        print(f"  [!] server: {exc}")

    if shutdown_vms and os.path.exists(VMRUN):
        print("[*] Stopping VMs...")
        running = _running_vmx_set()
        for role in [*CLIENTS, "router", "server"]:
            if _norm(VMS[role]["vmx"]) in running:
                subprocess.run([VMRUN, "-T", "ws", "stop", VMS[role]["vmx"], "soft"], check=False)
                print(f"  [OK] {role} VM stopped.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Mini-Shark VM Lab Controller")
    parser.add_argument("--stop", action="store_true", help="Stop Mini-Shark services on the VMs")
    parser.add_argument("--shutdown-vms", action="store_true", help="Also power off the VMs (with --stop)")
    parser.add_argument("--no-browser", action="store_true", help="Do not open the web browser")
    parser.add_argument("--headless-all", action="store_true", help="Run every VM without a GUI window")
    parser.add_argument("--no-probes", action="store_true", help="Do not start the tracing probes")
    parser.add_argument("--traffic", action="store_true",
                        help="Also start an automated traffic generator on the clients (off by default)")
    parser.add_argument("--rate", type=float, default=4.0, help="Traffic rate per client (default 4/s)")
    args = parser.parse_args()
    try:
        if args.stop:
            stop_stack(shutdown_vms=args.shutdown_vms)
        else:
            start_stack(args)
    except Exception as exc:
        print(f"\n[ERROR] {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
