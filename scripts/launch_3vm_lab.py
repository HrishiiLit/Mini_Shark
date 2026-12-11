#!/usr/bin/env python3
"""One-click launcher/controller for the Mini-Shark 3-VM Lab (Design B).

1. Boots any stopped VMs in headless background mode via VMware `vmrun.exe`
   (or leaves already-running GUI VMs untouched).
2. Waits for SSH readiness on server (.128), router (.130), and client (.129).
3. Starts Mini-Shark server (:8001, :9000) + target app (:8080, :9500) on server.
4. Starts ARP spoofer + remote packet sensor + NAT gateway on router.
5. Verifies live API/sensor readiness and opens http://192.168.130.128:8001/.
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

VMS = {
    "server": {
        "vmx": r"C:\Users\chhav\OneDrive\Documents\Virtual Machines\Ubuntu 64-bit (3)\Ubuntu 64-bit (3).vmx",
        "ip": "192.168.130.128",
        "user": "server",
        "password": "123",
    },
    "router": {
        "vmx": r"C:\Users\chhav\OneDrive\Documents\Virtual Machines\Clone of Ubuntu 64-bit (3)\Clone of Ubuntu 64-bit (3).vmx",
        "ip": "192.168.130.130",
        "user": "router",
        "password": "123",
    },
    "client": {
        "vmx": r"C:\Users\chhav\OneDrive\Documents\Virtual Machines\Ubuntu 64-bit\Ubuntu 64-bit.vmx",
        "ip": "192.168.130.129",
        "user": "client",
        "password": "123",
    },
}


def _running_vmx_set() -> set[str]:
    if not os.path.exists(VMRUN):
        return set()
    res = subprocess.run([VMRUN, "list"], capture_output=True, text=True, check=False)
    paths = set()
    for line in res.stdout.splitlines():
        line = line.strip()
        if line.lower().endswith(".vmx"):
            paths.add(os.path.normcase(os.path.normpath(line)))
    return paths


def ensure_vms_started(headless_all: bool = False) -> None:
    """Power on server/router headless in background, and client with GUI (unless headless_all)."""
    if not os.path.exists(VMRUN):
        print(f"  [!] vmrun.exe not found at {VMRUN}; assuming VMs are already powered on.")
        return
    running = _running_vmx_set()
    for role, cfg in VMS.items():
        vmx_norm = os.path.normcase(os.path.normpath(cfg["vmx"]))
        if vmx_norm in running:
            print(f"  [OK] {role:<6} VM is already running.")
            continue
        if not os.path.exists(cfg["vmx"]):
            raise FileNotFoundError(f"VMX not found for {role}: {cfg['vmx']}")
        mode = "nogui" if (headless_all or role != "client") else "gui"
        print(f"  [*] Starting {role:<6} VM in background ({mode})...")
        res = subprocess.run([VMRUN, "-T", "ws", "start", cfg["vmx"], mode], capture_output=True, text=True, check=False)
        if res.returncode != 0:
            raise RuntimeError(f"Failed to start {role} VM: {res.stderr.strip() or res.stdout.strip()}")
        print(f"  [OK] {role:<6} VM started.")


def wait_for_ssh(timeout_s: int = 90) -> None:
    """Wait until SSH port 22 is reachable on all 3 VMs."""
    print("\n[2/4] Waiting for SSH on all 3 VMs...")
    deadline = time.time() + timeout_s
    pending = dict(VMS)
    while pending and time.time() < deadline:
        for role in list(pending.keys()):
            ip = pending[role]["ip"]
            try:
                with socket.create_connection((ip, 22), timeout=1.5) as sock:
                    banner = sock.recv(64)
                    if b"SSH-" in banner:
                        print(f"  [OK] {role:<6} ({ip}) SSH ready.")
                        pending.pop(role)
            except OSError:
                pass
        if pending:
            time.sleep(2.0)
    if pending:
        missing = ", ".join(f"{r} ({c['ip']})" for r, c in pending.items())
        raise TimeoutError(f"Timed out waiting for SSH on: {missing}")


def ssh_exec(role: str, cmd: str, timeout: int = 45) -> tuple[int, str, str]:
    """Run a shell command on *role* VM over SSH and return (exit_code, stdout, stderr)."""
    cfg = VMS[role]
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(
        cfg["ip"],
        username=cfg["user"],
        password=cfg["password"],
        timeout=10,
        look_for_keys=False,
        allow_agent=False,
    )
    try:
        _, stdout, stderr = client.exec_command(cmd, timeout=timeout)
        out = stdout.read().decode("utf-8", errors="replace")
        err = stderr.read().decode("utf-8", errors="replace")
        rc = stdout.channel.recv_exit_status()
        return rc, out, err
    finally:
        client.close()


def _http_ok(url: str) -> dict | None:
    try:
        with urllib.request.urlopen(url, timeout=2.5) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None


def start_stack(no_browser: bool = False, headless_all: bool = False) -> None:
    """Boot VMs if needed, launch Server + Router services, and open UI."""
    print("=" * 64)
    print("  MINI-SHARK 3-VM LAB LAUNCHER (Design B)")
    print("=" * 64)
    print("\n[1/4] Checking / booting VMs in background...")
    ensure_vms_started(headless_all=headless_all)
    wait_for_ssh()

    server_ip = VMS["server"]["ip"]
    router_ip = VMS["router"]["ip"]
    client_ip = VMS["client"]["ip"]
    pw_router = VMS["router"]["password"]

    print(f"\n[3/4] Starting Mini-Shark Server & Target App on server ({server_ip})...")
    rc, out, err = ssh_exec("server", "bash ~/Mini_Shark/scripts/start_server_design_b.sh", timeout=45)
    if rc not in (0, 7):  # 7 only if target_app curl raced slightly; polled below
        print(err.strip())

    # Poll server endpoints from Windows host until ready
    api_ok = app_ok = False
    for _ in range(30):
        api_ok = _http_ok(f"http://{server_ip}:8001/health") is not None
        app_ok = _http_ok(f"http://{server_ip}:8080/health") is not None
        if api_ok and app_ok:
            break
        time.sleep(1.0)
    if not api_ok:
        raise RuntimeError(f"Mini-Shark API did not come up on http://{server_ip}:8001/health")
    print(f"  [OK] Mini-Shark UI/API live at http://{server_ip}:8001/")
    print(f"  [OK] Target HTTP/UDP app live on {server_ip}:8080 / :9500" if app_ok else "  [!] Target app :8080 still starting")

    print(f"\n[4/4] Starting ARP Spoofer & Remote Sensor on router ({router_ip})...")
    rc, out, err = ssh_exec(
        "router",
        f"echo {pw_router} | sudo -S bash ~/Mini_Shark/scripts/start_router_design_b.sh ens33 {server_ip} {client_ip}",
        timeout=45,
    )
    if rc != 0:
        raise RuntimeError(f"Router startup failed (rc={rc}): {err or out}")

    sensor_ready = False
    for _ in range(20):
        sensors = _http_ok(f"http://{server_ip}:8001/sensors")
        if sensors and sensors.get("count", 0) >= 1:
            sensor_ready = True
            break
        time.sleep(0.5)
    if not sensor_ready:
        raise RuntimeError("Router sensor did not register at /sensors")
    print(f"  [OK] Remote Sensor 'Router-VM' connected to {server_ip}:8001")

    url = f"http://{server_ip}:8001/"
    print("\n" + "=" * 64)
    print("  ALL 3 VMs & MINI-SHARK ARE RUNNING!")
    print(f"  Web UI       : {url}")
    print(f"  Server VM    : {server_ip} (UI :8001 | Target App :8080 / :9500)")
    print(f"  Router VM    : {router_ip} (ARP Spoof + Remote Sensor + NAT)")
    print(f"  Client VM    : {client_ip} (Traffic source)")
    print("=" * 64)

    if not no_browser:
        webbrowser.open(url)


def stop_stack(shutdown_vms: bool = False) -> None:
    """Stop Mini-Shark processes on router & server, and optionally stop VMs."""
    print("[*] Stopping Mini-Shark services on router and server...")
    running = _running_vmx_set()
    pw_router = VMS["router"]["password"]
    if os.path.normcase(os.path.normpath(VMS["router"]["vmx"])) in running:
        try:
            ssh_exec("router", f"echo {pw_router} | sudo -S bash -c 'pkill -f [a]rp_spoof.py 2>/dev/null || true; pkill -f [r]outer_sensor.py 2>/dev/null || true'")
            print("  [OK] Router ARP spoofer (ARP restored) & sensor stopped.")
        except Exception as exc:
            print(f"  [!] Could not stop router processes via SSH: {exc}")
    if os.path.normcase(os.path.normpath(VMS["server"]["vmx"])) in running:
        try:
            ssh_exec("server", "pkill -f [u]vicorn 2>/dev/null || true; pkill -f [t]raffic_receiver.py 2>/dev/null || true")
            print("  [OK] Server Mini-Shark UI & target app stopped.")
        except Exception as exc:
            print(f"  [!] Could not stop server processes via SSH: {exc}")

    if shutdown_vms and os.path.exists(VMRUN):
        print("[*] Suspending/stopping VMs...")
        running = _running_vmx_set()
        for role, cfg in VMS.items():
            if os.path.normcase(os.path.normpath(cfg["vmx"])) in running:
                subprocess.run([VMRUN, "-T", "ws", "stop", cfg["vmx"], "soft"], check=False)
                print(f"  [OK] {role} VM stopped.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Mini-Shark 3-VM Lab Controller")
    parser.add_argument("--stop", action="store_true", help="Stop Mini-Shark services on VMs")
    parser.add_argument("--shutdown-vms", action="store_true", help="Also stop VMs (use with --stop)")
    parser.add_argument("--no-browser", action="store_true", help="Do not open web browser")
    parser.add_argument("--headless-all", action="store_true", help="Run all 3 VMs headless without GUI")
    args = parser.parse_args()

    try:
        if args.stop:
            stop_stack(shutdown_vms=args.shutdown_vms)
        else:
            start_stack(no_browser=args.no_browser, headless_all=args.headless_all)
    except Exception as exc:
        print(f"\n[ERROR] {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
