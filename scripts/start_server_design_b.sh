#!/usr/bin/env bash
set -e
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(dirname "$SCRIPT_DIR")"
cd "$ROOT_DIR"

mkdir -p logs
pkill -f 'uvicorn backend.main:app' 2>/dev/null || true
pkill -f 'traffic_receiver.py' 2>/dev/null || true
# uvicorn waits for open WebSocket/SSE clients on SIGTERM; never let an old
# instance keep holding :8001 or the E3 hub port :9000.
for _ in $(seq 1 10); do
    pgrep -f 'uvicorn backend.main:app|traffic_receiver.py' >/dev/null || break
    sleep 0.5
done
pkill -9 -f 'uvicorn backend.main:app' 2>/dev/null || true
pkill -9 -f 'traffic_receiver.py' 2>/dev/null || true
sleep 0.5

PY_BIN="$ROOT_DIR/.venv/bin/python3"
if [ -x "$PY_BIN" ]; then
    REAL_PY="$(readlink -f "$PY_BIN")"
    sudo -n setcap cap_net_raw,cap_net_admin=eip "$REAL_PY" </dev/null 2>/dev/null || true
else
    PY_BIN="python3"
fi

setsid -f "$PY_BIN" -u scripts/traffic_receiver.py --http-port 8080 --udp-port 9500 </dev/null >logs/target_app.log 2>&1
setsid -f "$PY_BIN" -u -m uvicorn backend.main:app --host 0.0.0.0 --port 8001 --timeout-graceful-shutdown 3 </dev/null >logs/server_api.log 2>&1

for _ in $(seq 1 20); do
    if curl -s http://127.0.0.1:8001/health >/dev/null 2>&1 && curl -s http://127.0.0.1:8080/health >/dev/null 2>&1; then
        break
    fi
    sleep 0.5
done

echo "=== API Health (:8001) ==="
curl -s http://127.0.0.1:8001/health
echo ""
echo "=== Target App (:8080) ==="
curl -s http://127.0.0.1:8080/health
echo ""
echo "=== Server Interfaces ==="
curl -s http://127.0.0.1:8001/interfaces
echo ""
