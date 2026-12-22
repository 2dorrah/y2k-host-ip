#!/usr/bin/env python3
"""
HOST V18.0 — Explicitly joined, cooperative network organism
Python 3.8+, standard library only.

Safe design:
- No network scanning, infection, self-copying, exploitation, or persistence setup.
- Nodes join only when an operator supplies their URL explicitly.
- Shared cluster key authenticates node-to-node requests.
- Each node exposes health/status and accepts signed-by-shared-key heartbeats.
- State exchange is limited to small status summaries, not files or commands.

Run one node:
  HOST_CLUSTER_KEY='replace-with-a-long-random-secret' python host_v18.py

Join explicitly configured peers:
  HOST_CLUSTER_KEY='same-secret' python host_v18.py --peer http://192.168.1.20:8443

LAN bind:
  HOST_CLUSTER_KEY='same-secret' python host_v18.py --lan

Open dashboard:
  http://127.0.0.1:8443
For other devices, use the node's LAN IP.
"""

import argparse
import hashlib
import json
import logging
import os
import secrets
import socket
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

APP = "HOST"
VERSION = "18.0"
DEFAULT_PORT = 8443
HEARTBEAT_SECONDS = 15
MAX_BODY = 8192
DATA_DIR = Path.home() / ".host_engine"
STATE_FILE = DATA_DIR / "host_v18_state.json"


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def discover_lan_ip():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("192.0.2.1", 80))
        return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


def node_id():
    raw = socket.gethostname().encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


class Cluster:
    def __init__(self, key, peers):
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        self.key = key.encode("utf-8")
        self.peers = self._clean_peers(peers)
        self.lock = threading.RLock()
        self.stop_event = threading.Event()
        self.nodes = {}
        self.state = {
            "identity": APP,
            "version": VERSION,
            "node_id": node_id(),
            "hostname": socket.gethostname(),
            "started_at": utc_now(),
            "status": "STARTING",
            "cycles": 0,
            "peers_configured": self.peers,
            "nodes_seen": {},
            "events": [],
        }
        self._load()
        logging.basicConfig(
            filename=str(DATA_DIR / "host_v18.log"),
            level=logging.INFO,
            format="%(asctime)s | %(levelname)s | %(message)s",
        )

    @staticmethod
    def _clean_peers(peers):
        result = []
        for peer in peers:
            peer = peer.rstrip("/")
            parsed = urlparse(peer)
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                raise ValueError(f"Invalid peer URL: {peer}")
            if peer not in result:
                result.append(peer)
        return result

    def _load(self):
        try:
            if STATE_FILE.exists():
                old = json.loads(STATE_FILE.read_text(encoding="utf-8"))
                if isinstance(old, dict):
                    self.state["cycles"] = int(old.get("cycles", 0))
                    self.state["events"] = old.get("events", [])[-100:]
                    self.state["nodes_seen"] = old.get("nodes_seen", {})
        except (OSError, ValueError, TypeError) as exc:
            logging.warning("State restore issue: %s", exc)

    def save(self):
        with self.lock:
            self.state["peers_configured"] = list(self.peers)
            self.state["nodes_seen"] = dict(self.nodes)
            snapshot = dict(self.state)
            snapshot["events"] = list(self.state["events"][-100:])
        tmp = STATE_FILE.with_suffix(".tmp")
        try:
            tmp.write_text(json.dumps(snapshot, indent=2), encoding="utf-8")
            tmp.replace(STATE_FILE)
        except OSError as exc:
            logging.error("State save failed: %s", exc)

    def event(self, message):
        with self.lock:
            self.state["events"].append({"time": utc_now(), "event": message})
            self.state["events"] = self.state["events"][-100:]
        logging.info(message)

    def summary(self):
        with self.lock:
            return {
                "identity": APP,
                "version": VERSION,
                "node_id": self.state["node_id"],
                "hostname": self.state["hostname"],
                "status": self.state["status"],
                "cycles": self.state["cycles"],
                "time": utc_now(),
            }

    def authenticate(self, supplied):
        return secrets.compare_digest(supplied or "", self.key.decode("utf-8"))

    def receive_heartbeat(self, payload):
        required = ("node_id", "hostname", "version", "status", "time")
        if not isinstance(payload, dict) or any(k not in payload for k in required):
            raise ValueError("Invalid heartbeat payload")
        remote_id = str(payload["node_id"])[:64]
        if remote_id == self.state["node_id"]:
            return
        clean = {k: str(payload[k])[:128] for k in required}
        clean["last_seen"] = utc_now()
        with self.lock:
            self.nodes[remote_id] = clean
            self.state["cycles"] += 1
        self.save()

    def post_json(self, url, path, payload):
        body = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            url + path,
            data=body,
            headers={
                "Content-Type": "application/json",
                "X-HOST-Cluster-Key": self.key.decode("utf-8"),
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=4) as response:
                return response.status == 200
        except (urllib.error.URLError, TimeoutError, OSError):
            return False

    def heartbeat_loop(self):
        self.event("Cooperative coordination started.")
        while not self.stop_event.is_set():
            own = self.summary()
            for peer in self.peers:
                if self.post_json(peer, "/api/heartbeat", own):
                    self.event_once(peer, "connected")
                else:
                    self.event_once(peer, "unreachable")
            with self.lock:
                self.state["status"] = "ACTIVE"
            self.save()
            self.stop_event.wait(HEARTBEAT_SECONDS)
        with self.lock:
            self.state["status"] = "STOPPED"
        self.save()

    def event_once(self, peer, status):
        key = "peer:" + peer
        with self.lock:
            previous = self.state.get(key)
            if previous != status:
                self.state[key] = status
                self.state["events"].append({
                    "time": utc_now(),
                    "event": f"Peer {peer}: {status}",
                })
                self.state["events"] = self.state["events"][-100:]

    def start(self):
        self.thread = threading.Thread(target=self.heartbeat_loop, daemon=True)
        self.thread.start()

    def stop(self):
        self.stop_event.set()
        if hasattr(self, "thread") and self.thread.is_alive():
            self.thread.join(timeout=3)


def build_handler(cluster):
    class Handler(BaseHTTPRequestHandler):
        def send_json(self, status, obj):
            raw = json.dumps(obj, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            if self.path == "/api/status":
                self.send_json(200, {
                    "local": cluster.summary(),
                    "known_nodes": list(cluster.nodes.values()),
                    "configured_peers": cluster.peers,
                })
                return
            if self.path == "/":
                page = """<!doctype html><html><head><meta name="viewport" content="width=device-width">
<title>HOST V18</title><style>
body{font:16px system-ui;background:#101827;color:#e8eef8;margin:2rem}
main{max-width:850px;margin:auto}pre{white-space:pre-wrap;background:#1c2a3d;padding:1rem;border-radius:10px}
a{color:#7dd3fc}</style></head><body><main><h1>HOST V18.0</h1>
<p>Cooperative, explicitly joined network nodes</p>
<p><a href="/api/status">View live JSON status</a></p>
<p>Configured peers are contacted only because the operator supplied their URLs.</p>
</main></body></html>"""
                raw = page.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            self.send_json(404, {"error": "not found"})

        def do_POST(self):
            if self.path != "/api/heartbeat":
                self.send_json(404, {"error": "not found"})
                return
            supplied = self.headers.get("X-HOST-Cluster-Key", "")
            if not cluster.authenticate(supplied):
                self.send_json(403, {"error": "unauthorized"})
                return
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if size <= 0 or size > MAX_BODY:
                    raise ValueError("Invalid request size")
                payload = json.loads(self.rfile.read(size).decode("utf-8"))
                cluster.receive_heartbeat(payload)
                self.send_json(200, {"accepted": True, "node_id": node_id()})
            except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                self.send_json(400, {"error": str(exc)})

        def log_message(self, fmt, *args):
            logging.info("HTTP " + fmt, *args)

    return Handler


def main():
    parser = argparse.ArgumentParser(description="HOST V18 cooperative network node")
    parser.add_argument("--lan", action="store_true", help="Listen on LAN interfaces")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--peer", action="append", default=[], help="Explicit peer base URL; repeatable")
    args = parser.parse_args()

    key = os.environ.get("HOST_CLUSTER_KEY", "")
    if len(key) < 20:
        parser.error("Set HOST_CLUSTER_KEY to a private random string of at least 20 characters.")
    if not 1024 <= args.port <= 65535:
        parser.error("Port must be between 1024 and 65535.")

    cluster = Cluster(key, args.peer)
    bind = "0.0.0.0" if args.lan else "127.0.0.1"
    server = ThreadingHTTPServer((bind, args.port), build_handler(cluster))
    server.daemon_threads = True
    cluster.start()

    ip = discover_lan_ip()
    shown_host = ip if args.lan else "127.0.0.1"
    print(f"HOST V{VERSION} node: {cluster.state['node_id']}")
    print(f"Dashboard: http://{shown_host}:{args.port}/")
    print(f"Status:    http://{shown_host}:{args.port}/api/status")
    print(f"Configured peers: {len(cluster.peers)}")
    if args.lan:
        print("LAN listening enabled. Restrict this port to trusted devices.")
        print("Use a long private cluster key; do not share it publicly.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping HOST...")
    finally:
        cluster.stop()
        server.shutdown()
        server.server_close()
        print("HOST stopped.")


if __name__ == "__main__":
    main()
