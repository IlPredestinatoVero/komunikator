#!/usr/bin/env python3
"""Prosty komunikator: serwer HTTP + Server-Sent Events, tylko biblioteka standardowa.

Uruchom:  python3 server.py  [port]
Otwórz:   http://localhost:8000
"""
import json
import os
import queue
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
HISTORY_LIMIT = 200

lock = threading.Lock()
history = {}      # pokój -> lista wiadomości
clients = {}      # pokój -> {id: (nick, Queue)}
next_id = 0


def room_users(room):
    return sorted({nick for nick, _ in clients.get(room, {}).values()})


def broadcast(room, event):
    """Wysyła zdarzenie do wszystkich w pokoju (wywoływać z założonym lockiem)."""
    if event["type"] == "message":
        msgs = history.setdefault(room, [])
        msgs.append(event)
        del msgs[:-HISTORY_LIMIT]
    for _, q in clients.get(room, {}).values():
        q.put(event)


def clean(text, limit):
    return str(text or "").strip()[:limit]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def send_json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlparse(self.path)
        if url.path in ("/", "/index.html"):
            with open(os.path.join(HERE, "index.html"), "rb") as f:
                body = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif url.path == "/events":
            self.stream(parse_qs(url.query))
        else:
            self.send_json(404, {"error": "not found"})

    def do_POST(self):
        if urlparse(self.path).path != "/send":
            return self.send_json(404, {"error": "not found"})
        length = int(self.headers.get("Content-Length", 0))
        try:
            data = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            return self.send_json(400, {"error": "bad json"})
        room = clean(data.get("room"), 40) or "ogolny"
        nick = clean(data.get("nick"), 30)
        text = clean(data.get("text"), 2000)
        if not nick or not text:
            return self.send_json(400, {"error": "brak nicku lub treści"})
        with lock:
            broadcast(room, {"type": "message", "nick": nick, "text": text, "ts": time.time()})
        self.send_json(200, {"ok": True})

    def stream(self, qs):
        global next_id
        room = clean(qs.get("room", [""])[0], 40) or "ogolny"
        nick = clean(qs.get("nick", [""])[0], 30)
        if not nick:
            return self.send_json(400, {"error": "brak nicku"})

        q = queue.Queue()
        with lock:
            next_id += 1
            cid = next_id
            backlog = list(history.get(room, []))
            clients.setdefault(room, {})[cid] = (nick, q)
            broadcast(room, {"type": "join", "nick": nick, "users": room_users(room), "ts": time.time()})

        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")  # bez buforowania przez proxy hostingu
        self.end_headers()

        def emit(event):
            self.wfile.write(f"data: {json.dumps(event)}\n\n".encode())
            self.wfile.flush()

        try:
            emit({"type": "history", "messages": backlog})
            while True:
                try:
                    emit(q.get(timeout=15))
                except queue.Empty:
                    self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            with lock:
                clients.get(room, {}).pop(cid, None)
                broadcast(room, {"type": "leave", "nick": nick, "users": room_users(room), "ts": time.time()})


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else int(os.environ.get("PORT", 8000))
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    server.daemon_threads = True
    print(f"Komunikator działa: http://localhost:{port}")
    server.serve_forever()
