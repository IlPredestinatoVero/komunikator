#!/usr/bin/env python3
"""Prosty komunikator: serwer HTTP + Server-Sent Events, tylko biblioteka standardowa.

Funkcje: konta (nick + hasło), pokoje, lista online, wiadomości prywatne,
zdjęcia, emotki (po stronie przeglądarki).

Konta i sesje:
  - jeśli ustawione są zmienne UPSTASH_REDIS_REST_URL i UPSTASH_REDIS_REST_TOKEN,
    trzymane są w bazie Upstash Redis (przetrwają restart i usypianie Rendera),
  - w przeciwnym razie w pliku accounts.json obok serwera (do testów lokalnych).

Uruchom:  python3 server.py  [port]
Otwórz:   http://localhost:8000
"""
import hashlib
import hmac
import json
import os
import queue
import re
import secrets
import sys
import threading
import time
import urllib.error
import urllib.request
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
HISTORY_LIMIT = 150            # wiadomości na pokój
MAX_BODY = 1_500_000           # maks. rozmiar żądania (zdjęcie po kompresji)
MAX_IMAGE = 1_200_000          # maks. długość data-URL zdjęcia
IMAGE_RE = re.compile(r"^data:image/(jpeg|png|webp|gif);base64,[A-Za-z0-9+/=]+$")
NICK_RE = re.compile(r"^[\w.\-]{2,20}$")   # litery (też polskie), cyfry, _ . -
MIN_PASSWORD, MAX_PASSWORD = 6, 200
SESSION_TTL = 30 * 24 * 3600   # 30 dni
PBKDF2_ITER = 150_000
COOKIE = "sid"

lock = threading.Lock()
history = {}      # pokój -> lista wiadomości
clients = {}      # pokój -> {id: (nick, Queue)}
next_id = 0


# ---------------------------------------------------------------- przechowywanie

class StoreError(Exception):
    pass


class UpstashStore:
    """Upstash Redis przez REST API (bez dodatkowych bibliotek)."""
    name = "Upstash"

    def __init__(self, url, token):
        self.url = url.rstrip("/")
        self.token = token

    def cmd(self, *args):
        req = urllib.request.Request(
            self.url,
            data=json.dumps([str(a) for a in args]).encode(),
            headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=8) as r:
                data = json.loads(r.read())
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise StoreError(f"Upstash: {e}") from e
        if "error" in data:
            raise StoreError(f"Upstash: {data['error']}")
        return data.get("result")

    def get(self, key):
        return self.cmd("GET", key)

    def set(self, key, value, ttl=None, only_new=False):
        args = ["SET", key, value]
        if ttl:
            args += ["EX", ttl]
        if only_new:
            args.append("NX")
        return self.cmd(*args) == "OK"

    def delete(self, key):
        self.cmd("DEL", key)


class FileStore:
    """Plik JSON — tylko do uruchamiania lokalnie."""
    name = "plik accounts.json (tylko lokalnie — na Renderze zniknie przy restarcie!)"

    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        try:
            with open(path) as f:
                self.data = json.load(f)
        except (OSError, ValueError):
            self.data = {}

    def _save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.data, f)
        os.replace(tmp, self.path)

    def get(self, key):
        with self.lock:
            item = self.data.get(key)
            if not item:
                return None
            if item[1] and item[1] < time.time():
                del self.data[key]
                return None
            return item[0]

    def set(self, key, value, ttl=None, only_new=False):
        with self.lock:
            item = self.data.get(key)
            if only_new and item and not (item[1] and item[1] < time.time()):
                return False
            self.data[key] = [value, time.time() + ttl if ttl else None]
            self._save()
            return True

    def delete(self, key):
        with self.lock:
            if self.data.pop(key, None) is not None:
                self._save()


def make_store():
    url = os.environ.get("UPSTASH_REDIS_REST_URL", "").strip()
    token = os.environ.get("UPSTASH_REDIS_REST_TOKEN", "").strip()
    if url and token:
        return UpstashStore(url, token)
    return FileStore(os.path.join(HERE, "accounts.json"))


store = None  # ustawiane w main


# ---------------------------------------------------------------- konta i sesje

def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITER)
    return salt.hex(), digest.hex()


DUMMY_SALT = secrets.token_bytes(16)


def get_account(nick):
    raw = store.get("acct:" + nick.lower())
    return json.loads(raw) if raw else None


def register(nick, password):
    salt, digest = hash_password(password)
    acct = {"nick": nick, "salt": salt, "hash": digest, "created": time.time()}
    return store.set("acct:" + nick.lower(), json.dumps(acct), only_new=True)


def check_login(nick, password):
    """Zwraca poprawną pisownię nicku albo None."""
    acct = get_account(nick)
    if not acct:
        hash_password(password, DUMMY_SALT)  # ten sam czas odpowiedzi co dla istniejącego konta
        return None
    _, digest = hash_password(password, bytes.fromhex(acct["salt"]))
    return acct["nick"] if hmac.compare_digest(digest, acct["hash"]) else None


session_cache = {}   # token -> (nick, ważne_do)
cache_lock = threading.Lock()


def new_session(nick):
    token = secrets.token_urlsafe(32)
    store.set("sess:" + token, nick, ttl=SESSION_TTL)
    with cache_lock:
        session_cache[token] = (nick, time.time() + 300)
    return token


def session_nick(token):
    if not token or len(token) > 100:
        return None
    with cache_lock:
        hit = session_cache.get(token)
        if hit and hit[1] > time.time():
            return hit[0]
    nick = store.get("sess:" + token)
    if nick:
        with cache_lock:
            session_cache[token] = (nick, time.time() + 300)
    return nick


def end_session(token):
    with cache_lock:
        session_cache.pop(token, None)
    if token:
        store.delete("sess:" + token)


# limit prób: klucz -> lista znaczników czasu
attempts = {}
attempts_lock = threading.Lock()


def too_many(key, limit, window):
    now = time.time()
    with attempts_lock:
        recent = [t for t in attempts.get(key, []) if t > now - window]
        attempts[key] = recent
        return len(recent) >= limit


def record(key):
    with attempts_lock:
        attempts.setdefault(key, []).append(time.time())


# ---------------------------------------------------------------- czat

def room_users(room):
    return sorted({nick for nick, _ in clients.get(room, {}).values()})


def visible_to(event, nick):
    """Wiadomość publiczna widzi każdy; prywatną tylko nadawca i odbiorca."""
    to = event.get("to")
    return not to or nick in (to, event.get("nick"))


def broadcast(room, event):
    """Wysyła zdarzenie do uprawnionych osób w pokoju (wywoływać z założonym lockiem)."""
    if event["type"] == "message":
        msgs = history.setdefault(room, [])
        msgs.append(event)
        del msgs[:-HISTORY_LIMIT]
    for nick, q in clients.get(room, {}).values():
        if visible_to(event, nick):
            q.put(event)


def clean(text, limit):
    return str(text or "").strip()[:limit]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    # --- pomocnicze

    def client_ip(self):
        fwd = self.headers.get("X-Forwarded-For", "")
        return fwd.split(",")[0].strip() or self.client_address[0]

    def token(self):
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        return cookie[COOKIE].value if COOKIE in cookie else None

    def current_nick(self):
        return session_nick(self.token())

    def cookie_header(self, token, max_age):
        secure = "; Secure" if self.headers.get("X-Forwarded-Proto") == "https" else ""
        return f"{COOKIE}={token}; Max-Age={max_age}; Path=/; HttpOnly; SameSite=Lax{secure}"

    def send_json(self, code, obj, cookie=None):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        if length > MAX_BODY:
            self.close_connection = True
            self.send_json(413, {"error": "za duży plik"})
            return None
        try:
            data = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            data = None
        if not isinstance(data, dict):
            self.send_json(400, {"error": "bad json"})
            return None
        return data

    # --- routing

    def do_GET(self):
        url = urlparse(self.path)
        try:
            if url.path in ("/", "/index.html"):
                with open(os.path.join(HERE, "index.html"), "rb") as f:
                    body = f.read()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif url.path == "/me":
                nick = self.current_nick()
                if nick:
                    self.send_json(200, {"nick": nick})
                else:
                    self.send_json(401, {"error": "niezalogowany"})
            elif url.path == "/events":
                self.stream(parse_qs(url.query))
            else:
                self.send_json(404, {"error": "not found"})
        except StoreError as e:
            print(e, file=sys.stderr)
            self.send_json(503, {"error": "baza kont chwilowo niedostępna"})

    def do_POST(self):
        path = urlparse(self.path).path
        routes = {"/send": self.handle_send, "/login": self.handle_login,
                  "/register": self.handle_register, "/logout": self.handle_logout}
        if path not in routes:
            return self.send_json(404, {"error": "not found"})
        data = self.read_json()
        if data is None:
            return
        try:
            routes[path](data)
        except StoreError as e:
            print(e, file=sys.stderr)
            self.send_json(503, {"error": "baza kont chwilowo niedostępna, spróbuj za chwilę"})

    # --- konta

    def credentials(self, data):
        nick = clean(data.get("nick"), 40)
        password = str(data.get("password") or "")
        return nick, password

    def handle_register(self, data):
        nick, password = self.credentials(data)
        ip = self.client_ip()
        if not NICK_RE.match(nick):
            return self.send_json(400, {"error": "nick: 2–20 znaków, litery, cyfry, _ . -"})
        if not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
            return self.send_json(400, {"error": f"hasło musi mieć co najmniej {MIN_PASSWORD} znaków"})
        if too_many("reg:" + ip, 5, 3600):
            return self.send_json(429, {"error": "za dużo nowych kont — spróbuj za godzinę"})
        if not register(nick, password):
            return self.send_json(409, {"error": "ten nick jest już zajęty"})
        record("reg:" + ip)
        token = new_session(nick)
        self.send_json(200, {"nick": nick}, cookie=self.cookie_header(token, SESSION_TTL))

    def handle_login(self, data):
        nick, password = self.credentials(data)
        ip = self.client_ip()
        if too_many("ip:" + ip, 10, 900) or too_many("nick:" + nick.lower(), 10, 900):
            return self.send_json(429, {"error": "za dużo prób — odczekaj 15 minut"})
        real = check_login(nick, password) if nick and password else None
        if not real:
            record("ip:" + ip)
            record("nick:" + nick.lower())
            return self.send_json(401, {"error": "zły nick lub hasło"})
        token = new_session(real)
        self.send_json(200, {"nick": real}, cookie=self.cookie_header(token, SESSION_TTL))

    def handle_logout(self, data):
        end_session(self.token())
        self.send_json(200, {"ok": True}, cookie=self.cookie_header("", 0))

    # --- wiadomości

    def handle_send(self, data):
        nick = self.current_nick()
        if not nick:
            return self.send_json(401, {"error": "zaloguj się ponownie"})
        room = clean(data.get("room"), 40) or "ogolny"
        text = clean(data.get("text"), 2000)
        to = clean(data.get("to"), 30) or None
        image = data.get("image") or None
        if image is not None:
            if not isinstance(image, str) or len(image) > MAX_IMAGE or not IMAGE_RE.match(image):
                return self.send_json(400, {"error": "nieprawidłowe zdjęcie"})
        if not (text or image):
            return self.send_json(400, {"error": "pusta wiadomość"})
        if to and to.lower() == nick.lower():
            to = None
        if to:
            acct = get_account(to)
            if not acct:
                return self.send_json(400, {"error": f"nie ma konta „{to}”"})
            to = acct["nick"]
        event = {"type": "message", "nick": nick, "text": text, "ts": time.time()}
        if to:
            event["to"] = to
        if image:
            event["image"] = image
        with lock:
            broadcast(room, event)
        self.send_json(200, {"ok": True})

    def stream(self, qs):
        global next_id
        nick = self.current_nick()
        if not nick:
            return self.send_json(401, {"error": "niezalogowany"})
        room = clean(qs.get("room", [""])[0], 40) or "ogolny"

        q = queue.Queue()
        with lock:
            next_id += 1
            cid = next_id
            backlog = [m for m in history.get(room, []) if visible_to(m, nick)]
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
            emit({"type": "hello", "nick": nick})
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
    store = make_store()
    port = int(sys.argv[1]) if len(sys.argv) > 1 else int(os.environ.get("PORT", 8000))
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    server.daemon_threads = True
    print(f"Komunikator działa: http://localhost:{port}")
    print(f"Konta przechowywane w: {store.name}", flush=True)
    server.serve_forever()
