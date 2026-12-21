import json
import re
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

P_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF"
)
P = int(P_HEX, 16)
G = 2
Q = (P - 1) // 2
ROOT = Path(__file__).parent
users = {}
lock = threading.Lock()


def clean_users():
    now = time.monotonic()
    for uid in list(users):
        if now - users[uid]["last_seen"] > 120:
            del users[uid]


def public_user(user):
    return {k: user[k] for k in ("id", "name", "publicKey")}


def valid_public_key(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{512}", value):
        return False
    y = int(value, 16)
    return 2 <= y <= P - 2 and pow(y, Q, P) == 1


class Handler(BaseHTTPRequestHandler):
    def respond(self, data, status=200):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 < length <= 262144:
            raise ValueError("Некоректний розмір запиту")
        data = json.loads(self.rfile.read(length))
        if not isinstance(data, dict):
            raise ValueError("Некоректний запит")
        return data

    def authenticate(self):
        token = self.headers.get("Authorization", "").removeprefix("Bearer ")
        for user in users.values():
            if secrets.compare_digest(user["token"], token):
                user["last_seen"] = time.monotonic()
                return user
        return None

    def do_GET(self):
        if self.path == "/api/params":
            return self.respond({"p": P_HEX.lower(), "g": G})

        if self.path == "/api/state":
            with lock:
                clean_users()
                user = self.authenticate()
                if not user:
                    return self.respond({"error": "Сесію завершено"}, 401)
                result = {
                    "users": [public_user(u) for u in users.values()],
                    "messages": user["inbox"]
                }
                user["inbox"] = []
            return self.respond(result)

        files = {
            "/": ("templates/index.html", "text/html"),
            "/static/style.css": ("static/style.css", "text/css"),
            "/static/crypto.js": ("static/crypto.js", "text/javascript"),
            "/static/chat.js": ("static/chat.js", "text/javascript")
        }
        if self.path not in files:
            return self.respond({"error": "Сторінку не знайдено"}, 404)

        filename, mime = files[self.path]
        body = (ROOT / filename).read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        try:
            data = self.read_json()
            if self.path == "/api/join":
                return self.join(data)
            with lock:
                clean_users()
                user = self.authenticate()
                if not user:
                    return self.respond({"error": "Сесію завершено"}, 401)
                if self.path == "/api/send":
                    return self.send_packets(user, data)
                if self.path == "/api/leave":
                    del users[user["id"]]
                    print(f"[Вихід] {user['name']}", flush=True)
                    return self.respond({"ok": True})
            self.respond({"error": "Невідомий маршрут"}, 404)
        except (ValueError, TypeError, KeyError) as exc:
            self.respond({"error": str(exc)}, 400)

    def join(self, data):
        name = data.get("name", "")
        if not isinstance(name, str) or not 1 <= len(name.strip()) <= 30:
            raise ValueError("Ім'я має містити від 1 до 30 символів")
        name = name.strip()
        public_key = data.get("publicKey")
        if not valid_public_key(public_key):
            raise ValueError("Некоректний відкритий ключ")
        with lock:
            clean_users()
            if len(users) >= 30:
                raise ValueError("Чат заповнений")
            if any(u["name"].casefold() == name.casefold() for u in users.values()):
                raise ValueError("Це ім'я вже зайняте")
            uid = secrets.token_hex(8)
            user = {
                "id": uid,
                "name": name,
                "publicKey": public_key,
                "token": secrets.token_hex(32),
                "last_seen": time.monotonic(),
                "inbox": []
            }
            users[uid] = user
        print(f"[Вхід] {name}, Y = {public_key[:24]}...", flush=True)
        self.respond({"id": uid, "token": user["token"]})

    def send_packets(self, sender, data):
        packets = data.get("packets")
        if not isinstance(packets, list) or not 1 <= len(packets) <= 29:
            raise ValueError("Немає отримувачів")
        pending = []
        seen = set()
        for packet in packets:
            if not isinstance(packet, dict):
                raise ValueError("Некоректний пакет")
            recipient = packet.get("to")
            if not isinstance(recipient, str) or recipient not in users or recipient == sender["id"] or recipient in seen:
                raise ValueError("Отримувач недоступний")
            iv = packet.get("iv")
            ciphertext = packet.get("ciphertext")
            if not isinstance(iv, str) or not re.fullmatch(r"[0-9a-f]{24}", iv):
                raise ValueError("Некоректний IV")
            if not isinstance(ciphertext, str) or not re.fullmatch(r"[0-9a-f]{34,8192}", ciphertext) or len(ciphertext) % 2:
                raise ValueError("Некоректний шифротекст")
            if len(users[recipient]["inbox"]) >= 500:
                raise ValueError("Черга повідомлень отримувача заповнена")
            seen.add(recipient)
            pending.append((recipient, {
                "from": sender["id"],
                "name": sender["name"],
                "publicKey": sender["publicKey"],
                "to": recipient,
                "iv": iv,
                "ciphertext": ciphertext,
                "time": int(time.time() * 1000)
            }))
        for recipient, packet in pending:
            users[recipient]["inbox"].append(packet)
            print(f"[Шифротекст] {sender['name']} -> {users[recipient]['name']}", flush=True)
            print(f"IV: {packet['iv']}\nC:  {packet['ciphertext']}", flush=True)
        self.respond({"ok": True, "count": len(pending)})

    def log_message(self, format, *args):
        pass


if __name__ == "__main__":
    print("Сервер чату: http://127.0.0.1:5000", flush=True)
    ThreadingHTTPServer(("127.0.0.1", 5000), Handler).serve_forever()
