#!/usr/bin/env python3
"""Имитация интерфейса управления Keenetic для стенда: вход /auth и команды маршрутов /rci/.

Запуск: keenetic-stub.py АДРЕС ПОРТ ФАЙЛ_СОСТОЯНИЯ ЛОГИН ПАРОЛЬ [СЕРТИФИКАТ КЛЮЧ [ИМЯ]]
С сертификатом имитация работает как Keenetic с «ip http security-level public ssl»:
на ПОРТ по HTTPS пускает, а на порт 80 по HTTP отвечает 403.
После каждой команды состояние пишется в ФАЙЛ_СОСТОЯНИЯ (JSON).
Хеш пароля считается независимо от панели, по описанию входа в Keenetic:
sha256(challenge + md5("login:realm:password")).
"""
import hashlib
import http.server
import json
import socketserver
import ssl
import sys
import threading

ADDR, PORT, STATE, LOGIN, PASSWORD = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
CERT = sys.argv[6:8]
SNI = sys.argv[8] if len(sys.argv) > 8 else ""
REALM, CHALLENGE = "Keenetic Viva", "XYZ123"
lock = threading.Lock()
st = {"routes": [], "groups": {}, "dns": [], "saves": 0, "commands": [], "main": "Wireguard0"}


def dump():
    with open(STATE, "w") as f:
        json.dump(st, f, ensure_ascii=False)


def apply(c):
    st["commands"].append(c)
    p = c.split()
    if c == "system configuration save":
        st["saves"] += 1
    elif len(p) == 6 and p[:2] == ["ip", "route"] and p[5] == "auto":
        st["routes"].append({"network": p[2], "mask": p[3], "interface": p[4], "auto": True})
    elif len(p) == 6 and p[:3] == ["no", "ip", "route"]:
        before = len(st["routes"])
        st["routes"] = [r for r in st["routes"] if not (r.get("network") == p[3] and r.get("mask") == p[4] and r["interface"] == p[5])]
        if len(st["routes"]) == before:
            return "no such route"
    elif len(p) == 3 and p[:2] == ["object-group", "fqdn"]:
        st["groups"].setdefault(p[2], [])
    elif len(p) == 5 and p[:2] == ["object-group", "fqdn"] and p[3] == "include":
        if p[2] not in st["groups"]:
            return "no such group"
        st["groups"][p[2]].append(p[4])
    elif len(p) == 6 and p[:3] == ["no", "object-group", "fqdn"] and p[4] == "include":
        st["groups"][p[3]] = [d for d in st["groups"].get(p[3], []) if d != p[5]]
    elif len(p) == 4 and p[:3] == ["no", "object-group", "fqdn"]:
        if any(d["group"] == p[3] for d in st["dns"]):
            return "group is in use"
        st["groups"].pop(p[3], None)
    elif len(p) == 6 and p[:3] == ["dns-proxy", "route", "object-group"] and p[5] == "auto":
        if p[3] not in st["groups"]:
            return "no such group"
        st["dns"].append({"group": p[3], "interface": p[4], "auto": True})
    elif len(p) == 6 and p[:4] == ["no", "dns-proxy", "route", "object-group"]:
        st["dns"] = [d for d in st["dns"] if not (d["group"] == p[4] and d["interface"] == p[5])]
    else:
        return "unknown command"
    return ""


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body=None, headers=()):
        b = b"" if body is None else json.dumps(body).encode()
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def authed(self):
        return "sess=ok" in (self.headers.get("Cookie") or "")

    def do_GET(self):
        with lock:
            if self.path == "/auth":
                if self.authed():
                    return self.send(200, {})
                return self.send(401, None, [("X-NDM-Realm", REALM), ("X-NDM-Challenge", CHALLENGE)])
            if not self.authed():
                return self.send(401)
            main = st["main"]
            data = {
                "/rci/show/version": {"model": "Keenetic Viva", "title": "5.0.4", "release": "5.00.C.4.0-0"},
                "/rci/show/interface": {
                    "Wireguard0": {"type": "Wireguard", "description": "Каскад", "address": ADDR, "connected": "yes", "global": True, "priority": 60000, "defaultgw": main == "Wireguard0"},
                    "PPPoE0": {"type": "PPPoE", "description": "Провайдер", "address": "100.64.0.9", "connected": "yes", "global": True, "priority": 50000, "defaultgw": main == "PPPoE0"},
                    "Bridge0": {"type": "Bridge", "description": "Домашняя сеть", "address": "192.168.1.1"},
                },
                "/rci/show/ip/route": [{"destination": "0.0.0.0/0", "interface": main}],
                "/rci/ip/route": st["routes"],
                "/rci/object-group/fqdn": {n: {"include": [{"address": d} for d in ds]} for n, ds in st["groups"].items()},
                "/rci/dns-proxy/route": st["dns"],
            }.get(self.path)
            if data is None:
                return self.send(404)
            self.send(200, data)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n) or b"null")
        with lock:
            if self.path == "/auth":
                want = hashlib.sha256((CHALLENGE + hashlib.md5(f"{LOGIN}:{REALM}:{PASSWORD}".encode()).hexdigest()).encode()).hexdigest()
                if body.get("login") == LOGIN and body.get("password") == want:
                    return self.send(200, {}, [("Set-Cookie", "sess=ok; Path=/")])
                return self.send(401)
            if not self.authed():
                return self.send(401)
            if self.path != "/rci/":
                return self.send(404)
            out = []
            for item in body:
                msg = apply(item.get("parse", ""))
                status = {"status": "error", "message": msg} if msg else {"status": "message", "message": "ok"}
                out.append({"parse": {"status": [status]}})
            dump()
            self.send(200, out)


class Server(http.server.ThreadingHTTPServer):
    def server_bind(self):
        # Без getfqdn: обратный запрос имени в пространстве стенда висит, пока порт ещё не слушает.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


class Forbidden(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(403)
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_POST = do_GET


dump()
srv = Server((ADDR, PORT), H)
if CERT:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(*CERT)
    if SNI:
        # Как Keenetic: по HTTPS отвечает только со своим именем KeenDNS.
        def check(sock, name, _ctx):
            if name != SNI:
                return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
        ctx.sni_callback = check
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=Server((ADDR, 80), Forbidden).serve_forever, daemon=True).start()
srv.serve_forever()
