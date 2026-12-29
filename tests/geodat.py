#!/usr/bin/env python3
"""Пишет наборы geosite.dat и geoip.dat (формат Xray, protobuf) для стенда.

geodat.py site ФАЙЛ КАТЕГОРИЯ=запись,запись ...   записи: domain:x, full:x, keyword:x, regexp:x или x
geodat.py ip   ФАЙЛ КАТЕГОРИЯ=сеть,сеть ...       сети: 1.2.3.0/24, 2001:db8::/32 или gen:N (N сетей /32)
"""
import ipaddress
import sys


def varint(v):
    out = bytearray()
    while v >= 0x80:
        out.append((v & 0x7F) | 0x80)
        v >>= 7
    out.append(v)
    return bytes(out)


def field(num, data):
    return varint(num << 3 | 2) + varint(len(data)) + data


def number(num, v):
    return varint(num << 3) + varint(v)


TYPES = {"keyword": 0, "regexp": 1, "domain": 2, "full": 3}


def site(entries):
    body = b""
    for e in entries:
        kind, _, val = e.partition(":") if ":" in e else ("domain", "", e)
        d = (number(1, TYPES[kind]) if TYPES[kind] else b"") + field(2, val.encode())
        body += field(2, d)
    return body


def ip(entries):
    body = b""
    for e in entries:
        if e.startswith("gen:"):
            for i in range(int(e[4:])):
                body += field(2, field(1, bytes([10, (i >> 16) & 255, (i >> 8) & 255, i & 255])) + number(2, 32))
            continue
        n = ipaddress.ip_network(e, strict=False)
        body += field(2, field(1, n.network_address.packed) + number(2, n.prefixlen))
    return body


kind, path, cats = sys.argv[1], sys.argv[2], sys.argv[3:]
out = b""
for c in cats:
    name, _, items = c.partition("=")
    entries = [x for x in items.split(",") if x]
    out += field(1, field(1, name.upper().encode()) + (site(entries) if kind == "site" else ip(entries)))
with open(path, "wb") as f:
    f.write(out)
