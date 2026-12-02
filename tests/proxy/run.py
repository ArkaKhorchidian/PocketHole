#!/usr/bin/env python3
"""Drive the host build of the firmware's DNS proxy (harness.c) over real
UDP and TCP sockets, against a fake upstream resolver.

Phase 1, plain upstream (DOT=0); phase 2, emulated DNS-over-TLS (DOT=1).
"""

from __future__ import annotations

import os
import socket
import struct
import subprocess
import sys
import threading
import time

PROXY = ("127.0.0.1", 15353)
UP_PORT = 15354
failures = 0


def check(cond: bool, what: str) -> None:
    global failures
    print(f"  {'ok  ' if cond else 'FAIL'} {what}")
    failures += 0 if cond else 1


# ---- DNS messages -------------------------------------------------------------

def query(name: str, qtype: int = 1, qid: int = 0x1234) -> bytes:
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        q += bytes([len(label)]) + label.encode()
    return q + b"\0" + struct.pack(">HH", qtype, 1)


def parse(msg: bytes) -> dict:
    qid, flags, qd, an = struct.unpack(">HHHH", msg[:8])
    pos = 12
    while msg[pos]:
        pos += 1 + msg[pos]
    pos += 5
    first_a = None
    if an and len(msg) >= pos + 16:
        rtype, _, _, rdlen = struct.unpack(">HHIH", msg[pos + 2:pos + 12])
        if rtype == 1 and rdlen == 4:
            first_a = socket.inet_ntoa(msg[pos + 12:pos + 16])
    return dict(id=qid, tc=bool(flags & 0x0200), rcode=flags & 0xF, an=an, a=first_a, size=len(msg))


def answer_for(q: bytes) -> bytes:
    pos = 12
    labels = []
    while q[pos]:
        labels.append(q[pos + 1:pos + 1 + q[pos]].decode())
        pos += 1 + q[pos]
    qtype = struct.unpack(">H", q[pos + 1:pos + 3])[0]
    name = ".".join(labels)
    question = q[12:pos + 5]
    if name == "slow.example.com":
        time.sleep(0.6)
    if name == "big.example.com" and qtype == 16:
        # ~5 KB: 20 TXT records of 250 bytes, like some real TXT answers.
        rr = b""
        for i in range(20):
            txt = bytes([250]) + bytes([65 + i % 26]) * 250
            rr += b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 300, len(txt)) + txt
        count = 20
    else:
        rr = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 300, 4) + socket.inet_aton("93.184.216.34")
        count = 1
    return q[:2] + struct.pack(">HHHHH", 0x8180, 1, count, 0, 0) + question + rr


def fake_resolver(ip: str) -> None:
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind((ip, UP_PORT))
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp.bind((ip, UP_PORT))
    tcp.listen(16)

    def serve_udp():
        while True:
            q, addr = udp.recvfrom(4096)
            threading.Thread(target=lambda: udp.sendto(answer_for(q), addr), daemon=True).start()

    def serve_tcp():
        while True:
            c, _ = tcp.accept()
            n = struct.unpack(">H", c.recv(2))[0]
            a = answer_for(c.recv(n))
            c.sendall(struct.pack(">H", len(a)) + a)
            c.close()

    threading.Thread(target=serve_udp, daemon=True).start()
    threading.Thread(target=serve_tcp, daemon=True).start()


# ---- clients --------------------------------------------------------------------

def udp_ask(name, qtype=1, qid=0x1234):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    s.sendto(query(name, qtype, qid), PROXY)
    return parse(s.recv(65536))


def tcp_connect():
    s = socket.create_connection(PROXY, timeout=3)
    return s


def tcp_read(s):
    n = struct.unpack(">H", s.recv(2, socket.MSG_WAITALL))[0]
    return parse(s.recv(n, socket.MSG_WAITALL))


def frame(m: bytes) -> bytes:
    return struct.pack(">H", len(m)) + m


def start_proxy(binary, ip, dot):
    env = dict(os.environ, UPSTREAM_IP=ip, DOT="1" if dot else "0")
    p = subprocess.Popen([binary], env=env, stderr=subprocess.PIPE, text=True)
    for _ in range(50):
        try:
            socket.create_connection(PROXY, timeout=0.2).close()
            return p
        except OSError:
            time.sleep(0.1)
    p.kill()
    sys.exit("proxy didn't start:\n" + p.stderr.read())


def main(binary):
    ip = subprocess.run(["ipconfig", "getifaddr", "en0"], capture_output=True, text=True).stdout.strip()
    if not ip:
        ip = subprocess.run(["ipconfig", "getifaddr", "en1"], capture_output=True, text=True).stdout.strip()
    if not ip:
        sys.exit("need a non-loopback IPv4 address for the fake resolver (127.0.0.1 is the DoT doorbell)")
    fake_resolver(ip)

    print("plain upstream (DOT=0)")
    p = start_proxy(binary, ip, dot=False)
    try:
        r = udp_ask("www.example.com", qid=0x1111)
        check(r["id"] == 0x1111 and r["a"] == "93.184.216.34", "UDP: forwarded answer, client's ID restored")
        r = udp_ask("ads.example.com")
        check(r["a"] == "0.0.0.0", "UDP: blocked name sinkholed to 0.0.0.0")
        r = udp_ask("big.example.com", 16)
        check(r["tc"] and r["an"] == 0 and r["size"] < 100,
              f"UDP: 5 KB answer -> truncated reply (TC), {r['size']} bytes")

        s = tcp_connect()
        s.sendall(frame(query("www.example.com", 1, 0x2001)) + frame(query("ads.example.com", 1, 0x2002)))
        got = {x["id"]: x for x in (tcp_read(s), tcp_read(s))}
        check(got.get(0x2001, {}).get("a") == "93.184.216.34", "TCP: two pipelined queries, forwarded one answered")
        check(got.get(0x2002, {}).get("a") == "0.0.0.0", "TCP: ...and the blocked one sinkholed")
        s.sendall(frame(query("big.example.com", 16, 0x2003)))
        r = tcp_read(s)
        check(r["id"] == 0x2003 and r["tc"],
              "TCP over plain UDP upstream: big answer arrives cut at 1500 B -> passed on as TC, never cut-off data")
        s.close()

        s = tcp_connect()  # client hangs up before its answer arrives
        s.sendall(frame(query("slow.example.com", 1, 0x3001)))
        s.close()
        time.sleep(1.0)
        r = udp_ask("www.example.com", qid=0x3002)
        check(r["id"] == 0x3002, "client gone before its answer: proxy carries on")

        conns = [tcp_connect() for _ in range(4)]
        time.sleep(0.2)
        fifth = tcp_connect()
        fifth.sendall(frame(query("www.example.com", 1, 0x4001)))
        check(tcp_read(fifth)["id"] == 0x4001, "5th TCP client served (4 slots: the quietest is dropped)")
        conns[0].settimeout(2)
        dropped = conns[0].recv(1) == b""
        check(dropped, "...and the quietest connection was closed")
        for c in conns + [fifth]:
            c.close()
    finally:
        p.kill()
        p.wait()

    print("DNS-over-TLS path (DOT=1, emulated)")
    p = start_proxy(binary, ip, dot=True)
    try:
        r = udp_ask("www.example.com", qid=0x5001)
        check(r["id"] == 0x5001 and r["a"] == "93.184.216.34", "UDP via DoT: answered through the doorbell path")
        r = udp_ask("big.example.com", 16, qid=0x5002)
        check(r["tc"] and r["an"] == 0, "UDP via DoT: 5 KB answer -> TC")
        s = tcp_connect()
        s.sendall(frame(query("big.example.com", 16, 0x5003)))
        r = tcp_read(s)
        check(r["id"] == 0x5003 and not r["tc"] and r["an"] == 20 and r["size"] > 5000,
              f"TCP via DoT: full answer, {r['an']} records, {r['size']} bytes, no truncation")
        s.close()
    finally:
        p.kill()
        err = p.stderr.read()
        p.wait()
        if "ERROR: AddressSanitizer" in err or "runtime error" in err:
            check(False, "sanitizers clean:\n" + err[-2000:])
        else:
            check(True, "AddressSanitizer / UBSan: clean")

    print("all proxy tests passed" if not failures else f"{failures} proxy check(s) FAILED")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main(sys.argv[1])
