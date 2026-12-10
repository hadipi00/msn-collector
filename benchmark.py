#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MSN Benchmark Engine — quality scoring for every published config
=================================================================
For every unique host:port in the published outputs this engine measures,
in one parallel pass:
  - ping      median of 3 real TCP-connect RTTs (ms)
  - jitter    mean |ΔRTT| between successive connects (ms)
  - stability 1 - failed_connects/attempts
  - speed     real HTTP download THROUGH the proxy for HTTP/SOCKS5 (Mbps);
              OpenVPN servers carry VPN Gate's own measured bandwidth;
  - location  country code via the shared dbip GeoIP lookup
Then it computes a weighted score and ranks every protocol:

    ping_s   = clamp01(1 - (ping - 30) / 750)      # 30ms→1.0 … 780ms→0
    jitter_s = clamp01(1 - jitter / 120)           # 0ms→1.0 … 120ms→0
    speed_s  = clamp01(speed / 50)                 # 50Mbps→1.0
    stab_s   = 1 - loss
    score    = 100 × Σ(w·s) / Σw                   # ping .40  jitter .20
                                                   # speed .15 stability .25
Components that cannot be measured for a host are dropped and the remaining
weights are renormalized, so no host is punished for missing data.

Output: quality.json
    {updated, budget:{hosts,tested,sec},          # run footprint
     hosts:{"host:port": {p,pm,j,l,s,c,sc,tr}},   # per-host measurements+score
     rank:  {proto: ["host:port", …]}}            # score desc, ping asc

The frontend (index.html) merges this with the config lists to render score
badges, ping/jitter/speed chips and the default "best first" ordering, and
offers country/port/transport/security filters.
Pure Python 3 stdlib — no external dependencies.
"""
import asyncio
import json
import os
import random
import statistics
import sys
import time
import urllib.parse
from collections import defaultdict
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

import geoip            # shared dbip lookup (local module)
import collector        # parse_line for the v2ray-family URI schemes

QUALITY_FILE = os.path.join(ROOT, "quality.json")

PROBE_ROUNDS = 3        # TCP-connect attempts per host
PROBE_TIMEOUT = 1.5     # seconds per connect
CONCURRENCY = 800       # parallel ping probes
SPEED_CONCURRENCY = 120 # parallel download tests
SPEED_TIMEOUT = 3.5     # seconds per download test
SPEED_TARGET = ("http://speed.cloudflare.com/__down?bytes=3000000", 3_000_000)
SPEED_MAX_HOSTS = 1200  # cap: only the fastest-responding proxies get a download test
BENCH_BUDGET_SEC = int(os.environ.get("BENCH_BUDGET_SEC", "240") or 240)
BENCH_MAX_HOSTS = int(os.environ.get("BENCH_MAX_HOSTS", "9000") or 9000)

V2RAY_FILES = {         # protocol -> published file (same as collector.PROTO_FILE)
    "vless": "vless.txt", "vmess": "vmess.txt", "trojan": "trojan.txt",
    "ss": "ss.txt", "hysteria2": "hysteria2.txt", "tuic": "tuic.txt",
    "hysteria": "hysteria.txt", "ssr": "ssr.txt",
}
PLAIN_FILES = {"http": "plain_http.txt", "socks4": "plain_socks4.txt",
               "socks5": "plain_socks5.txt"}
OPENVPN_JSON = os.path.join(ROOT, "openvpn.json")
MTProto_FILE = os.path.join(ROOT, "mtproto.txt")
PINGS_FILE = os.path.join(ROOT, "pings.json")


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def clamp01(x):
    return 0.0 if x < 0 else 1.0 if x > 1 else x


# ------------------------------------------------------------ host discovery

def read_lines(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return [ln.strip() for ln in fh if ln.strip()]
    except OSError:
        return []


def discover():
    """{proto: {host:port}} for every published config."""
    protos = defaultdict(set)
    for proto, fname in V2RAY_FILES.items():
        for line in read_lines(os.path.join(ROOT, fname)):
            r = collector.parse_line(line)
            if r and r[1] and r[2]:
                protos[proto].add(f"{r[1]}:{r[2]}")
    # MTProto proxies: tg://proxy?server=…&port=… (also t.me/proxy?…)
    for line in read_lines(MTProto_FILE):
        m = (urllib.parse.urlparse(line) if "://" in line else None)
        if m and m.scheme in ("tg", "https") and "proxy" in (m.path or ""):
            q = urllib.parse.parse_qs(m.query)
            host, port = (q.get("server") or [""])[0], (q.get("port") or [""])[0]
            if host and port.isdigit():
                protos["mtproto"].add(f"{host}:{port}")
    # plain proxies: proto://ip:port
    for proto, fname in PLAIN_FILES.items():
        for line in read_lines(os.path.join(ROOT, fname)):
            m = line.split("://", 1)
            if len(m) == 2 and m[0].strip().lower() == proto:
                host, _, port = m[1].partition(":")
                port = port.split("/")[0].strip()
                if host and port.isdigit():
                    protos[proto].add(f"{host}:{port}")
    # OpenVPN (VPNBook + VPN Gate + telegram): server:port from the manifest
    try:
        with open(OPENVPN_JSON, encoding="utf-8") as fh:
            ov = json.load(fh)
        for c in ov.get("configs", []):
            if c.get("server") and c.get("port"):
                protos["openvpn"].add(f"{c['server']}:{int(c['port'])}")
    except Exception:
        pass
    return protos


def vpngate_speed_meta():
    """{host:port: speed_mbps} — VPN Gate rows publish their own measured
    bandwidth; that feeds the speed component for those OpenVPN servers."""
    out = {}
    try:
        with open(OPENVPN_JSON, encoding="utf-8") as fh:
            ov = json.load(fh)
        for c in ov.get("configs", []):
            s = c.get("speed_mbps")
            if c.get("server") and c.get("port") and s:
                out[f"{c['server']}:{int(c['port'])}"] = float(s)
    except Exception:
        pass
    return out


# ---------------------------------------------------------------- measurements

async def _tcp_probe(host, port, sem, rounds=PROBE_ROUNDS):
    """rtts (ms, None on failure) for `rounds` successive connects."""
    rtts = []
    async with sem:
        for _ in range(rounds):
            t0 = time.perf_counter()
            try:
                fut = asyncio.open_connection(host, port)
                r, w = await asyncio.wait_for(fut, timeout=PROBE_TIMEOUT)
                w.close()
                try:
                    await w.wait_closed()
                except Exception:
                    pass
                rtts.append((time.perf_counter() - t0) * 1000.0)
            except Exception:
                rtts.append(None)
    return rtts


async def probe_all(pairs):
    sem = asyncio.Semaphore(CONCURRENCY)
    args = []
    for hp in pairs:
        h, _, p = hp.rpartition(":")          # IPv6-safe (port = last segment)
        if not p.isdigit():
            continue
        args.append((hp, h.strip("[]"), int(p)))
    res = await asyncio.gather(*[_tcp_probe(h, p, sem) for _hp, h, p in args])
    return {a[0]: r for a, r in zip(args, res)}


def summarize(rtts):
    """(ping_ms | None, jitter_ms, loss 0..1)."""
    good = [x for x in rtts if x is not None]
    loss = 1.0 - len(good) / len(rtts) if rtts else 1.0
    if not good:
        return None, None, 1.0
    ping = statistics.median(good)
    jit = (statistics.mean([abs(b - a) for a, b in zip(good, good[1:])])
           if len(good) > 1 else 0.0)
    return ping, jit, loss


def _socks5_tunnel(host, port, deadline):
    """Bytes reader after a minimal SOCKS5 CONNECT handshake (no auth)."""
    import socket
    s = socket.create_connection((host, port), timeout=SPEED_TIMEOUT)
    s.settimeout(max(0.1, deadline - time.time()))
    s.sendall(b"\x05\x01\x00")                       # hello: no auth
    if s.recv(2) != b"\x05\x00":
        raise RuntimeError("socks5 handshake")
    th = urllib.parse.urlparse(SPEED_TARGET[0]).hostname
    s.sendall(b"\x05\x01\x00\x03" + bytes([len(th)]) + th.encode()
              + (80).to_bytes(2, "big"))
    if s.recv(10)[:2] != b"\x05\x00":
        raise RuntimeError("socks5 connect")
    req = (f"GET {SPEED_TARGET[0]} HTTP/1.1\r\n"
           f"Host: {th}\r\nUser-Agent: msn-bench\r\nConnection: close\r\n\r\n")
    s.sendall(req.encode())
    return s


def speed_through_proxy(kind, hp):
    """Download SPEED_TARGET through the proxy → Mbps (None on any failure)."""
    host, _, port = hp.rpartition(":")        # IPv6-safe
    port = int(port)
    t0 = time.time()
    deadline = t0 + SPEED_TIMEOUT
    try:
        if kind == "http":
            import http.client
            conn = http.client.HTTPConnection(host, port, timeout=SPEED_TIMEOUT)
            conn.request("GET", SPEED_TARGET[0],
                         headers={"User-Agent": "msn-bench",
                                  "Host": urllib.parse.urlparse(
                                      SPEED_TARGET[0]).netloc})
            rsp = conn.getresponse()
            got = 0
            while time.time() < deadline:
                chunk = rsp.read(65536)
                if not chunk:
                    break
                got += len(chunk)
            conn.close()
        elif kind == "socks5":
            s = _socks5_tunnel(host, port, deadline)
            got = 0
            while time.time() < deadline:
                chunk = s.recv(65536)
                if not chunk:
                    break
                got += len(chunk)
            s.close()
        else:
            return None
        if got < 32768:                      # too little data to be meaningful
            return None
        return round(got * 8 / 1e6 / max(0.4, time.time() - t0), 2)
    except Exception:
        return None


def run_speed_tests(cands):
    """cands: [(kind, hp)] → {hp: mbps}."""
    from concurrent.futures import ThreadPoolExecutor
    out = {}
    with ThreadPoolExecutor(max_workers=SPEED_CONCURRENCY) as ex:
        futs = {ex.submit(speed_through_proxy, k, hp): hp for k, hp in cands}
        for f, hp in futs.items():
            try:
                mb = f.result(timeout=SPEED_TIMEOUT + 10)
            except Exception:
                mb = None
            if mb:
                out[hp] = mb
    return out


# -------------------------------------------------------------------- scoring

W_PING, W_JIT, W_SPD, W_STAB = 0.40, 0.20, 0.15, 0.25


def score_of(ping, jit, loss, speed):
    """0-100 int; unmeasurable components are dropped + weights renormalized."""
    parts, wsum = [], 0.0
    if ping is not None:
        parts.append((W_PING, clamp01(1 - (ping - 30) / 750)))
        wsum += W_PING
    if jit is not None:
        parts.append((W_JIT, clamp01(1 - jit / 120)))
        wsum += W_JIT
    if loss is not None:
        parts.append((W_STAB, clamp01(1 - loss)))
        wsum += W_STAB
    if speed:
        parts.append((W_SPD, clamp01(speed / 50)))
        wsum += W_SPD
    if not parts:
        return None
    return round(100 * sum(w * v for w, v in parts) / wsum)


# ------------------------------------------------------------------------ main

def main():
    t0 = time.time()
    print("=" * 60)
    print("MSN Benchmark Engine started")
    try:
        geoip.geo()
    except Exception as e:
        print(f"[geoip] unavailable: {e}")

    protos = discover()
    pairs = sorted({hp for s in protos.values() for hp in s})
    print(f"[i] {len(pairs)} unique hosts across "
          f"{ {k: len(v) for k, v in protos.items()} }")

    # deterministic daily sample: full coverage rotates day by day
    if len(pairs) > BENCH_MAX_HOSTS:
        rnd = random.Random(int(datetime.now(timezone.utc).strftime("%y%m%d")))
        rnd.shuffle(pairs)
        pairs = pairs[:BENCH_MAX_HOSTS]
        print(f"[i] budget cap → sampling {len(pairs)} hosts today")

    # rank OPENVPN/known-good small sets first: probe order by protocol priority
    results = asyncio.run(probe_all(pairs))

    speed_meta = vpngate_speed_meta()
    # real download through HTTP / SOCKS5 proxies (only survivors, fastest first)
    cands = []
    for kind in ("http", "socks5"):
        for hp in protos.get(kind, ()):
            rtts = results.get(hp)
            if rtts and any(x is not None for x in rtts):
                cands.append((kind, hp))
    cands.sort(key=lambda kh: (min((x for x in results.get(kh[1], [None])
                                   if x is not None), default=9e9)))
    cands = cands[:SPEED_MAX_HOSTS]
    if time.time() - t0 > BENCH_BUDGET_SEC * 0.6:
        cands = []                           # probe phase ate the budget
    print(f"[i] download tests on {len(cands)} alive proxies")
    speeds = run_speed_tests(cands) if cands else {}

    # geoip country per host
    cc = {}
    for hp in pairs:
        host = hp.rsplit(":", 1)[0]
        try:
            ip = geoip.resolve(host)
            cc[hp] = (geoip.country(ip) or "") if ip else ""
        except Exception:
            cc[hp] = ""

    # ---- build quality.json
    hosts, rank = {}, {}
    for hp, rtts in results.items():
        ping, jit, loss = summarize(rtts)
        if ping is None:
            continue                       # dead host — nothing to rank
        spd = speeds.get(hp) or speed_meta.get(hp)
        tr = ("TCP" if hp in protos.get("openvpn", ()) else None)
        sc = score_of(ping, jit, loss, spd)
        if sc is None:
            continue
        hosts[hp] = {"p": round(ping), "pm": round(min(
            x for x in rtts if x is not None)), "j": round(jit or 0, 1),
            "l": round(loss, 2), "s": spd, "c": cc.get(hp, "") or None,
            "sc": sc, "tr": tr}

    for proto, hps in protos.items():
        rl = [hp for hp in sorted(hps, key=lambda x: (
            -(hosts[x]["sc"] if x in hosts else -1),
            hosts[x]["p"] if x in hosts else 10**9))
            if hp in hosts]
        if rl:
            rank[proto] = rl

    doc = {"updated": now_iso(),
           "budget": {"hosts": len(pairs), "tested": len(hosts),
                      "speed_tests": len(speeds),
                      "sec": round(time.time() - t0, 1)},
           "hosts": hosts, "rank": rank}
    with open(QUALITY_FILE, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, separators=(",", ":"))

    top = sorted(hosts.items(), key=lambda kv: -kv[1]["sc"])[:5]
    print(f"[✓] quality.json: {len(hosts)} scored hosts, "
          f"{sum(len(v) for v in rank.values())} ranked entries, "
          f"{len(speeds)} speed tests — {round(time.time() - t0, 1)}s")
    for hp, m in top:
        print(f"    #{m['sc']:>3}  {hp}  {m['p']}ms  j={m['j']}  "
              f"s={m['s'] or '—'}  {m['c'] or '—'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
