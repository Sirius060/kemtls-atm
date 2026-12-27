"""
效能實驗：比較四種握手模式（sig / sig-pdk / kemtls / kemtls-pdk）。

    python bench/run_bench.py            # 完整實驗（約數分鐘）
    python bench/run_bench.py --quick    # 快速檢查用（次數少）

輸出（results/）：
  primitives.csv  單一密碼運算耗時（µs，中位數 / p95）
  handshake.csv   每種模式的握手位元組數（含 4 B 長度前綴）與兩端 CPU 時間
  network.csv     模擬網路下「連線開始 → 收到第一筆交易回應」的時間（ms）
  env.txt         執行環境（Python、cryptography、OpenSSL、CPU）
"""

from __future__ import annotations

import argparse
import csv
import os
import platform
import socket
import statistics as st
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey  # noqa: E402

from handshakes import MODES, NEEDS_PINNED, client_handshake, server_handshake  # noqa: E402
from link_emulator import LinkEmulator  # noqa: E402
from protocol import ServerIdentity  # noqa: E402

OUT = os.path.join(ROOT, "results")


def pinned_for(mode, ident):
    if mode not in NEEDS_PINNED:
        return None
    return ident.pk if NEEDS_PINNED[mode] == "sig" else ident.kem_pk


def summarize(xs):
    xs = sorted(xs)
    return st.median(xs), xs[int(0.95 * (len(xs) - 1))]


# ---------------------------------------------------------------- 1. primitives
def bench_primitives(n):
    msg = os.urandom(48)
    dk = MLKEM768PrivateKey.generate()
    ek = dk.public_key()
    _, ct = ek.encapsulate()
    sk = MLDSA65PrivateKey.generate()
    vk = sk.public_key()
    sig = sk.sign(msg)
    ops = {
        "ML-KEM-768 keygen": MLKEM768PrivateKey.generate,
        "ML-KEM-768 encaps": ek.encapsulate,
        "ML-KEM-768 decaps": lambda: dk.decapsulate(ct),
        "ML-DSA-65 sign": lambda: sk.sign(msg),
        "ML-DSA-65 verify": lambda: vk.verify(sig, msg),
    }
    rows = []
    for name, fn in ops.items():
        for _ in range(50):
            fn()
        ts = []
        for _ in range(n):
            t = time.perf_counter_ns()
            fn()
            ts.append((time.perf_counter_ns() - t) / 1e3)
        med, p95 = summarize(ts)
        rows.append({"operation": name, "n": n, "median_us": round(med, 2), "p95_us": round(p95, 2)})
        print(f"  {name:20s} median {med:8.1f} µs  p95 {p95:8.1f} µs")
    return rows


# ---------------------------------------------------------------- 2. handshake bytes + CPU
class Counter:
    """包住 socket，統計送出的位元組數（含框架長度前綴）與等待 recv 的時間。"""

    def __init__(self, sock):
        self.sock, self.sent, self.blocked_ns = sock, 0, 0

    def sendall(self, data):
        self.sent += len(data)
        self.sock.sendall(data)

    def recv(self, n):
        t = time.perf_counter_ns()
        try:
            return self.sock.recv(n)
        finally:
            self.blocked_ns += time.perf_counter_ns() - t

    def __getattr__(self, name):
        return getattr(self.sock, name)


# Windows 的執行緒 CPU 計時器約 15.6 ms 才更新一次，量不到 < 1 ms 的握手，
# 所以改量「實際經過時間 − 等待 recv 的時間」（active）。其他系統用執行緒 CPU 時間（cpu）。
TIMER = "active" if sys.platform == "win32" else "cpu"


def busy_ns(counter):
    """目前執行緒的計算時間讀數（ns）；兩次讀數相減即為中間的計算時間。"""
    if TIMER == "cpu":
        return time.thread_time_ns()
    return time.perf_counter_ns() - counter.blocked_ns


def one_handshake(mode, ident):
    a, b = socket.socketpair()
    ca, cb = Counter(a), Counter(b)
    res = {}

    def server():
        t = busy_ns(cb)
        ch = server_handshake(cb, ident)
        res["server_cpu"] = (busy_ns(cb) - t) / 1e3
        ch.send({"ok": ch.recv()})

    th = threading.Thread(target=server)
    th.start()
    t_wall = time.perf_counter_ns()
    t = busy_ns(ca)
    ch, _ = client_handshake(ca, mode, pinned_for(mode, ident))
    client_cpu = busy_ns(ca) - t
    ch.send({"x": 1})
    # kemtls：讀取並驗證 ServerFinished 的成本算進客戶端握手
    t = busy_ns(ca)
    ch.verify_server_finished()
    client_cpu += busy_ns(ca) - t
    ch.recv()
    wall = (time.perf_counter_ns() - t_wall) / 1e3
    th.join()
    a.close()
    b.close()
    return res["server_cpu"], client_cpu / 1e3, wall, ca.sent, cb.sent


def handshake_bytes(mode, ident):
    """只計握手本身的位元組（不含之後的交易封包）。"""
    a, b = socket.socketpair()
    ca, cb = Counter(a), Counter(b)
    th = threading.Thread(target=lambda: server_handshake(cb, ident))
    th.start()
    ch, _ = client_handshake(ca, mode, pinned_for(mode, ident))
    th.join()
    if mode == "kemtls":
        ch.verify_server_finished()
    out = (ca.sent, cb.sent)
    a.close()
    b.close()
    return out


def bench_handshakes(n, ident):
    """四種模式「輪流」量測（每一輪隨機排序），讓機器效能漂移平均分攤到每個模式。"""
    import random
    rng = random.Random(0)
    data = {m: ([], [], []) for m in MODES}
    for _ in range(20):
        for m in MODES:
            one_handshake(m, ident)
    for _ in range(n):
        order = list(MODES)
        rng.shuffle(order)
        for m in order:
            s, c, w, *_ = one_handshake(m, ident)
            for lst, v in zip(data[m], (s, c, w)):
                lst.append(v)
    rows = []
    for mode in MODES:
        c2s, s2c = handshake_bytes(mode, ident)
        (sm, sp), (cm, cp), (wm, wp) = (summarize(x) for x in data[mode])
        rows.append({
            "mode": mode, "n": n,
            "bytes_client_to_server": c2s, "bytes_server_to_client": s2c, "bytes_total": c2s + s2c,
            "server_cpu_median_us": round(sm, 1), "server_cpu_p95_us": round(sp, 1),
            "client_cpu_median_us": round(cm, 1), "client_cpu_p95_us": round(cp, 1),
            "local_roundtrip_median_us": round(wm, 1), "local_roundtrip_p95_us": round(wp, 1),
        })
        print(f"  {mode:11s} {c2s + s2c:5d} B  server {sm:6.1f} µs  client {cm:6.1f} µs")
    return rows


# ---------------------------------------------------------------- 3. emulated network
def echo_server(ident):
    lst = socket.create_server(("127.0.0.1", 0))

    def serve(conn):
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            ch = server_handshake(conn, ident)
            ch.send({"ok": ch.recv()})
            conn.recv(1)
        except Exception:  # noqa: BLE001
            pass
        finally:
            conn.close()

    def loop():
        while True:
            try:
                conn, _ = lst.accept()
            except OSError:
                return
            threading.Thread(target=serve, args=(conn,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return lst


def bench_network(n, ident, rtts, bandwidths):
    srv = echo_server(ident)
    rows = []
    for bw in bandwidths:
        for rtt in rtts:
            link = LinkEmulator(srv.getsockname(), rtt, bw)
            for mode in MODES:
                ts = []
                for i in range(n + 2):
                    t = time.perf_counter()
                    s = socket.create_connection(("127.0.0.1", link.port))
                    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    ch, _ = client_handshake(s, mode, pinned_for(mode, ident))
                    ch.send({"x": 1})
                    ch.recv()
                    if i >= 2:  # 前兩次當暖身
                        ts.append((time.perf_counter() - t) * 1e3)
                    s.close()
                med, p95 = summarize(ts)
                rows.append({"mode": mode, "rtt_ms": rtt, "bandwidth_mbps": bw, "n": n,
                             "ttfr_median_ms": round(med, 2), "ttfr_p95_ms": round(p95, 2)})
                print(f"  {bw:6g} Mbps  RTT {rtt:4g} ms  {mode:11s} {med:7.1f} ms")
            link.close()
    srv.close()
    return rows


def write_csv(name, rows):
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, name), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--only", choices=["primitives", "handshake", "network"],
                    help="只重跑其中一項（其他 CSV 保留不動）")
    ap.add_argument("--timer", choices=["cpu", "active"], default=TIMER,
                    help="握手計算時間的量法（Windows 預設 active，其他系統預設 cpu）")
    args = ap.parse_args()
    globals()["TIMER"] = args.timer
    n_prim, n_hs, n_net = (200, 50, 3) if args.quick else (2000, 1000, 20)
    rtts, bws = ([20, 100], [1, 100]) if args.quick else ([10, 50, 100, 200], [1, 10, 100])

    import cryptography
    from cryptography.hazmat.backends.openssl.backend import backend
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, "env.txt"), "w", encoding="utf-8") as f:
        f.write(f"python {platform.python_version()}\ncryptography {cryptography.__version__}\n"
                f"backend {backend.openssl_version_text()}\nplatform {platform.platform()}\n"
                f"cpu {platform.processor() or platform.machine()}\ncpu_count {os.cpu_count()}\n"
                f"quick {args.quick}\nhandshake_timer {TIMER}\n")

    ident = ServerIdentity.generate()
    if args.only in (None, "primitives"):
        print("[1/3] 密碼運算")
        write_csv("primitives.csv", bench_primitives(n_prim))
    if args.only in (None, "handshake"):
        print("[2/3] 握手位元組與 CPU 時間")
        write_csv("handshake.csv", bench_handshakes(n_hs, ident))
    if args.only in (None, "network"):
        print("[3/3] 模擬網路")
        write_csv("network.csv", bench_network(n_net, ident, rtts, bws))
    print("完成，結果在 results/")


if __name__ == "__main__":
    main()
