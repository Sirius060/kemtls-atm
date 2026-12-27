"""
使用者空間的網路鏈路模擬器（跨平台，不需要 root / tc netem）。

TCP 轉送代理：每個方向各自模擬「單向延遲 delay_ms」與「頻寬 bandwidth_mbps」。
資料切成 MSS（1460 B）大小，依序排入鏈路：
    出發時間 = max(現在, 鏈路空閒時間) + 大小 × 8 / 頻寬
    抵達時間 = 出發時間 + 單向延遲
限制：不模擬封包遺失與 TCP 壅塞控制（握手最大 7.6 KB，小於常見的 initcwnd 10 × MSS ≈ 14.6 KB，
所以壅塞視窗本來就不會讓握手多等一個 RTT）。要模擬遺失請在 Linux 上改用 tc netem（Paquin et al. 2020 的作法）。
"""

from __future__ import annotations

import heapq
import socket
import sys
import threading
import time

MSS = 1460

if sys.platform == "win32":  # 把系統計時器精度提高到 1 ms，讓延遲模擬更準
    import ctypes
    ctypes.windll.winmm.timeBeginPeriod(1)


class _Direction:
    def __init__(self, src: socket.socket, dst: socket.socket, delay_s: float, bw_bps: float):
        self.src, self.dst, self.delay, self.bw = src, dst, delay_s, bw_bps
        self.link_free = 0.0
        self.queue: list[tuple[float, int, bytes]] = []
        self.cv = threading.Condition()
        self.seq = 0
        self.closed = False
        threading.Thread(target=self._reader, daemon=True).start()
        threading.Thread(target=self._writer, daemon=True).start()

    def _reader(self):
        try:
            while True:
                data = self.src.recv(65536)
                if not data:
                    break
                now = time.perf_counter()
                for i in range(0, len(data), MSS):
                    seg = data[i:i + MSS]
                    depart = max(now, self.link_free) + len(seg) * 8 / self.bw
                    self.link_free = depart
                    with self.cv:
                        heapq.heappush(self.queue, (depart + self.delay, self.seq, seg))
                        self.seq += 1
                        self.cv.notify()
        except OSError:
            pass
        with self.cv:
            self.closed = True
            self.cv.notify()

    def _writer(self):
        try:
            while True:
                with self.cv:
                    while not self.queue and not self.closed:
                        self.cv.wait()
                    if not self.queue:
                        break
                    due, _, seg = heapq.heappop(self.queue)
                # 抵達時間單調遞增，取出的一定是最早的一段。用 time.sleep 而非 Condition.wait(timeout)：
                # 後者在 Windows 的精度只有約 15.6 ms。
                wait = due - time.perf_counter()
                if wait > 0:
                    time.sleep(wait)
                self.dst.sendall(seg)
            self.dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


class LinkEmulator:
    """在 127.0.0.1 上開一個埠，把連線轉送到 target，並套用延遲與頻寬限制。"""

    def __init__(self, target: tuple[str, int], rtt_ms: float, bandwidth_mbps: float):
        self.target = target
        self.delay = rtt_ms / 2000.0
        self.bw = bandwidth_mbps * 1e6
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                client, _ = self.listener.accept()
            except OSError:
                return
            server = socket.create_connection(self.target)
            for s in (client, server):
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            _Direction(client, server, self.delay, self.bw)
            _Direction(server, client, self.delay, self.bw)

    def close(self):
        self.listener.close()
