"""
影片示範用：一次跑完四種握手，並示範兩種攻擊會被擋下。

    python bench/demo.py
"""

from __future__ import annotations

import os
import socket
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import wire  # noqa: E402
from handshakes import MODES, NEEDS_PINNED, client_handshake  # noqa: E402
from protocol import ProtocolError, ServerIdentity, fingerprint  # noqa: E402
from server_mlkem import QuantumBankServer  # noqa: E402


class Counter:
    def __init__(self, sock):
        self.sock, self.sent, self.recvd = sock, 0, 0

    def sendall(self, data):
        self.sent += len(data)
        self.sock.sendall(data)

    def recv(self, n):
        data = self.sock.recv(n)
        self.recvd += len(data)
        return data

    def __getattr__(self, name):
        return getattr(self.sock, name)


def pinned(mode, ident):
    if mode not in NEEDS_PINNED:
        return None
    return ident.pk if NEEDS_PINNED[mode] == "sig" else ident.kem_pk


def start(ident):
    srv = QuantumBankServer(("127.0.0.1", 0), ident)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def main():
    import logging
    logging.disable(logging.WARNING)
    tmp = tempfile.mkdtemp()
    ident = ServerIdentity.load_or_create(os.path.join(tmp, "id.key"))
    srv = start(ident)
    port = srv.server_address[1]
    print(f"銀行伺服器啟動於 127.0.0.1:{port}")
    print(f"  ML-DSA 公鑰指紋 {fingerprint(ident.pk)}")
    print(f"  ML-KEM 公鑰指紋 {fingerprint(ident.kem_pk)}\n")

    print(f"{'模式':14s}{'握手位元組':>10s}{'握手時間':>12s}   登入結果")
    for mode in MODES:
        s = Counter(socket.create_connection(("127.0.0.1", port)))
        t = time.perf_counter()
        ch, _ = client_handshake(s, mode, pinned(mode, ident))
        ch.verify_server_finished()
        ms = (time.perf_counter() - t) * 1000
        hs = s.sent + s.recvd
        ch.send(wire.login("1001", "1234"))
        resp = ch.recv()
        print(f"{mode:14s}{hs:>8d} B{ms:>10.2f} ms   {resp['message']}，餘額 {resp.get('balance')}")
        s.close()

    print("\n攻擊 1：冒充者拿到真伺服器的公鑰（公開資訊），但沒有私鑰")
    fake = ServerIdentity.generate()
    fake_srv = start(fake)
    for mode in ("sig-pdk", "kemtls-pdk"):
        s = socket.create_connection(("127.0.0.1", fake_srv.server_address[1]))
        try:
            client_handshake(s, mode, pinned(mode, ident))
            print(f"  {mode:11s} ✗ 竟然成功")
        except ProtocolError as e:
            print(f"  {mode:11s} ✓ 拒絕：{e}")
        s.close()

    print("\n攻擊 2：中間人竄改伺服器回應中的 1 個位元")
    for mode in MODES:
        a, b = socket.socketpair()
        real = socket.create_connection(("127.0.0.1", port))

        def relay(src, dst, flip):
            from protocol import recv_frame, send_frame
            try:
                n = 0
                while True:
                    f = recv_frame(src)
                    if flip and n == 0:
                        f = bytes([f[0] ^ 1]) + f[1:]
                    n += 1
                    send_frame(dst, f)
            except Exception:  # noqa: BLE001
                for x in (src, dst):
                    try:
                        x.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass

        threading.Thread(target=relay, args=(b, real, False), daemon=True).start()
        threading.Thread(target=relay, args=(real, b, True), daemon=True).start()
        try:
            ch, _ = client_handshake(a, mode, pinned(mode, ident))
            ch.send(wire.login("1001", "1234"))
            ch.recv()
            print(f"  {mode:11s} ✗ 竟然成功")
        except (ProtocolError, ConnectionError, OSError) as e:
            print(f"  {mode:11s} ✓ 拒絕：{e}")
        a.close()
    srv.shutdown()
    fake_srv.shutdown()


if __name__ == "__main__":
    main()
