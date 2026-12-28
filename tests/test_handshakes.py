"""四種握手模式的功能與攻擊測試。

這些是「功能測試通過」，不是安全性證明：它們只檢查本實作在列出的攻擊情境下會拒絕連線。
"""
import os
import socket
import struct
import tempfile
import threading
import unittest

import wire
from atm_client import ATMSession
from handshakes import HELLO_LEN, MODES, NEEDS_PINNED, client_handshake, server_handshake
from protocol import (
    CT_LEN,
    EK_LEN,
    MAC_LEN,
    SIG_LEN,
    SIG_PK_LEN,
    ProtocolError,
    ServerIdentity,
    finished_mac,
    hkdf,
    kem_decaps,
    kem_encaps,
    recv_frame,
    send_frame,
    transcript_hash,
)
from server_mlkem import QuantumBankServer

FAIL = (ProtocolError, ConnectionError, OSError)
IDENTITY = ServerIdentity.generate()


def pinned_for(mode, ident=IDENTITY):
    if mode not in NEEDS_PINNED:
        return None
    return ident.pk if NEEDS_PINNED[mode] == "sig" else ident.kem_pk


def run_server(sock, fn):
    """在背景執行伺服器端；回傳 (thread, 結果 dict)。"""
    out = {}

    def target():
        try:
            out["value"] = fn(sock)
        except Exception as e:  # noqa: BLE001
            out["error"] = e
        finally:
            sock.close()

    t = threading.Thread(target=target, daemon=True)
    t.start()
    return t, out


def echo_server(identity):
    def fn(sock):
        ch = server_handshake(sock, identity)
        ch.send({"echo": ch.recv()})
        return True
    return fn


class Relay:
    """中間人：轉送兩端的封包，可指定翻轉某個方向第 n 個封包的一個位元，或記錄封包。"""

    def __init__(self, a, b, flip=None, bit=0):
        self.frames = []  # (方向, 內容)
        self.flip, self.bit = flip, bit  # flip = (方向, 該方向的第幾個封包，從 0 起算)
        self.flipped_len = None  # 實際被翻轉的封包長度，供測試確認改到的是哪一則訊息
        self.lock = threading.Lock()
        for src, dst, name in ((a, b, "c2s"), (b, a, "s2c")):
            threading.Thread(target=self._pump, args=(src, dst, name), daemon=True).start()

    def _pump(self, src, dst, name):
        nth = 0
        try:
            while True:
                frame = recv_frame(src)
                with self.lock:
                    self.frames.append((name, frame))
                if (name, nth) == self.flip:
                    self.flipped_len = len(frame)
                    pos = self.bit % len(frame)
                    frame = frame[:pos] + bytes([frame[pos] ^ 1]) + frame[pos + 1:]
                nth += 1
                send_frame(dst, frame)
        except (OSError, ConnectionError, ProtocolError):
            for s in (src, dst):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                s.close()


def client_exchange(sock, mode, pinned):
    ch, pk = client_handshake(sock, mode, pinned)
    ch.send({"hi": 1})
    return ch, pk, ch.recv()


class ModeTest(unittest.TestCase):
    def test_each_mode_completes_and_agrees_on_keys(self):
        for mode in MODES:
            with self.subTest(mode=mode):
                c, s = socket.socketpair()
                t, out = run_server(s, echo_server(IDENTITY))
                ch, pk, resp = client_exchange(c, mode, pinned_for(mode))
                self.assertEqual(resp, {"echo": {"hi": 1}})
                self.assertEqual(pk, IDENTITY.pk if mode.startswith("sig") else IDENTITY.kem_pk)
                t.join(5)
                self.assertTrue(out.get("value"), out)
                c.close()

    def test_kemtls_server_is_explicitly_authenticated_only_after_server_finished(self):
        c, s = socket.socketpair()
        t, _ = run_server(s, echo_server(IDENTITY))
        ch, _ = client_handshake(c, "kemtls")
        self.assertFalse(ch.server_authenticated)  # 隱式認證：已可送資料，但尚未確認伺服器
        ch.send({"hi": 1})
        ch.recv()
        self.assertTrue(ch.server_authenticated)
        t.join(5)
        c.close()

    def test_pdk_modes_require_a_pinned_key(self):
        for mode in NEEDS_PINNED:
            a, b = socket.socketpair()
            with self.subTest(mode=mode), self.assertRaises(ProtocolError):
                client_handshake(a, mode, None)
            a.close()
            b.close()

    def test_bank_flow_in_every_mode(self):
        tmp = tempfile.mkdtemp()
        srv = QuantumBankServer(("127.0.0.1", 0), ServerIdentity.load_or_create(os.path.join(tmp, "id.key")))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            for mode in MODES:
                with self.subTest(mode=mode):
                    s = ATMSession(mode)
                    s.connect("127.0.0.1", srv.server_address[1], pinned_for(mode, srv.identity))
                    self.assertTrue(s.request(wire.login("1001", "1234"))["success"])
                    self.assertTrue(s.request(wire.balance())["success"])
                    s.close()
        finally:
            srv.shutdown()
            srv.server_close()


class ImpersonationTest(unittest.TestCase):
    """攻擊者知道真伺服器的公鑰（公開資訊），但沒有對應私鑰。"""

    def setUp(self):
        attacker = ServerIdentity.generate()
        # 攻擊者送出真伺服器的公鑰，但手上只有自己的私鑰
        self.impostor = type("Impostor", (ServerIdentity,), {
            "pk": property(lambda _s: IDENTITY.pk),
            "kem_pk": property(lambda _s: IDENTITY.kem_pk),
        })(attacker.sig_sk, attacker.kem_sk)

    def test_impostor_with_real_public_key_is_rejected(self):
        for mode in ("sig", "sig-pdk", "kemtls-pdk"):
            with self.subTest(mode=mode):
                c, s = socket.socketpair()
                run_server(s, echo_server(self.impostor))
                with self.assertRaises(FAIL):
                    client_exchange(c, mode, pinned_for(mode))
                c.close()

    def test_kemtls_impostor_fails_server_finished_and_cannot_read_data(self):
        """KEMTLS 隱式認證：客戶端可能先送出資料，但冒充者解不開；之後 ServerFinished 會失敗。"""
        c, s = socket.socketpair()

        def impostor(sock):
            hello = recv_frame(sock)
            ss_e, ct_e = kem_encaps(hello[34:34 + EK_LEN])
            send_frame(sock, ct_e + IDENTITY.kem_pk)
            ct_s, cf = (lambda f: (f[:CT_LEN], f[CT_LEN:]))(recv_frame(sock))
            data = recv_frame(sock)  # 客戶端送來的第一則加密資料
            ss_s_guess = kem_decaps(self.impostor.kem_sk, ct_s)  # 用錯的私鑰：得到隱式拒絕的隨機值
            th2 = transcript_hash(hello, ct_e, IDENTITY.kem_pk, ct_s)
            okm = hkdf(ss_e + ss_s_guess, th2, b"kemtls-atm v3 kemtls", 2 * MAC_LEN + 64)
            send_frame(sock, finished_mac(okm[MAC_LEN:2 * MAC_LEN], transcript_hash(th2, cf)))
            return okm, data

        t, out = run_server(s, impostor)
        with self.assertRaises(ProtocolError):
            client_exchange(c, "kemtls", None)
        t.join(5)
        okm, data = out["value"]
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        import hashlib
        import hmac as _hmac
        key = _hmac.new(okm[2 * MAC_LEN:2 * MAC_LEN + 32], b"\x01msg", hashlib.sha256).digest()
        with self.assertRaises(Exception):
            AESGCM(key).decrypt(b"\x00" * 12, data, b"qatm3" + struct.pack(">Q", 0))
        c.close()


# 每種模式的全部握手訊息：(方向, 該方向的第幾個封包, 長度)，共 10 則。
# kemtls 的 ServerFinished 與 ATM 的第一則資料會同時在路上，到達順序不固定，所以用「方向＋順序」指定。
HANDSHAKE_FRAMES = {
    "sig": [("c2s", 0, HELLO_LEN), ("s2c", 0, CT_LEN + SIG_PK_LEN + SIG_LEN)],
    "sig-pdk": [("c2s", 0, HELLO_LEN), ("s2c", 0, CT_LEN + SIG_LEN)],
    "kemtls": [("c2s", 0, HELLO_LEN), ("s2c", 0, CT_LEN + EK_LEN),
               ("c2s", 1, CT_LEN + MAC_LEN), ("s2c", 1, MAC_LEN)],
    "kemtls-pdk": [("c2s", 0, HELLO_LEN + CT_LEN), ("s2c", 0, CT_LEN + MAC_LEN)],
}


class TamperTest(unittest.TestCase):
    def test_flipping_a_bit_in_every_handshake_frame_breaks_the_session(self):
        """10 則握手訊息，每則挑 5 個位置，各翻轉 1 個位元，共 50 個子案例。"""
        for mode, frames in HANDSHAKE_FRAMES.items():
            for direction, nth, length in frames:
                for pos in (0, 1, 37, 1500, 4000):
                    with self.subTest(mode=mode, direction=direction, nth=nth, pos=pos):
                        c, r1 = socket.socketpair()
                        r2, s = socket.socketpair()
                        run_server(s, echo_server(IDENTITY))
                        relay = Relay(r1, r2, flip=(direction, nth), bit=pos)
                        with self.assertRaises(FAIL):
                            client_exchange(c, mode, pinned_for(mode))
                        c.close()
                        self.assertEqual(relay.flipped_len, length, "沒有改到預期的握手訊息")

    def test_replayed_client_flights_are_rejected_by_a_fresh_server(self):
        for mode in MODES:
            with self.subTest(mode=mode):
                c, r1 = socket.socketpair()
                r2, s = socket.socketpair()
                run_server(s, echo_server(IDENTITY))
                relay = Relay(r1, r2)
                client_exchange(c, mode, pinned_for(mode))
                c.close()
                recorded = [f for d, f in relay.frames if d == "c2s"]

                a, b = socket.socketpair()
                t, out = run_server(b, echo_server(IDENTITY))
                try:
                    for f in recorded:
                        send_frame(a, f)
                        if f is recorded[0]:
                            recv_frame(a)  # 伺服器的新回應（攻擊者不需要理會）
                except FAIL:
                    pass
                t.join(5)
                self.assertIn("error", out, "重放的連線不應被伺服器接受")
                self.assertIsInstance(out["error"], FAIL)
                a.close()


if __name__ == "__main__":
    unittest.main()
