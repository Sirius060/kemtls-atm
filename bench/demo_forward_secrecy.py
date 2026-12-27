"""
示範：伺服器長期 KEM 私鑰「日後」外洩時，主動攻擊者能不能解開先前錄下的登入訊息（含 PIN）。

    python bench/demo_forward_secrecy.py

情境：攻擊者攔截 ATM 的連線並冒充伺服器。它用自己產生的 ss_e 回應，並附上真伺服器的 KEM 公鑰（公開資訊）。
當下它算不出 ss_S，讀不到內容；但若錄下封包，日後又取得長期私鑰，就能補算 ss_S。
  * kemtls     ：ATM 在收到 ServerFinished 前就送出登入訊息 → 訊息會被解開。
  * kemtls 先驗：先呼叫 verify_server_finished()（多等 1 個 RTT）再送 → 攻擊者拿不到登入訊息。
  * kemtls-pdk ：ATM 先驗證 ServerFinished 才送資料 → 攻擊者拿不到登入訊息。
被動竊聽者不受此影響：它不知道 ss_e，就算有長期私鑰也解不開。
"""

from __future__ import annotations

import hashlib
import hmac
import os
import socket
import struct
import sys
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

import wire  # noqa: E402
from handshakes import client_handshake  # noqa: E402
from protocol import (  # noqa: E402
    CT_LEN,
    EK_LEN,
    MAC_LEN,
    NONCE_LEN,
    ProtocolError,
    ServerIdentity,
    hkdf,
    kem_decaps,
    kem_encaps,
    recv_frame,
    send_frame,
    transcript_hash,
)


def active_attacker(sock, server_pk, mode, rec):
    """冒充伺服器並錄下 ATM 送來的封包。"""
    try:
        hello = recv_frame(sock)
        ek = hello[2 + NONCE_LEN:2 + NONCE_LEN + EK_LEN]
        rec["hello"], (rec["ss_e"], rec["ct_e"]) = hello, kem_encaps(ek)
        if mode == "kemtls":
            send_frame(sock, rec["ct_e"] + server_pk)
            rec["ct_S"] = recv_frame(sock)[:CT_LEN]
            if rec["fake_sf"]:
                send_frame(sock, os.urandom(MAC_LEN))  # 算不出正確的 SF，只能亂猜
        else:
            send_frame(sock, rec["ct_e"] + os.urandom(MAC_LEN))
        rec["data"] = recv_frame(sock)
    except (ConnectionError, OSError):
        pass
    finally:
        sock.close()


def run(mode, wait_for_sf, identity):
    a, b = socket.socketpair()
    a.settimeout(5)
    rec = {"fake_sf": wait_for_sf}
    t = threading.Thread(target=active_attacker, args=(b, identity.kem_pk, mode, rec))
    t.start()
    try:
        ch, _ = client_handshake(a, mode, identity.kem_pk if mode == "kemtls-pdk" else None)
        if wait_for_sf:
            ch.verify_server_finished()
        ch.send(wire.login("1001", "1234"))
        ch.recv()
    except (ProtocolError, ConnectionError, OSError) as e:
        rec["client_error"] = str(e)
    t.join(5)
    a.close()
    return rec


def decrypt_later(rec, leaked_identity):
    """長期私鑰外洩之後，用錄下的封包補算金鑰並解密第一則訊息。"""
    ss_s = kem_decaps(leaked_identity.kem_sk, rec["ct_S"])
    th2 = transcript_hash(rec["hello"], rec["ct_e"], leaked_identity.kem_pk, rec["ct_S"])
    okm = hkdf(rec["ss_e"] + ss_s, th2, b"kemtls-atm v3 kemtls", 2 * MAC_LEN + 64)
    key = hmac.new(okm[2 * MAC_LEN:2 * MAC_LEN + 32], b"\x01msg", hashlib.sha256).digest()
    return AESGCM(key).decrypt(b"\x00" * 12, rec["data"], b"qatm3" + struct.pack(">Q", 0)).decode()


def main():
    identity = ServerIdentity.generate()
    for title, mode, wait in (("kemtls（直接送出登入訊息）", "kemtls", False),
                              ("kemtls（先等 ServerFinished）", "kemtls", True),
                              ("kemtls-pdk", "kemtls-pdk", False)):
        rec = run(mode, wait, identity)
        print(title)
        print("  ATM 的反應：", rec.get("client_error"))
        if "data" in rec:
            print("  私鑰外洩後，攻擊者解出：", decrypt_later(rec, identity))
        else:
            print("  攻擊者沒有錄到登入訊息，私鑰外洩後也無從解密")


if __name__ == "__main__":
    main()
