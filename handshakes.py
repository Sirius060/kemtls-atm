"""
四種握手模式（客戶端自選，伺服器依 HELLO 的 mode 位元組分派）。

符號：ek_e/dk_e = 客戶端臨時 ML-KEM 金鑰對；pk_S = 伺服器長期公鑰；th = transcript_hash(...)；
      F = HMAC-SHA384 Finished；HELLO = version ‖ mode ‖ nonce(32) ‖ ek_e。

A  sig        （對照組，同 TLS 1.3 的 signed-KEM 認證）
    C → S  HELLO
    S → C  ct_e ‖ pk_sig ‖ Sig(sk_sig, th)          th = H(HELLO, ct_e, pk_sig)
    keys = HKDF(ss_e, salt=th)

A' sig-pdk    （對照組：客戶端已持有 pk_sig，伺服器不必傳公鑰）
    S → C  ct_e ‖ Sig(sk_sig, th)

B  kemtls     （Schwabe–Stebila–Wiggers, CCS 2020：以 KEM 取代握手簽章）
    C → S  HELLO
    S → C  ct_e ‖ pk_kem
    C → S  ct_S ‖ CF ，接著可立即送出第一則資料    (ss_S, ct_S) = Encaps(pk_kem)
    S → C  SF                                       th2 = H(HELLO, ct_e, pk_kem, ct_S)
    keys, fk_c, fk_s = HKDF(ss_e ‖ ss_S, salt=th2)；CF = F(fk_c, th2)；SF = F(fk_s, H(th2, CF))

C  kemtls-pdk （Schwabe–Stebila–Wiggers, ESORICS 2021：客戶端預先持有 pk_kem）
    C → S  HELLO ‖ ct_S                              (ss_S, ct_S) = Encaps(pk_kem)
    S → C  ct_e ‖ SF                                 th = H(HELLO ‖ ct_S, ct_e, pk_kem)
    keys, fk_s = HKDF(ss_S ‖ ss_e, salt=th)；SF = F(fk_s, th)

所有模式只認證伺服器；ATM 使用者靠帳號＋PIN 登入。與原論文的差異見 README「與論文的差異」。
"""

from __future__ import annotations

import hmac
import os
import socket

from protocol import (
    CT_LEN,
    EK_LEN,
    MAC_LEN,
    NONCE_LEN,
    PROTOCOL_VERSION,
    SIG_LEN,
    SIG_PK_LEN,
    ProtocolError,
    SecureChannel,
    ServerIdentity,
    finished_mac,
    hkdf,
    kem_decaps,
    kem_encaps,
    kem_keygen,
    recv_frame,
    send_frame,
    sig_verify,
    transcript_hash,
)

MODES = {"sig": 1, "sig-pdk": 2, "kemtls": 3, "kemtls-pdk": 4}
MODE_NAMES = {v: k for k, v in MODES.items()}
DEFAULT_MODE = "sig"
# 需要客戶端事先持有伺服器公鑰的模式 → 需要哪一種公鑰
NEEDS_PINNED = {"sig-pdk": "sig", "kemtls-pdk": "kem"}
# 每個模式用來認證伺服器的公鑰種類（客戶端據此釘選）
AUTH_KEY = {"sig": "sig", "sig-pdk": "sig", "kemtls": "kem", "kemtls-pdk": "kem"}

SIG_CONTEXT = b"kemtls-atm-v3 handshake signature"
HELLO_LEN = 2 + NONCE_LEN + EK_LEN


def _hello(mode: str, ek: bytes) -> bytes:
    return bytes([PROTOCOL_VERSION, MODES[mode]]) + os.urandom(NONCE_LEN) + ek


def _split(data: bytes, *lens: int) -> list[bytes]:
    if len(data) != sum(lens):
        raise ProtocolError("握手訊息長度錯誤")
    out, i = [], 0
    for n in lens:
        out.append(data[i:i + n])
        i += n
    return out


def _channel_keys(ikm: bytes, th: bytes, label: bytes, n_finished: int) -> list[bytes]:
    """回傳 [finished 金鑰 × n_finished, c2s 鏈金鑰, s2c 鏈金鑰]。"""
    okm = hkdf(ikm, th, b"kemtls-atm v3 " + label, MAC_LEN * n_finished + 64)
    keys = [okm[i * MAC_LEN:(i + 1) * MAC_LEN] for i in range(n_finished)]
    base = MAC_LEN * n_finished
    return keys + [okm[base:base + 32], okm[base + 32:base + 64]]


# ---------------------------------------------------------------- client
def client_handshake(sock: socket.socket, mode: str = DEFAULT_MODE,
                     pinned_pk: bytes | None = None) -> tuple[SecureChannel, bytes]:
    """回傳 (通道, 用來認證伺服器的公鑰)。

    pinned_pk：事先持有的伺服器公鑰（sig-pdk / kemtls-pdk 必填；其他模式若有提供，
    收到的公鑰不符就中斷）。呼叫端仍須自行決定是否信任回傳的公鑰（TOFU 釘選）。
    """
    if mode not in MODES:
        raise ValueError(f"未知的握手模式：{mode}")
    if mode in NEEDS_PINNED and pinned_pk is None:
        raise ProtocolError(f"{mode} 模式需要事先持有伺服器公鑰")
    ek, dk = kem_keygen()

    if mode == "kemtls-pdk":
        ss_s, ct_s = kem_encaps(pinned_pk)
        hello = _hello(mode, ek) + ct_s
        send_frame(sock, hello)
        ct_e, sf = _split(recv_frame(sock), CT_LEN, MAC_LEN)
        th = transcript_hash(hello, ct_e, pinned_pk)
        fk_s, c2s, s2c = _channel_keys(ss_s + kem_decaps(dk, ct_e), th, b"pdk", 1)
        if not hmac.compare_digest(sf, finished_mac(fk_s, th)):
            raise ProtocolError("ServerFinished 驗證失敗（伺服器身分無法確認）")
        return SecureChannel(sock, c2s, s2c), pinned_pk

    hello = _hello(mode, ek)
    send_frame(sock, hello)
    reply = recv_frame(sock)

    if mode in ("sig", "sig-pdk"):
        if mode == "sig":
            ct_e, server_pk, sig = _split(reply, CT_LEN, SIG_PK_LEN, SIG_LEN)
        else:
            (ct_e, sig), server_pk = _split(reply, CT_LEN, SIG_LEN), pinned_pk
        if pinned_pk is not None and server_pk != pinned_pk:
            raise ProtocolError("伺服器公鑰與事先持有的不符")
        th = transcript_hash(hello, ct_e, server_pk)
        if not sig_verify(server_pk, sig, th, SIG_CONTEXT):
            raise ProtocolError("伺服器握手簽章驗證失敗")
        c2s, s2c = _channel_keys(kem_decaps(dk, ct_e), th, b"sig", 0)
        return SecureChannel(sock, c2s, s2c), server_pk

    # kemtls
    ct_e, server_pk = _split(reply, CT_LEN, EK_LEN)
    if pinned_pk is not None and server_pk != pinned_pk:
        raise ProtocolError("伺服器公鑰與事先持有的不符")
    ss_e = kem_decaps(dk, ct_e)
    ss_s, ct_s = kem_encaps(server_pk)
    th2 = transcript_hash(hello, ct_e, server_pk, ct_s)
    fk_c, fk_s, c2s, s2c = _channel_keys(ss_e + ss_s, th2, b"kemtls", 2)
    cf = finished_mac(fk_c, th2)
    send_frame(sock, ct_s + cf)
    sf = finished_mac(fk_s, transcript_hash(th2, cf))
    return SecureChannel(sock, c2s, s2c, pending_finished=sf), server_pk


# ---------------------------------------------------------------- server
def server_handshake(sock: socket.socket, identity: ServerIdentity) -> SecureChannel:
    head = recv_frame(sock)
    if len(head) < HELLO_LEN or head[0] != PROTOCOL_VERSION or head[1] not in MODE_NAMES:
        raise ProtocolError("不支援的協定版本、模式或 HELLO 格式錯誤")
    mode = MODE_NAMES[head[1]]
    expected = HELLO_LEN + (CT_LEN if mode == "kemtls-pdk" else 0)
    if len(head) != expected:
        raise ProtocolError("HELLO 長度錯誤")
    ek = head[2 + NONCE_LEN:HELLO_LEN]
    ss_e, ct_e = kem_encaps(ek)

    if mode in ("sig", "sig-pdk"):
        th = transcript_hash(head, ct_e, identity.pk)
        sig = identity.sign(th, SIG_CONTEXT)
        send_frame(sock, ct_e + (identity.pk if mode == "sig" else b"") + sig)
        c2s, s2c = _channel_keys(ss_e, th, b"sig", 0)
        return SecureChannel(sock, s2c, c2s)

    if mode == "kemtls-pdk":
        ss_s = kem_decaps(identity.kem_sk, head[HELLO_LEN:])
        th = transcript_hash(head, ct_e, identity.kem_pk)
        fk_s, c2s, s2c = _channel_keys(ss_s + ss_e, th, b"pdk", 1)
        send_frame(sock, ct_e + finished_mac(fk_s, th))
        return SecureChannel(sock, s2c, c2s)

    # kemtls
    send_frame(sock, ct_e + identity.kem_pk)
    ct_s, cf = _split(recv_frame(sock), CT_LEN, MAC_LEN)
    th2 = transcript_hash(head, ct_e, identity.kem_pk, ct_s)
    fk_c, fk_s, c2s, s2c = _channel_keys(ss_e + kem_decaps(identity.kem_sk, ct_s), th2, b"kemtls", 2)
    if not hmac.compare_digest(cf, finished_mac(fk_c, th2)):
        raise ProtocolError("ClientFinished 驗證失敗")
    send_frame(sock, finished_mac(fk_s, transcript_hash(th2, cf)))
    return SecureChannel(sock, s2c, c2s)
