"""
共用協定元件（v3）：封包框架、金鑰推導、伺服器長期金鑰、AES-GCM 安全通道。

四種握手模式的流程寫在 handshakes.py；這裡只放它們共用的部分。

資料通道：
  * 每個方向獨立的鏈金鑰（chain key），每送出一則訊息就向前推進一次
    → 每則訊息使用唯一金鑰，且具前向安全性。
  * AES-256-GCM，nonce 與 AAD 綁定訊息序號 → 重放、重排、刪除訊息都會被偵測。
  * KEMTLS 模式下，客戶端在伺服器的 Finished 到達前就可送出第一則資料（隱式認證）；
    通道收到的第一個封包必須是正確的 ServerFinished，否則斷線（顯式認證）。
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import socket
import struct
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PROTOCOL_VERSION = 3
DEFAULT_PORT = 5000

EK_LEN = 1184          # ML-KEM-768 封裝公鑰
CT_LEN = 1088          # ML-KEM-768 密文
SIG_PK_LEN = 1952      # ML-DSA-65 公鑰
SIG_LEN = 3309         # ML-DSA-65 簽章
MAC_LEN = 48           # HMAC-SHA384（Finished 訊息）
NONCE_LEN = 32
SIG_SEED_LEN = 32      # ML-DSA-65 私鑰種子
KEM_SEED_LEN = 64      # ML-KEM-768 私鑰種子

MAX_FRAME = 64 * 1024  # 單一封包上限（最大的握手訊息約 7 KB，交易訊息 < 1 KB）


class ProtocolError(Exception):
    """協定或密碼驗證失敗；發生時應立即中斷連線。"""


# ---------------------------------------------------------------- framing
def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("連線已被對方關閉")
        buf.extend(chunk)
    return bytes(buf)


def send_frame(sock: socket.socket, data: bytes) -> None:
    if len(data) > MAX_FRAME:
        raise ProtocolError("封包過大")
    sock.sendall(struct.pack(">I", len(data)) + data)


def recv_frame(sock: socket.socket) -> bytes:
    (length,) = struct.unpack(">I", recv_exact(sock, 4))
    if length > MAX_FRAME:
        raise ProtocolError(f"封包長度 {length} 超過上限")
    return recv_exact(sock, length)


# ---------------------------------------------------------------- key schedule
def transcript_hash(*parts: bytes) -> bytes:
    """握手內容雜湊；每個欄位前加長度，避免不同切法得到相同雜湊。"""
    h = hashlib.sha384(b"kemtls-atm-v3")
    for p in parts:
        h.update(struct.pack(">I", len(p)) + p)
    return h.digest()


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA384(), length=length, salt=salt, info=info).derive(ikm)


def finished_mac(key: bytes, th: bytes) -> bytes:
    return hmac.new(key, th, hashlib.sha384).digest()


def fingerprint(pk: bytes) -> str:
    """公鑰指紋（給人眼比對用）。"""
    h = hashlib.sha256(pk).hexdigest()[:32]
    return ":".join(h[i:i + 4] for i in range(0, len(h), 4))


# ---------------------------------------------------------------- primitives
# 用 cryptography 套件內建的 ML-KEM / ML-DSA（底層為 OpenSSL / AWS-LC 的 C 實作）。
def kem_keygen() -> tuple[bytes, MLKEM768PrivateKey]:
    dk = MLKEM768PrivateKey.generate()
    return dk.public_key().public_bytes_raw(), dk


def kem_encaps(ek: bytes) -> tuple[bytes, bytes]:
    """回傳 (共享秘密, 密文)。公鑰格式錯誤時丟 ProtocolError。"""
    try:
        return MLKEM768PublicKey.from_public_bytes(ek).encapsulate()
    except ValueError as exc:
        raise ProtocolError("ML-KEM 公鑰格式錯誤") from exc


def kem_decaps(dk: MLKEM768PrivateKey, ct: bytes) -> bytes:
    try:
        return dk.decapsulate(ct)
    except ValueError as exc:
        raise ProtocolError("ML-KEM 密文格式錯誤") from exc


def sig_verify(pk: bytes, sig: bytes, msg: bytes, ctx: bytes) -> bool:
    try:
        MLDSA65PublicKey.from_public_bytes(pk).verify(sig, msg, ctx)
        return True
    except (InvalidSignature, ValueError):
        return False


@dataclass
class ServerIdentity:
    """伺服器長期金鑰：ML-DSA-65 簽章金鑰（模式 sig / sig-pdk）＋ ML-KEM-768 金鑰（模式 kemtls / kemtls-pdk）。"""

    sig_sk: MLDSA65PrivateKey
    kem_sk: MLKEM768PrivateKey

    @property
    def pk(self) -> bytes:
        """ML-DSA 簽章公鑰（沿用舊名稱，給簽章模式與既有測試用）。"""
        return self.sig_sk.public_key().public_bytes_raw()

    @property
    def kem_pk(self) -> bytes:
        return self.kem_sk.public_key().public_bytes_raw()

    def sign(self, msg: bytes, ctx: bytes) -> bytes:
        return self.sig_sk.sign(msg, ctx)

    @classmethod
    def generate(cls) -> "ServerIdentity":
        return cls(MLDSA65PrivateKey.generate(), MLKEM768PrivateKey.generate())

    @classmethod
    def load_or_create(cls, path: str) -> "ServerIdentity":
        """第一次啟動時產生並保存（只存種子），之後重複使用，讓客戶端可以釘選公鑰。"""
        if os.path.exists(path):
            with open(path, "rb") as f:
                blob = f.read()
            if len(blob) != SIG_SEED_LEN + KEM_SEED_LEN:
                raise ProtocolError(f"身分金鑰檔 {path} 已損毀（長度不符），請刪除後重新產生")
            return cls(MLDSA65PrivateKey.from_seed_bytes(blob[:SIG_SEED_LEN]),
                       MLKEM768PrivateKey.from_seed_bytes(blob[SIG_SEED_LEN:]))
        ident = cls.generate()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(ident.sig_sk.private_bytes_raw() + ident.kem_sk.private_bytes_raw())
        return ident


# ---------------------------------------------------------------- channel
class SecureChannel:
    """建立在握手金鑰上的 AEAD 通道。每個方向一條金鑰鏈 + 序號。

    pending_finished：KEMTLS 模式下客戶端尚未收到的 ServerFinished 期望值；
    第一次 recv() 會先讀取並比對它。
    """

    def __init__(self, sock: socket.socket, send_chain: bytes, recv_chain: bytes,
                 pending_finished: bytes | None = None):
        self.sock = sock
        self._send_chain = send_chain
        self._recv_chain = recv_chain
        self._send_seq = 0
        self._recv_seq = 0
        self._pending_finished = pending_finished

    @staticmethod
    def _ratchet(chain: bytes) -> tuple[bytes, bytes]:
        msg_key = hmac.new(chain, b"\x01msg", hashlib.sha256).digest()
        next_chain = hmac.new(chain, b"\x02chain", hashlib.sha256).digest()
        return msg_key, next_chain

    @staticmethod
    def _nonce_aad(seq: int) -> tuple[bytes, bytes]:
        seq_bytes = struct.pack(">Q", seq)
        return b"\x00" * 4 + seq_bytes, b"qatm3" + seq_bytes

    @property
    def server_authenticated(self) -> bool:
        """KEMTLS 模式下，收到並驗證 ServerFinished 之前為 False（只有隱式認證）。"""
        return self._pending_finished is None

    def verify_server_finished(self) -> None:
        if self._pending_finished is None:
            return
        frame = recv_frame(self.sock)
        if not hmac.compare_digest(frame, self._pending_finished):
            raise ProtocolError("ServerFinished 驗證失敗（伺服器身分無法確認）")
        self._pending_finished = None

    def send(self, obj: dict) -> None:
        msg_key, self._send_chain = self._ratchet(self._send_chain)
        nonce, aad = self._nonce_aad(self._send_seq)
        self._send_seq += 1
        plaintext = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode()
        send_frame(self.sock, AESGCM(msg_key).encrypt(nonce, plaintext, aad))

    def recv(self) -> dict:
        self.verify_server_finished()
        frame = recv_frame(self.sock)
        msg_key, next_chain = self._ratchet(self._recv_chain)
        nonce, aad = self._nonce_aad(self._recv_seq)
        try:
            plaintext = AESGCM(msg_key).decrypt(nonce, frame, aad)
        except Exception as exc:  # InvalidTag
            raise ProtocolError("訊息驗證失敗（遭竄改、重放或順序錯誤）") from exc
        self._recv_chain = next_chain
        self._recv_seq += 1
        try:
            obj = json.loads(plaintext)
        except ValueError as exc:
            raise ProtocolError("訊息格式錯誤") from exc
        if not isinstance(obj, dict):
            raise ProtocolError("訊息格式錯誤")
        return obj

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass
