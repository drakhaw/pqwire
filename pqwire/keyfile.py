"""Passphrase protection for private key text (Argon2id + AES-256-GCM).

    pqch-enc1.<base64url( m_cost_kib u32 | t_cost u8 | lanes u8 | salt 16 | nonce 12 | ciphertext )>

Defaults follow RFC 9106's second recommended option (Argon2id, 64 MiB, t=3, p=4).
The inner plaintext is the ordinary key text, so any key type can be wrapped.
"""

from __future__ import annotations

import os
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from ._util import DecryptError, b64d, b64e

ENC_PREFIX = "pqch-enc1."
DEFAULT_M_COST_KIB = 64 * 1024
DEFAULT_T_COST = 3
DEFAULT_LANES = 4
_AAD = b"PQCH/1/keyfile"
MIN_M_COST_KIB = 19 * 1024   # OWASP minimum for Argon2id (with t >= 2)
MAX_M_COST_KIB = 1024 * 1024
MAX_WORK_KIB = 4 * 1024 * 1024  # m * t cap: a crafted key file cannot cost minutes to open


def _check_params(m: int, t: int, p: int) -> bool:
    return 8 * p <= m <= MAX_M_COST_KIB and 1 <= t <= 16 and 1 <= p <= 64 and m * t <= MAX_WORK_KIB


class PassphraseRequired(DecryptError):
    """The key is encrypted and no passphrase was given."""


def _kdf(passphrase: str | bytes, salt: bytes, m: int, t: int, p: int) -> bytes:
    pw = passphrase.encode() if isinstance(passphrase, str) else passphrase
    if not pw:
        raise ValueError("empty passphrase")
    return Argon2id(salt=salt, length=32, iterations=t, lanes=p, memory_cost=m).derive(pw)


def is_encrypted(text: str) -> bool:
    return text.strip().startswith(ENC_PREFIX)


def encrypt_text(text: str, passphrase: str | bytes, *, m_cost_kib: int = DEFAULT_M_COST_KIB,
                 t_cost: int = DEFAULT_T_COST, lanes: int = DEFAULT_LANES) -> str:
    # Same limits decrypt_text enforces (so the file can be loaded again), plus a floor.
    weak = m_cost_kib < MIN_M_COST_KIB or (m_cost_kib < 46 * 1024 and t_cost < 2)  # OWASP pairs
    if not _check_params(m_cost_kib, t_cost, lanes) or weak:
        raise ValueError(f"Argon2 parameters out of range (memory {MIN_M_COST_KIB}..{MAX_M_COST_KIB} KiB, "
                         "t 1..16 (2+ below 46 MiB), lanes 1..64, memory x t <= 4 GiB)")
    salt, nonce = os.urandom(16), os.urandom(12)
    params = struct.pack(">IBB", m_cost_kib, t_cost, lanes)
    key = _kdf(passphrase, salt, m_cost_kib, t_cost, lanes)
    ct = AESGCM(key).encrypt(nonce, text.strip().encode(), _AAD + params + salt)
    return ENC_PREFIX + b64e(params + salt + nonce + ct)


def decrypt_text(text: str, passphrase: str | bytes | None) -> str:
    if not is_encrypted(text):
        return text
    if passphrase is None or not passphrase:
        raise PassphraseRequired("key file is passphrase-protected (no or empty passphrase given)")
    raw = b64d(text.strip()[len(ENC_PREFIX):])
    if len(raw) < 6 + 16 + 12 + 16:
        raise DecryptError("corrupt encrypted key")
    m, t, p = struct.unpack(">IBB", raw[:6])
    if not _check_params(m, t, p):
        raise DecryptError("unreasonable Argon2 parameters")  # refuse DoS-sized parameters
    salt, nonce, ct = raw[6:22], raw[22:34], raw[34:]
    try:
        return AESGCM(_kdf(passphrase, salt, m, t, p)).decrypt(nonce, ct, _AAD + raw[:6] + salt).decode()
    except InvalidTag:
        raise DecryptError("wrong passphrase or corrupt key file") from None
    except MemoryError:
        raise DecryptError("not enough memory for this key file's Argon2 parameters") from None
