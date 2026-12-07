"""Static hybrid key pairs and their compact encodings.

Private keys are stored as a 32-byte root seed (X-Wing / QSF style), expanded
with SHAKE256 into the ML-KEM and ECDH keys, instead of ~2.4 KB for an
expanded ML-KEM key. Older 96-byte expanded-seed key files still load.

Peers refer to a public key by an 8-byte key id (kid) so the 1.2-1.6 KB
public key is distributed once (config, DNS, /pqc/keys endpoint) and never
repeated in handshakes.
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from pathlib import Path

from ._util import b64d, b64e, sha256
from .keyfile import decrypt_text, encrypt_text
from .suites import KEMS, HybridKEM, KEMId, LoadedPrivate

KID_LEN = 8
_PK_PREFIX = "pqch-pk1."
_SK_PREFIX = "pqch-sk1."


def _kem_id(value: int) -> int:
    if value not in KEMS:
        raise ValueError(f"unknown KEM id 0x{value:02x}")
    try:
        return KEMId(value)
    except ValueError:
        return int(value)  # registered extension KEM


def compute_kid(kem_id: int, public_bytes: bytes) -> bytes:
    return sha256(b"PQCH/1/kid", bytes([kem_id]), public_bytes)[:KID_LEN]


@dataclass(frozen=True)
class PublicKey:
    kem_id: int
    raw: bytes
    kid: bytes = field(init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "kem_id", _kem_id(self.kem_id))
        kem = KEMS[self.kem_id]
        if len(self.raw) != kem.pk_len:
            raise ValueError(f"{kem.name} public key must be {kem.pk_len} bytes")
        object.__setattr__(self, "kid", compute_kid(self.kem_id, self.raw))

    @property
    def kem(self) -> HybridKEM:
        return KEMS[self.kem_id]

    def to_bytes(self) -> bytes:
        return bytes([self.kem_id]) + self.raw

    @classmethod
    def from_bytes(cls, data: bytes) -> "PublicKey":
        return cls(_kem_id(data[0]), bytes(data[1:]))

    def to_text(self) -> str:
        return _PK_PREFIX + b64e(self.to_bytes())

    @classmethod
    def from_text(cls, text: str) -> "PublicKey":
        text = text.strip()
        if not text.startswith(_PK_PREFIX):
            raise ValueError("not a pqch public key")
        return cls.from_bytes(b64d(text[len(_PK_PREFIX):]))

    def fingerprint(self) -> str:
        return self.kid.hex()


class PrivateKey:
    """A static hybrid private key with its decapsulation objects cached."""

    def __init__(self, kem_id: int, raw: bytes):
        self.kem_id = _kem_id(kem_id)
        self._raw = bytes(raw)
        self._loaded: LoadedPrivate = KEMS[self.kem_id].load_private(self._raw)
        self.public_key = PublicKey(self.kem_id, self._loaded.public_bytes)

    @classmethod
    def generate(cls, kem: int = KEMId.X25519_MLKEM768) -> "PrivateKey":
        sk, _ = KEMS[kem].generate()
        return cls(kem, sk)

    @property
    def kid(self) -> bytes:
        return self.public_key.kid

    def decap(self, ct: bytes) -> bytes:
        return self._loaded.decap(ct)

    def secret_bytes(self) -> bytes:
        """Raw seed material. Handle with care."""
        return self._raw

    def to_bytes(self) -> bytes:
        return bytes([self.kem_id]) + self._raw

    @classmethod
    def from_bytes(cls, data: bytes) -> "PrivateKey":
        return cls(_kem_id(data[0]), data[1:])

    def to_text(self, passphrase: str | bytes | None = None) -> str:
        """Key text; with a passphrase it is wrapped with Argon2id + AES-256-GCM."""
        text = _SK_PREFIX + b64e(self.to_bytes())
        # only None means "no passphrase": an empty one is an error, never plaintext
        return encrypt_text(text, passphrase) if passphrase is not None else text

    @classmethod
    def from_text(cls, text: str, passphrase: str | bytes | None = None) -> "PrivateKey":
        text = decrypt_text(text, passphrase).strip()
        if not text.startswith(_SK_PREFIX):
            raise ValueError("not a pqch private key")
        return cls.from_bytes(b64d(text[len(_SK_PREFIX):]))

    def save(self, path: str | os.PathLike, passphrase: str | bytes | None = None, *,
             overwrite: bool = False) -> None:
        """Write the private key (mode 0600, optionally passphrase-protected) and the public
        key next to it (.pub). Both are written atomically and never through a symlink;
        existing files are refused unless overwrite=True."""
        _save_pair(Path(path), self.to_text(passphrase), self.public_key.to_text(), overwrite)

    @classmethod
    def load(cls, path: str | os.PathLike, passphrase: str | bytes | None = None) -> "PrivateKey":
        return cls.from_text(Path(path).read_text(), passphrase)

    @classmethod
    def from_env(cls, name: str = "PQC_SERVER_KEY",
                 passphrase_env: str = "PQC_KEY_PASSPHRASE") -> "PrivateKey":  # nosec B107
        """Load from an environment variable set by a secrets manager
        (Vault agent, AWS/GCP secret injection, Kubernetes Secret).
        The value is the key text, or 'file:/path' for a mounted secret file.
        Encrypted keys take their passphrase from `passphrase_env` (also value or
        'file:/path'; prefer the file form: environment values are inherited by every child
        process)."""
        value = os.environ.get(name)
        if not value:
            raise KeyError(f"environment variable {name} is not set")
        pw = passphrase_from_env(passphrase_env)
        if value.startswith("file:"):
            return cls.load(value[5:], pw)
        return cls.from_text(value, pw)

    @classmethod
    def load_or_create(cls, path: str | os.PathLike, kem: int = KEMId.X25519_MLKEM768,
                       passphrase: str | bytes | None = None) -> "PrivateKey":
        """Load the key, or create it atomically if missing. When several processes start at
        once, exactly one creates the file and all of them use that key."""
        p = Path(path)
        try:
            return cls.load(p, passphrase)
        except FileNotFoundError:
            pass
        pub = p.with_suffix(p.suffix + ".pub")
        if os.path.lexists(pub) and not os.path.lexists(p):
            raise FileNotFoundError(f"{p} is missing but {pub} exists (orphan public key): "
                                    "restore the private key or remove the .pub")
        key = cls.generate(kem)
        try:
            key.save(p, passphrase)
        except FileExistsError:  # another process created it first: use theirs
            for _ in range(50):  # it may still be writing (filesystems without hard links)
                try:
                    return cls.load(p, passphrase)
                except ValueError:
                    time.sleep(0.02)
            return cls.load(p, passphrase)
        return key

    def __repr__(self) -> str:
        return f"<PrivateKey {KEMS[self.kem_id].name} kid={self.kid.hex()}>"


def _save_pair(p: Path, private_text: str, public_text: str, overwrite: bool) -> None:
    from ._files import atomic_write_pair
    pub = p.with_suffix(p.suffix + ".pub")
    # committed together: a failure never leaves a new key next to an old .pub
    atomic_write_pair((p, (private_text + "\n").encode(), 0o600),
                      (pub, (public_text + "\n").encode(), 0o644), overwrite=overwrite)


def passphrase_from_env(name: str = "PQC_KEY_PASSPHRASE") -> str | None:  # nosec B107
    """Passphrase from an environment variable: the value itself, or 'file:/path' to read
    it from a file (one trailing newline removed). Unset or empty means None."""
    value = os.environ.get(name)
    if not value:
        return None
    if value.startswith("file:"):
        text = Path(value[5:]).read_text()
        return text[:-1] if text.endswith("\n") else text
    return value


def _key_bytes(k) -> bytes:
    pub = k.public_key if hasattr(k, "public_key") else k
    return pub.to_bytes()


class KeyRing:
    """Lookup of known public keys (or own private keys) by kid.

    Servers keep several private keys during rotation; clients/servers keep
    allow-lists of peer public keys for mutual authentication.
    """

    def __init__(self, keys=()):
        self._by_kid: dict[bytes, object] = {}
        for k in keys:
            self.add(k)

    def add(self, key) -> None:
        if not hasattr(key, "kid"):
            raise TypeError("KeyRing holds PublicKey / PrivateKey objects")
        old = self._by_kid.get(key.kid)
        if old is not None and old is not key:
            if _key_bytes(old) != _key_bytes(key):
                raise ValueError(f"a different key with kid {key.kid.hex()} is already in the ring")
            if hasattr(old, "public_key") != hasattr(key, "public_key"):
                raise TypeError(f"kid {key.kid.hex()} is already in the ring as a "
                                f"{type(old).__name__}; do not mix private and public keys")
        self._by_kid[key.kid] = key

    def get(self, kid: bytes):
        return self._by_kid.get(bytes(kid))

    def __contains__(self, kid: bytes) -> bool:
        return bytes(kid) in self._by_kid

    def __len__(self) -> int:
        return len(self._by_kid)

    def __iter__(self):
        return iter(self._by_kid.values())
