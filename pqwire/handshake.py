"""Sans-IO hybrid handshake (1 round trip), authenticated by KEMs, not signatures.

Why KEM authentication: an ML-DSA-65 signature is 3309 bytes and its
public key 1952 bytes. Proving identity by decapsulating (KEMTLS idea)
reuses the 1.1 KB ML-KEM ciphertext that is needed anyway.

Message 1, initiator -> responder
    0x01 | version | suite | flags | kid_R (8) | ct_static | [eph_pk] | AEAD_k1(payload1)
        payload1 = [kid_I (8)] || app data          (kid_I hidden from observers)

Message 2, responder -> initiator
    0x02 | [ct_eph] | [ct_client] | [server_random (16)] | AEAD_k2(payload2)

Reject, responder -> initiator (version or suite not supported; unauthenticated)
    0x7F | n | versions (n bytes) | m | suite ids (m bytes)

flags: bit0 = forward secrecy (ephemeral hybrid key), bit1 = client auth.
The version byte is bound into the transcript, so a downgrade by an active
attacker breaks the handshake. A Reject only tells the client what to retry
with; the retry is itself fully authenticated.

Key schedule (Noise-like): chaining key ck absorbs every shared secret
via HKDF; transcript hash h absorbs every byte sent. Final master secret =
HKDF(ck, "master" || h).

Properties
* Server authentication: msg2's AEAD tag can only be produced by the
  holder of the server static key (ss_static is mixed into ck).
* Client authentication (optional): the session keys include a secret
  encapsulated to the client's static key; a client without that key
  cannot produce a valid first record. Implicit, verified on first record.
* Forward secrecy (default on): ss_eph comes from a one-time hybrid key
  pair, so stealing static keys later does not reveal old traffic.
* payload1 is like TLS 0-RTT: encrypted to the server, but replayable and
  not forward secret. Do not put non-idempotent requests in it.
* Hybrid: each shared secret is X-Wing-style ML-KEM + ECDH.
"""

from __future__ import annotations

import copy
import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag

from ._util import PROTOCOL_LABEL, HandshakeError, hkdf, hkdf_expand, sha256
from .keys import KID_LEN, KeyRing, PrivateKey, PublicKey
from .session import Session
from .suites import KEMS, AEADId, Suite

MSG1 = 0x01
MSG2 = 0x02
MSG_REJECT = 0x7F
PROTOCOL_VERSION = 1
SUPPORTED_VERSIONS = (1,)
_HDR = 4 + KID_LEN  # type, version, suite, flags, kid
F_FS = 0x01
F_CLIENT_AUTH = 0x02
SERVER_RANDOM_LEN = 16
_ZERO_NONCE = bytes(12)


class VersionError(HandshakeError):
    """Peer does not support our protocol version or suite.

    On the responder side, `reject` holds the Reject message to send back.
    On the initiator side, `versions` / `suites` list what the server accepts."""

    def __init__(self, msg: str, versions=(), suites=(), reject: bytes = b""):
        super().__init__(msg)
        self.versions = tuple(versions)
        self.suites = tuple(suites)
        self.reject = reject


def build_reject(versions, suites) -> bytes:
    return bytes([MSG_REJECT, len(versions), *versions, len(suites), *suites])


def parse_reject(msg: bytes) -> VersionError:
    try:
        n = msg[1]
        versions = tuple(msg[2:2 + n])
        m = msg[2 + n]
        suites = tuple(msg[3 + n:3 + n + m])
        if len(versions) != n or len(suites) != m:
            raise IndexError
    except IndexError:
        return VersionError("malformed reject")
    return VersionError(f"server rejected handshake; versions={versions} "
                        f"suites={[hex(x) for x in suites]}", versions, suites)


def _public(key) -> PublicKey:
    """Allow-lists may hold PrivateKey objects; the handshake needs the public half."""
    return key.public_key if hasattr(key, "public_key") else key


class _Transcript:
    def __init__(self, suite_id: int):
        self.ck = sha256(PROTOCOL_LABEL, b"/hs/", bytes([suite_id]))
        self.h = self.ck

    def mix_hash(self, data: bytes) -> None:
        self.h = sha256(self.h, len(data).to_bytes(4, "big"), data)

    def mix_key(self, ss: bytes) -> None:
        out = hkdf(ss, self.ck, b"mix", 32)
        self.ck = out

    def key(self, label: bytes) -> bytes:
        return hkdf_expand(self.ck, label + self.h, 32)



def _seal(suite: Suite, key: bytes, pt: bytes, aad: bytes) -> bytes:
    return suite.aead(key).encrypt(_ZERO_NONCE, pt, aad)  # each key is used exactly once


def _open(suite: Suite, key: bytes, ct: bytes, aad: bytes) -> bytes:
    try:
        return suite.aead(key).decrypt(_ZERO_NONCE, ct, aad)
    except InvalidTag:
        raise HandshakeError("handshake authentication failed") from None


# ====================================================================== initiator

class Initiator:
    """Client side.

    hs = Initiator(server_public_key)
    msg1 = hs.start()
    ... send msg1, receive msg2 ...
    session, payload2 = hs.finish(msg2)
    """

    def __init__(self, server_key: PublicKey, *, aead: AEADId = AEADId.AES256_GCM,
                 forward_secrecy: bool = True, client_key: PrivateKey | None = None,
                 ephemeral_key: PrivateKey | None = None):
        """ephemeral_key: only for test vectors; never reuse an ephemeral key."""
        self._eph_given = ephemeral_key
        if client_key is not None and client_key.kem_id != server_key.kem_id:
            raise ValueError("client and server keys must use the same KEM")
        self.server_key = server_key
        self.suite = Suite(KEMS[server_key.kem_id], aead)
        self.fs = forward_secrecy
        self.client_key = client_key
        self._t: _Transcript | None = None
        self._eph: PrivateKey | None = None
        self._done = False

    def start(self, payload: bytes = b"") -> bytes:
        if self._t is not None:
            raise HandshakeError("start() already called")
        suite, kem = self.suite, self.suite.kem
        t = self._t = _Transcript(suite.id)
        flags = (F_FS if self.fs else 0) | (F_CLIENT_AUTH if self.client_key else 0)
        header = bytes([MSG1, PROTOCOL_VERSION, suite.id, flags]) + self.server_key.kid
        t.mix_hash(header)

        ss_s, ct_s = kem.encap(self.server_key.raw)
        t.mix_hash(ct_s)
        t.mix_key(ss_s)
        parts = [header, ct_s]

        if self.fs:
            self._eph = self._eph_given or PrivateKey.generate(self.server_key.kem_id)
            self._eph_given = None
            eph_pk = self._eph.public_key.raw
            t.mix_hash(eph_pk)
            parts.append(eph_pk)

        inner = (self.client_key.kid if self.client_key else b"") + payload
        enc = _seal(suite, t.key(b"hs1"), inner, t.h)
        t.mix_hash(enc)
        parts.append(enc)
        return b"".join(parts)

    def finish(self, msg2: bytes) -> tuple[Session, bytes]:
        """Complete the handshake. A msg2 that fails leaves the initiator unchanged, so a
        forged response can be ignored and the real one still accepted."""
        if self._t is None or self._done:
            raise HandshakeError("invalid initiator state")
        t = copy.copy(self._t)  # work on a copy: nothing changes unless msg2 authenticates
        kem = self.suite.kem
        msg2 = bytes(msg2)
        if msg2[:1] == bytes([MSG_REJECT]):
            raise parse_reject(msg2)
        if not msg2 or msg2[0] != MSG2:
            raise HandshakeError("not a handshake response")
        t.mix_hash(msg2[:1])
        p = 1

        def take(n: int) -> bytes:
            nonlocal p
            if p + n > len(msg2):
                raise HandshakeError("truncated handshake response")
            out = msg2[p:p + n]
            p += n
            return out

        if self.fs:
            ct_e = take(kem.ct_len)
            t.mix_hash(ct_e)
            if self._eph is None:
                raise HandshakeError("invalid initiator state")
            t.mix_key(self._eph.decap(ct_e))
        if self.client_key:
            ct_c = take(kem.ct_len)
            t.mix_hash(ct_c)
            t.mix_key(self.client_key.decap(ct_c))
        if not self.fs:
            t.mix_hash(take(SERVER_RANDOM_LEN))

        payload2 = _open(self.suite, t.key(b"hs2"), msg2[p:], t.h)
        h = sha256(t.h, b"final")
        self._done = True
        self._eph = None
        session = Session(self.suite, hkdf_expand(t.ck, b"master" + h, 32), True, h,
                          claimed_peer_kid=self.server_key.kid, forward_secret=self.fs)
        self._t = None  # the chaining key is no longer needed
        return session, payload2


# ====================================================================== responder

@dataclass
class HandshakeRequest:
    """What the responder learned from msg1, before it answers.

    client_kid and payload are NOT authenticated as coming from that client: anyone who
    knows the server's public key and the client's key id can send them. The client is
    proven only once its first record decrypts (see Session.peer_kid). Do not authorize
    anything on them.
    """
    suite: Suite
    client_kid: bytes | None  # claimed, unconfirmed
    payload: bytes
    forward_secrecy: bool


class Responder:
    """Server side.

    hs = Responder(server_private_key, client_keys=KeyRing([...]))   # client_keys optional
    request = hs.read(msg1)              # inspect request.client_kid / request.payload
    session = hs.session()               # keys are ready; build ticket etc.
    msg2 = hs.write(payload2)
    """

    def __init__(self, server_keys: PrivateKey | KeyRing, *, client_keys: KeyRing | None = None,
                 require_client_auth: bool = False, require_forward_secrecy: bool = False,
                 allowed_aeads: tuple[AEADId, ...] = (AEADId.AES256_GCM, AEADId.CHACHA20_POLY1305)):
        self.keys = server_keys if isinstance(server_keys, KeyRing) else KeyRing([server_keys])
        self.client_keys = client_keys
        self.require_client_auth = require_client_auth
        self.require_fs = require_forward_secrecy
        self.allowed_aeads = allowed_aeads
        self._state = 0
        self._session: Session | None = None

    def read(self, msg1: bytes) -> HandshakeRequest:
        if self._state != 0:
            raise HandshakeError("read() already called")
        msg1 = bytes(msg1)
        if len(msg1) < _HDR or msg1[0] != MSG1:
            raise HandshakeError("not a handshake request")
        if msg1[1] not in SUPPORTED_VERSIONS:
            raise self._reject(f"unsupported protocol version {msg1[1]}")
        try:
            suite = Suite.from_id(msg1[2])
        except HandshakeError:
            raise self._reject(f"unsupported suite 0x{msg1[2]:02x}") from None
        if suite.aead_id not in self.allowed_aeads:
            raise self._reject("AEAD not allowed")
        flags = msg1[3]
        if flags & ~(F_FS | F_CLIENT_AUTH):
            raise HandshakeError("unknown handshake flags")
        fs, cauth = bool(flags & F_FS), bool(flags & F_CLIENT_AUTH)
        if self.require_fs and not fs:
            raise HandshakeError("forward secrecy required")
        if self.require_client_auth and not cauth:
            raise HandshakeError("client authentication required")

        kid = msg1[4:_HDR]
        sk: PrivateKey | None = self.keys.get(kid)
        if sk is None or sk.kem_id != suite.kem.id:
            raise HandshakeError("unknown server key id")
        kem = suite.kem
        t = _Transcript(suite.id)
        t.mix_hash(msg1[:_HDR])
        p = _HDR
        need = kem.ct_len + (kem.pk_len if fs else 0) + 16 + (KID_LEN if cauth else 0)
        if len(msg1) < p + need:
            raise HandshakeError("truncated handshake request")

        ct_s = msg1[p:p + kem.ct_len]
        p += kem.ct_len
        t.mix_hash(ct_s)
        t.mix_key(sk.decap(ct_s))
        eph_pk = None
        if fs:
            eph_pk = msg1[p:p + kem.pk_len]
            p += kem.pk_len
            t.mix_hash(eph_pk)

        inner = _open(suite, t.key(b"hs1"), msg1[p:], t.h)
        t.mix_hash(msg1[p:])

        client_kid = None
        if cauth:
            client_kid, inner = inner[:KID_LEN], inner[KID_LEN:]
            known = self.client_keys.get(client_kid) if self.client_keys is not None else None
            if known is None or _public(known).kem_id != kem.id:
                # same message as a bad msg1: do not reveal which client ids are allowed
                raise HandshakeError("handshake authentication failed")

        self._t, self._suite, self._eph_pk, self._client_kid, self._fs = t, suite, eph_pk, client_kid, fs
        try:
            self._build()
        except Exception:
            # e.g. an invalid ephemeral key in msg1: leave the responder as if read() had
            # not been called, never half-built
            self._t = self._suite = self._eph_pk = self._client_kid = None  # type: ignore[assignment]
            raise
        self._state = 1
        return HandshakeRequest(suite, client_kid, inner, fs)

    def supported_suites(self) -> list[int]:
        kems = sorted({k.kem_id for k in self.keys})
        return [Suite.get(kem, a).id for kem in kems for a in self.allowed_aeads]

    def _reject(self, why: str) -> VersionError:
        rej = build_reject(SUPPORTED_VERSIONS, self.supported_suites())
        return VersionError(why, SUPPORTED_VERSIONS, self.supported_suites(), reject=rej)

    def _build(self) -> None:
        t, kem = self._t, self._suite.kem
        parts = [bytes([MSG2])]
        t.mix_hash(parts[0])
        if self._fs:
            if self._eph_pk is None:
                raise HandshakeError("invalid responder state")
            ss_e, ct_e = kem.encap(self._eph_pk)
            t.mix_hash(ct_e)
            t.mix_key(ss_e)
            parts.append(ct_e)
        if self._client_kid:
            if self.client_keys is None:
                raise HandshakeError("invalid responder state")
            client_pk: PublicKey = _public(self.client_keys.get(self._client_kid))
            ss_c, ct_c = kem.encap(client_pk.raw)
            t.mix_hash(ct_c)
            t.mix_key(ss_c)
            parts.append(ct_c)
        if not self._fs:
            rnd = os.urandom(SERVER_RANDOM_LEN)  # stops msg1 replay from recreating a session
            t.mix_hash(rnd)
            parts.append(rnd)
        self._prefix = b"".join(parts)
        self._k2 = t.key(b"hs2")
        self._h2 = t.h

    def write(self, payload: bytes = b"") -> bytes:
        """Finish msg2. Call session() before or after; keys do not depend on payload."""
        if self._state != 1:
            raise HandshakeError("call read() first, once")
        enc = _seal(self._suite, self._k2, payload, self._h2)
        self._state = 2
        self._erase_if_done()
        return self._prefix + enc

    def _erase_if_done(self) -> None:
        # once msg2 is written and the session exists, the chaining key is no longer needed
        if self._state == 2 and self._session is not None:
            self._t = None  # type: ignore[assignment]
            self._k2 = b""

    def session(self) -> Session:
        if self._state < 1:
            raise HandshakeError("call read() first")
        # Master is bound to the transcript up to (not incl.) the encrypted payload2,
        # so the server can put a ticket derived from the session inside payload2.
        # Always the same object: a second Session would hand out a second record layer
        # with the same keys and nonces.
        if self._session is None:
            t = self._t
            h = sha256(self._h2, b"final")
            self._session = Session(self._suite, hkdf_expand(t.ck, b"master" + h, 32), False, h,
                                    claimed_peer_kid=self._client_kid, forward_secret=self._fs,
                                    peer_confirmed=self._client_kid is None)
            self._erase_if_done()
        return self._session
