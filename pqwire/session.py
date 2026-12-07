"""Session: the result of a handshake. Hands out record-layer ciphers."""

from __future__ import annotations

import time
from dataclasses import InitVar, dataclass, field

from ._util import PQCError, hkdf_expand, lp
from .record import DatagramOpener, DatagramSealer, StreamOpener, StreamSealer
from .suites import Suite

_I2R = b"traffic/i2r"
_R2I = b"traffic/r2i"


@dataclass
class Session:
    """Keys of one handshake. The master secret is not kept: only what is still needed is
    derived from it at once (both traffic secrets, handed to the record layer and then
    dropped; an exporter secret; the HTTP secret), so a memory dump later in the session
    does not reveal the traffic keys of earlier epochs."""
    suite: Suite
    master: InitVar[bytes]
    is_initiator: bool
    handshake_hash: bytes
    # Peer static key id. On the responder with client auth this is only *claimed* by msg1:
    # anyone who knows the client's public key id can name it. It is confirmed when the
    # first record from the client authenticates (its keys depend on the client's secret).
    claimed_peer_kid: bytes | None = None
    forward_secret: bool = True
    peer_confirmed: bool = True
    created: float = field(default_factory=time.time)
    _record_layer_issued: bool = field(default=False, init=False, repr=False, compare=False)
    _i2r: bytes = field(default=b"", init=False, repr=False, compare=False)
    _r2i: bytes = field(default=b"", init=False, repr=False, compare=False)
    _exporter: bytes = field(default=b"", init=False, repr=False, compare=False)
    _http: bytes = field(default=b"", init=False, repr=False, compare=False)

    def __post_init__(self, master: bytes) -> None:
        hh = self.handshake_hash
        self._i2r = hkdf_expand(master, _I2R + hh, 32)
        self._r2i = hkdf_expand(master, _R2I + hh, 32)
        self._exporter = hkdf_expand(master, b"exporter2/secret" + hh, 32)
        self._http = hkdf_expand(master, b"exporter/http/" + hh, 32)

    @property
    def peer_kid(self) -> bytes | None:
        """Authenticated peer key id, or None (no client auth, or not yet confirmed)."""
        return self.claimed_peer_kid if self.peer_confirmed else None

    @property
    def client_id(self) -> str | None:
        """Hex key id of the authenticated client (same as RequestContext.client_id)."""
        kid = self.peer_kid
        return kid.hex() if kid and not self.is_initiator else None

    def _confirm_peer(self) -> None:
        self.peer_confirmed = True

    def _watch(self, opener):
        if not self.peer_confirmed:
            opener.on_authenticated = self._confirm_peer
        return opener

    # ---- traffic secrets
    def _traffic(self, i2r: bool) -> bytes:
        secret = self._i2r if i2r else self._r2i
        if not secret:
            raise PQCError("traffic secrets were handed to the record layer and erased")
        return secret

    @property
    def send_secret(self) -> bytes:
        return self._traffic(self.is_initiator)

    @property
    def recv_secret(self) -> bytes:
        return self._traffic(not self.is_initiator)

    def _erase_traffic(self) -> None:
        self._i2r = self._r2i = b""

    # ---- record layer factories
    def _claim_record_layer(self) -> None:
        # Every sealer derived from this session starts at sequence 0 under the same
        # traffic secret, so a second one would reuse (key, nonce) pairs: AES-GCM and
        # ChaCha20-Poly1305 then leak plaintext XORs and allow forgeries.
        if self._record_layer_issued:
            raise PQCError("record layer already created for this session; "
                           "run a new handshake for another channel")
        self._record_layer_issued = True

    def stream(self, max_plaintext: int | None = None, pad_to: int = 0) -> tuple[StreamSealer, StreamOpener]:
        """Sealer and opener for an in-order stream. Callable once per session."""
        self._claim_record_layer()
        kw = {"max_plaintext": max_plaintext} if max_plaintext else {}
        out = (StreamSealer(self.suite, self.send_secret, pad_to),
               self._watch(StreamOpener(self.suite, self.recv_secret, **kw)))
        self._erase_traffic()  # the record layer now holds (and ratchets) them
        return out

    def datagram(self, send_header: bytes = b"", recv_header_len: int = 0,
                 window: int = 2048, pad_to: int = 0) -> tuple[DatagramSealer, DatagramOpener]:
        """Sealer and opener for datagrams. Callable once per session (and not after stream())."""
        self._claim_record_layer()
        out = (DatagramSealer(self.suite, self.send_secret, send_header, pad_to),
               self._watch(DatagramOpener(self.suite, self.recv_secret, recv_header_len, window)))
        self._erase_traffic()
        return out

    # ---- exporter (RFC 5705 style)
    def export(self, label: str, length: int = 32, context: bytes = b"") -> bytes:
        """Derive keying material for another protocol.

        Example: export("wireguard-psk") gives a 32-byte PSK to plug into
        WireGuard's PresharedKey, adding post-quantum protection to an
        existing WireGuard tunnel (the approach Rosenpass takes).
        """
        # Label, context and length are each length-prefixed, so different inputs never
        # collide and a short export is not a prefix of a longer one. The "exporter2/"
        # prefix keeps it apart from the internal HTTP secret below.
        if not 1 <= length <= 255 * 32:
            raise ValueError("length must be 1..8160")
        info = b"exporter2/" + lp(label.encode()) + lp(context) + length.to_bytes(2, "big")
        return hkdf_expand(self._exporter, info, length)

    def http_secret(self) -> bytes:
        """Internal: secret for the HTTP mapping (not reachable through export())."""
        return self._http

    def age(self) -> float:
        return time.time() - self.created

    def should_rehandshake(self, max_age: float = 120.0) -> bool:
        """Default mirrors WireGuard's 2-minute rekey for fresh forward secrecy."""
        return self.age() >= max_age
