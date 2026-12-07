"""pqwire: hybrid post-quantum encryption (ECDH + ML-KEM) for APIs, VPNs and any transport.

Layers
    suites     hybrid KEM (X25519/P-256 + ML-KEM-768/1024) and AEAD choices
    keys       static key pairs, 8-byte key ids, compact text encodings
    sealed     one-shot encryption to a public key (no session)
    sign       hybrid signatures (Ed25519 + ML-DSA-65, or + SLH-DSA via liboqs)
    handshake  sans-IO 1-RTT handshake, KEM-authenticated, optional FS / mutual auth
    record     stream and datagram record layers with implicit nonces
    http       HTTP message protection with stateless session tickets
    integrations.fastapi / integrations.httpx_client
    transport.stream (asyncio TCP) / transport.udp (VPN-style datagrams)
"""

from ._util import DecryptError, HandshakeError, PQCError, ReplayError
from .handshake import HandshakeRequest, Initiator, Responder
from .keys import KeyRing, PrivateKey, PublicKey
from .sealed import open_sealed, seal
from .session import Session
from .suites import DEFAULT_SUITE, AEADId, KEMId, Suite

__version__ = "1.0.0"

__all__ = [
    "AEADId", "DEFAULT_SUITE", "DecryptError", "HandshakeError", "HandshakeRequest", "Initiator",
    "KEMId", "KeyRing", "PQCError", "PrivateKey", "PublicKey", "ReplayError", "Responder",
    "Session", "Suite", "open_sealed", "seal",
]
