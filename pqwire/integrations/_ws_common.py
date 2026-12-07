"""Shared WebSocket framing for the encrypted WebSocket mode.

Client offers subprotocol "pqch.v1". First client message (binary) = handshake
msg1, server answers msg2 (payload = the application's chosen subprotocol).
Every later message is one binary stream record whose plaintext is
type (0x00 binary, 0x01 text) || data. A close record precedes the close frame,
so a cut connection is distinguishable from a clean end.
"""

SUBPROTOCOL = "pqch.v1"
T_BINARY, T_TEXT = 0x00, 0x01


def ws_binding(target: str, authority: str) -> bytes:
    """0-RTT data in the WebSocket msg1: the path+query and host the client connected to.
    It is inside msg1's AEAD and transcript, so the server can refuse a channel whose
    upgrade request was redirected to another endpoint or host."""
    from ..http import normalize_authority
    return b"pqch-ws1\x00" + target.encode("utf-8") + b"\x00" + normalize_authority(authority).encode("utf-8")


def pack(data: "str | bytes") -> bytes:
    if isinstance(data, str):
        return bytes([T_TEXT]) + data.encode("utf-8")
    return bytes([T_BINARY]) + bytes(data)


def unpack(plain: bytes) -> "str | bytes":
    if not plain:
        raise ValueError("empty websocket record")
    if plain[0] == T_TEXT:
        return plain[1:].decode("utf-8")
    if plain[0] == T_BINARY:
        return plain[1:]
    raise ValueError("unknown websocket message type")
