"""Failure paths of the safe file writer and of the encrypted WebSocket client."""
import asyncio
import os

import pytest

from pqwire import HandshakeError, PQCError, PrivateKey, Responder
from pqwire import _files
from pqwire.integrations._ws_common import SUBPROTOCOL, pack, unpack
from pqwire.integrations.websocket_client import SecureWebSocket, connect

SERVER = PrivateKey.generate()


# ---------------------------------------------------------------- _files

def test_no_hard_links_falls_back_to_exclusive_create(tmp_path, monkeypatch):
    def no_link(src, dst):
        raise PermissionError("no hard links on this filesystem")
    monkeypatch.setattr(_files.os, "link", no_link)
    p = tmp_path / "pub"
    _files.atomic_write(p, b"public", mode=0o644)
    assert p.read_bytes() == b"public"
    if os.name == "posix":
        assert p.stat().st_mode & 0o777 == 0o644
    assert os.listdir(tmp_path) == ["pub"]  # temp file removed
    with pytest.raises(FileExistsError):
        _files.atomic_write(p, b"other")


def test_failed_write_leaves_no_temp_and_no_target(tmp_path, monkeypatch):
    def broken_fsync(fd):
        raise OSError("disk full")
    monkeypatch.setattr(_files.os, "fsync", broken_fsync)
    with pytest.raises(OSError, match="disk full"):
        _files.atomic_write(tmp_path / "k", b"secret")
    with pytest.raises(OSError, match="disk full"):
        _files.atomic_write_pair((tmp_path / "a", b"1", 0o600), (tmp_path / "b", b"2", 0o644))
    assert os.listdir(tmp_path) == []


def test_pair_second_temp_fails(tmp_path, monkeypatch):
    real, calls = _files._temp, []

    def second_fails(path, data, mode):
        calls.append(path)
        if len(calls) == 2:
            raise OSError("no space for the .pub")
        return real(path, data, mode)
    monkeypatch.setattr(_files, "_temp", second_fails)
    with pytest.raises(OSError, match="no space"):
        _files.atomic_write_pair((tmp_path / "k", b"key", 0o600), (tmp_path / "k.pub", b"pub", 0o644))
    assert os.listdir(tmp_path) == []


@pytest.mark.parametrize("existing", [False, True])
def test_pair_second_commit_fails_rolls_back_first(tmp_path, monkeypatch, existing):
    k, pub = tmp_path / "k", tmp_path / "k.pub"
    if existing:
        k.write_bytes(b"old key")
    real = _files._commit

    def pub_fails(tmp, path, overwrite):
        if path == pub:
            raise OSError("cannot write .pub")
        real(tmp, path, overwrite)
    monkeypatch.setattr(_files, "_commit", pub_fails)
    with pytest.raises(OSError, match="cannot write"):
        _files.atomic_write_pair((k, b"new key", 0o600), (pub, b"pub", 0o644), overwrite=existing)
    assert sorted(os.listdir(tmp_path)) == (["k"] if existing else [])
    if existing:
        assert k.read_bytes() == b"old key"  # restored, not half-replaced


# ---------------------------------------------------------------- WebSocket client

async def _pair(server_msg2=None):
    """Client SecureWebSocket wired to an in-memory server session."""
    to_server, to_client = asyncio.Queue(), asyncio.Queue()
    r = Responder(SERVER)

    async def send(b):
        await to_server.put(b)

    async def recv():
        return await to_client.get()
    task = asyncio.ensure_future(SecureWebSocket.handshake(send, recv, SERVER.public_key))
    r.read(await to_server.get())
    srv = r.session()
    await to_client.put(server_msg2 if server_msg2 is not None else r.write())
    client = await task
    tx, rx = srv.stream()
    return client, tx, rx, to_server, to_client


def test_ws_client_roundtrip_and_rejections():
    async def main():
        client, tx, rx, to_server, to_client = await _pair()
        await client.send("hello")
        assert unpack(rx.open(await to_server.get())) == "hello"
        await to_client.put(tx.seal(pack(b"\x00bin")))
        assert await client.recv() == b"\x00bin"
        await to_client.put("plain text")  # unencrypted frame
        with pytest.raises(PQCError):
            await client.recv()
        await to_client.put(tx.close())  # authenticated close from the server
        with pytest.raises(ConnectionError):
            await client.recv()
        async with client:
            pass  # __aexit__ sends the authenticated close
        rx.open(await to_server.get())
        assert rx.closed
    asyncio.run(main())


def test_ws_client_refuses_text_handshake_response():
    async def main():
        with pytest.raises(HandshakeError):
            await _pair(server_msg2="not binary")
    asyncio.run(main())


def test_ws_client_close_tolerates_dead_connection():
    class Raw:
        closed = False

        async def close(self):
            self.closed = True

    async def main():
        client, *_ = await _pair()
        raw = client.raw = Raw()

        async def gone(b):
            raise ConnectionResetError
        client._send = gone
        await client.close()  # no exception although the close record cannot be sent
        assert raw.closed
    asyncio.run(main())


def test_ws_connect_closes_socket_on_failure():
    ws_server = pytest.importorskip("websockets.asyncio.server")

    async def main():
        async def silent(ws):
            await ws.wait_closed()

        async def text_reply(ws):
            await ws.recv()
            await ws.send("not a handshake")
            await ws.wait_closed()

        async with ws_server.serve(silent, "127.0.0.1", 0) as plain:
            port = plain.sockets[0].getsockname()[1]
            with pytest.raises(HandshakeError, match="subprotocol"):
                await connect(f"ws://127.0.0.1:{port}/ws", SERVER.public_key)
        async with ws_server.serve(text_reply, "127.0.0.1", 0, subprotocols=[SUBPROTOCOL]) as srv:
            port = srv.sockets[0].getsockname()[1]
            with pytest.raises(HandshakeError, match="binary"):
                await connect(f"ws://127.0.0.1:{port}/ws", SERVER.public_key)
    asyncio.run(main())
