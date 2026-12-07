import asyncio

import pytest

from pqwire import KeyRing, PQCError, PrivateKey
from pqwire.transport.stream import connect, serve
from pqwire.transport.udp import UDPEndpoint

SERVER = PrivateKey.generate()
CLIENT = PrivateKey.generate()


def test_tcp_stream_echo():
    async def main():
        async def handle(stream):
            async for msg in stream:
                await stream.send(b"echo:" + msg)

        # messages above the 1 MiB default need a larger max_frame on both ends
        server = await serve(handle, "127.0.0.1", 0, server_key=SERVER, max_frame=4 << 20,
                             client_keys=KeyRing([CLIENT.public_key]), require_client_auth=True)
        port = server.sockets[0].getsockname()[1]
        s = await connect("127.0.0.1", port, SERVER.public_key, client_key=CLIENT, max_frame=4 << 20)
        big = b"z" * 2_000_000
        for m in (b"hi", b"", big):
            await s.send(m, compress=True)
            assert await s.recv() == b"echo:" + m
        await s.close()
        server.close()
        await server.wait_closed()

    asyncio.run(main())


def test_tcp_rejects_unauthorised_client():
    async def main():
        async def handle(stream):
            await stream.send(b"should not happen")

        server = await serve(handle, "127.0.0.1", 0, server_key=SERVER, require_client_auth=True)
        port = server.sockets[0].getsockname()[1]
        with pytest.raises((PQCError, ConnectionError, asyncio.IncompleteReadError)):
            await connect("127.0.0.1", port, SERVER.public_key)
        server.close()

    asyncio.run(main())


def test_udp_tunnel_fragmented_handshake_and_data():
    async def main():
        srv = await UDPEndpoint.create(("127.0.0.1", 0), server_keys=SERVER,
                                       client_keys=KeyRing([CLIENT.public_key]))
        srv.on_data = lambda peer, data: peer.send(data[::-1])
        cli = await UDPEndpoint.create(("127.0.0.1", 0))
        peer = await cli.connect(srv.local_addr, SERVER.public_key, client_key=CLIENT)
        for i in range(50):
            peer.send(f"packet-{i}".encode() * 20)
        got = [await asyncio.wait_for(cli.recv(), 2) for _ in range(50)]
        assert {d for _, d in got} == {(f"packet-{i}".encode() * 20)[::-1] for i in range(50)}
        srv_peer = next(iter(srv.peers.values()))
        assert srv_peer.peer_kid == CLIENT.kid
        cli.close()
        srv.close()

    asyncio.run(main())


def test_udp_handshake_survives_packet_loss():
    async def main():
        srv = await UDPEndpoint.create(("127.0.0.1", 0), server_keys=SERVER)
        orig = srv.datagram_received
        drops = {"n": 0}

        def lossy(data, addr):  # drop the first msg1 fragment once
            if data[0] == 0x01 and data[5] == 0 and drops["n"] == 0:
                drops["n"] += 1
                return
            orig(data, addr)

        srv.datagram_received = lossy
        cli = await UDPEndpoint.create(("127.0.0.1", 0))
        peer = await cli.connect(srv.local_addr, SERVER.public_key, retransmit=0.2)
        assert drops["n"] == 1 and peer.remote_idx in srv.peers
        cli.close()
        srv.close()

    asyncio.run(main())


def test_udp_mac1_drops_senders_without_server_key():
    async def main():
        srv = await UDPEndpoint.create(("127.0.0.1", 0), server_keys=SERVER)
        cli = await UDPEndpoint.create(("127.0.0.1", 0))
        wrong = PrivateKey.generate().public_key  # attacker does not know the real key
        with pytest.raises(asyncio.TimeoutError):
            await cli.connect(srv.local_addr, wrong, timeout=0.5, retransmit=0.2)
        assert srv.stats["bad_mac1"] > 0 and srv.stats["handshakes"] == 0
        cli.close()
        srv.close()

    asyncio.run(main())


def test_udp_cookie_round_trip_under_load():
    async def main():
        srv = await UDPEndpoint.create(("127.0.0.1", 0), server_keys=SERVER, always_require_cookie=True)
        cli = await UDPEndpoint.create(("127.0.0.1", 0))
        peer = await cli.connect(srv.local_addr, SERVER.public_key, retransmit=2.0)
        assert srv.stats["cookie_sent"] >= 1 and srv.stats["handshakes"] == 1
        peer.send(b"after cookie")
        p, data = await asyncio.wait_for(srv.recv(), 2)
        assert data == b"after cookie"
        cli.close()
        srv.close()

    asyncio.run(main())


def test_udp_cookie_bound_to_source_address():
    """A cookie obtained at one address is useless from another (spoofing defence)."""
    from pqwire.transport.udp import _OutgoingRequest

    async def main():
        srv = await UDPEndpoint.create(("127.0.0.1", 0), server_keys=SERVER, always_require_cookie=True)
        sent = []
        srv.transport.sendto = lambda d, a: sent.append((d, a))
        hs = Initiator(SERVER.public_key)
        req = _OutgoingRequest(SERVER.public_key, b"abcd", hs.start(b"\0\0\0\1"), 1200)
        for f in req.packets():
            srv.datagram_received(f, ("10.0.0.1", 1000))
        cookie_pkt = sent[-1][0]
        assert req.take_cookie(cookie_pkt)
        for f in req.packets():  # replayed with a valid cookie but from another address
            srv.datagram_received(f, ("10.9.9.9", 1000))
        assert srv.stats["handshakes"] == 0
        for f in req.packets():  # from the right address it is accepted
            srv.datagram_received(f, ("10.0.0.1", 1000))
        assert srv.stats["handshakes"] == 1
        srv.close()

    from pqwire import Initiator
    asyncio.run(main())


def test_udp_per_source_rate_limit():
    from pqwire import Initiator
    from pqwire.transport.udp import _OutgoingRequest

    async def main():
        srv = await UDPEndpoint.create(("127.0.0.1", 0), server_keys=SERVER,
                                       per_source_rate=0.001, per_source_burst=3)
        srv.transport.sendto = lambda d, a: None
        for i in range(10):
            req = _OutgoingRequest(SERVER.public_key, i.to_bytes(4, "big"),
                                   Initiator(SERVER.public_key).start(b"\0\0\0\1"), 1200)
            for f in req.packets():
                srv.datagram_received(f, ("10.0.0.7", 5))
        # after the burst, the (unverified) source must prove its address: cookies, not drops
        assert srv.stats["handshakes"] == 3 and srv.stats["cookie_sent"] >= 7
        srv.close()

    asyncio.run(main())
