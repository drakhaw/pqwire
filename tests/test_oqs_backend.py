"""Experimental X-Wing + HQC-128 triple hybrid (needs liboqs with HQC enabled)."""
import pytest

oqs_backend = pytest.importorskip("pqwire.backends.oqs")


@pytest.fixture(scope="module")
def kem_id():
    import os
    from pathlib import Path
    # liboqs-python tries to download + build liboqs on import when it finds none: never do that in tests
    if not (os.environ.get("OQS_INSTALL_PATH") or (Path.home() / "_oqs").exists()):
        pytest.skip("set OQS_INSTALL_PATH to a liboqs build with -DOQS_ENABLE_KEM_HQC=ON")
    try:
        return oqs_backend.enable_xwing_hqc()
    except (RuntimeError, OSError, SystemExit) as e:
        pytest.skip(f"liboqs with HQC not available: {e}")


def test_triple_hybrid_handshake_and_sealed(kem_id):
    from pqwire import Initiator, KeyRing, PrivateKey, Responder, open_sealed, seal
    server, client = PrivateKey.generate(kem_id), PrivateKey.generate(kem_id)
    assert PrivateKey.from_text(server.to_text()).public_key == server.public_key
    i = Initiator(server.public_key, client_key=client)
    m1 = i.start(b"x")
    r = Responder(server, client_keys=KeyRing([client.public_key]))
    r.read(m1)
    srv = r.session()
    m2 = r.write()
    cli, _ = i.finish(m2)
    assert cli.send_secret == srv.recv_secret and srv.suite.id >> 4 == kem_id
    assert len(m1) > 8000  # documented size cost
    blob = seal(server.public_key, b"hqc")
    assert open_sealed(server, blob) == b"hqc"


def test_triple_hybrid_tamper(kem_id):
    from pqwire import HandshakeError, Initiator, PrivateKey, Responder
    server = PrivateKey.generate(kem_id)
    m1 = bytearray(Initiator(server.public_key).start())
    m1[13 + 1120 + 100] ^= 1  # inside the HQC ciphertext
    with pytest.raises(HandshakeError):
        Responder(server).read(bytes(m1))


def test_triple_hybrid_udp_client_auth_no_amplification(kem_id):
    """msg2 with client auth is larger than an unpadded msg1: the UDP initiator pads msg1,
    so the responder never sends more bytes than it received during the handshake."""
    import asyncio

    from pqwire import KeyRing, PrivateKey
    from pqwire.transport.udp import UDPEndpoint

    server, client = PrivateKey.generate(kem_id), PrivateKey.generate(kem_id)

    async def main():
        srv = await UDPEndpoint.create(("127.0.0.1", 0), server_keys=server,
                                       client_keys=KeyRing([client.public_key]))
        counts = {"in": 0, "out": 0}
        recv, send = srv.datagram_received, srv._send

        def counting_recv(data, addr):
            counts["in"] += len(data)
            recv(data, addr)

        def counting_send(data, addr):
            counts["out"] += len(data)
            send(data, addr)

        srv.datagram_received, srv._send = counting_recv, counting_send
        srv.on_data = lambda peer, data: peer.send(data[::-1])
        cli = await UDPEndpoint.create(("127.0.0.1", 0))
        peer = await cli.connect(srv.local_addr, server.public_key, client_key=client)
        hs_in, hs_out = counts["in"], counts["out"]
        peer.send(b"hqc over udp")
        _, got = await asyncio.wait_for(cli.recv(), 5)
        assert got == b"hqc over udp"[::-1]
        assert next(iter(srv.peers.values())).peer_kid == client.kid
        assert hs_out <= hs_in, (hs_in, hs_out)
        cli.close()
        srv.close()

    asyncio.run(main())
