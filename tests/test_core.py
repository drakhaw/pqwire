import os
import stat

import pytest

from pqwire import (AEADId, DecryptError, HandshakeError, Initiator, KEMId, KeyRing, PrivateKey,
                        PublicKey, ReplayError, Responder, open_sealed, seal)
from pqwire import record
from pqwire.record import ReplayWindow


def run_handshake(kem=KEMId.X25519_MLKEM768, fs=True, client=False, aead=AEADId.AES256_GCM):
    sk = PrivateKey.generate(kem)
    ck = PrivateKey.generate(kem) if client else None
    i = Initiator(sk.public_key, forward_secrecy=fs, client_key=ck, aead=aead)
    r = Responder(sk, client_keys=KeyRing([ck.public_key]) if client else None)
    req = r.read(i.start(b"early"))
    s_srv = r.session()
    s_cli, payload = i.finish(r.write(b"reply"))
    return sk, ck, s_cli, s_srv, req, payload


@pytest.mark.parametrize("kem", list(KEMId))
@pytest.mark.parametrize("fs", [True, False])
@pytest.mark.parametrize("client", [True, False])
@pytest.mark.parametrize("aead", list(AEADId))
def test_handshake_matrix(kem, fs, client, aead):
    _, ck, c, s, req, payload = run_handshake(kem, fs, client, aead)
    assert c.send_secret == s.recv_secret and c.recv_secret == s.send_secret
    assert c.handshake_hash == s.handshake_hash
    assert req.payload == b"early" and payload == b"reply"
    assert s.claimed_peer_kid == (ck.kid if client else None)
    assert s.peer_kid is None  # client not proven until its first record authenticates
    cs, co = c.stream()
    ss, so = s.stream()
    assert so.open(cs.seal(b"ping")) == b"ping"
    assert s.peer_kid == (ck.kid if client else None)
    assert co.open(ss.seal(b"pong")) == b"pong"
    assert c.export("x") == s.export("x") != c.export("y")


def test_sessions_are_unique_even_without_fs():
    sk = PrivateKey.generate()
    i = Initiator(sk.public_key, forward_secrecy=False)
    m1 = i.start()
    r1, r2 = Responder(sk), Responder(sk)
    r1.read(m1), r2.read(m1)
    assert r1.session().send_secret != r2.session().send_secret  # msg1 replay cannot recreate a session


def test_tampered_msg1_rejected():
    sk = PrivateKey.generate()
    m1 = bytearray(Initiator(sk.public_key).start(b"x"))
    for pos in (20, 1500, len(m1) - 1):
        bad = bytearray(m1)
        bad[pos] ^= 1
        with pytest.raises(HandshakeError):
            Responder(sk).read(bytes(bad))


def test_tampered_msg2_rejected():
    sk = PrivateKey.generate()
    i = Initiator(sk.public_key)
    r = Responder(sk)
    r.read(i.start())
    m2 = bytearray(r.write())
    m2[10] ^= 1
    with pytest.raises(HandshakeError):
        i.finish(bytes(m2))


def test_impostor_server_rejected():
    real, fake = PrivateKey.generate(), PrivateKey.generate()
    i = Initiator(real.public_key)
    with pytest.raises(HandshakeError):
        Responder(fake).read(i.start())  # unknown kid


def test_unknown_client_rejected_and_required():
    sk = PrivateKey.generate()
    stranger = PrivateKey.generate()
    allowed = PrivateKey.generate()
    with pytest.raises(HandshakeError):
        Responder(sk, client_keys=KeyRing([allowed.public_key])).read(
            Initiator(sk.public_key, client_key=stranger).start())
    with pytest.raises(HandshakeError):
        Responder(sk, require_client_auth=True).read(Initiator(sk.public_key).start())


def test_client_impersonation_fails_on_first_record():
    """Attacker knows the allowed client's *public* key and kid but not its private key."""
    sk = PrivateKey.generate()
    victim = PrivateKey.generate()
    attacker = PrivateKey.generate()
    # Forge: present victim's kid, but the attacker can only decap with its own key.
    i = Initiator(sk.public_key, client_key=attacker)
    i.client_key = type("Fake", (), {"kid": victim.kid, "decap": attacker.decap,
                                      "kem_id": attacker.kem_id})()
    r = Responder(sk, client_keys=KeyRing([victim.public_key]))
    r.read(i.start())
    srv = r.session()
    with pytest.raises(Exception):
        cli, _ = i.finish(r.write())
        so = srv.stream()[1]
        so.open(cli.stream()[0].seal(b"hi"))


def test_require_fs():
    sk = PrivateKey.generate()
    with pytest.raises(HandshakeError):
        Responder(sk, require_forward_secrecy=True).read(
            Initiator(sk.public_key, forward_secrecy=False).start())


def test_sealed_roundtrip_and_binding():
    sk = PrivateKey.generate()
    msg = b"secret" * 100
    blob = seal(sk.public_key, msg, info=b"ctx", compress=True)
    assert open_sealed(sk, blob, info=b"ctx") == msg
    assert len(blob) < len(msg) + 1146 - 500  # compressed body
    with pytest.raises(DecryptError):
        open_sealed(sk, blob, info=b"other")
    bad = bytearray(blob)
    bad[-1] ^= 1
    with pytest.raises(DecryptError):
        open_sealed(sk, bytes(bad), info=b"ctx")
    with pytest.raises(DecryptError):
        open_sealed(PrivateKey.generate(), blob, info=b"ctx")


def test_sealed_overhead():
    sk = PrivateKey.generate()
    assert len(seal(sk.public_key, b"")) == 2 + 8 + 1120 + 16


def test_stream_record_tamper_reorder_close():
    _, _, c, s, _, _ = run_handshake()
    tx, _ = c.stream()
    _, rx = s.stream()
    r1, r2 = tx.seal(b"one"), tx.seal(b"two")
    assert len(r1) == 3 + 17
    with pytest.raises(DecryptError):
        rx.open(r2)  # out of order
    bad = bytearray(r1)
    bad[2] ^= 1
    with pytest.raises(DecryptError):
        rx.open(bytes(bad))
    assert rx.open(r1) == b"one" and rx.open(r2) == b"two"
    rx.open(tx.close())
    assert rx.closed


def test_datagram_reorder_and_replay():
    _, _, c, s, _, _ = run_handshake()
    tx, _ = c.datagram(send_header=b"HDR")
    _, rx = s.datagram(recv_header_len=3)
    pkts = [tx.seal(f"p{i}".encode()) for i in range(10)]
    assert len(pkts[0]) == 3 + 1 + 1 + 2 + 16
    for i in (3, 0, 9, 1):
        assert rx.open(pkts[i]) == f"p{i}".encode()
    with pytest.raises(ReplayError):
        rx.open(pkts[3])
    bad = b"HDX" + pkts[5][3:]
    with pytest.raises(DecryptError):
        rx.open(bad)  # header is authenticated


def test_replay_window_old_packets():
    w = ReplayWindow(64)
    w.mark(1000)
    assert not w.check(1000 - 64)
    assert w.check(1000 - 63)
    w.mark(5000)
    assert not w.check(1000)


def test_epoch_rekey(monkeypatch):
    monkeypatch.setattr(record, "REKEY_SHIFT", 2)
    _, _, c, s, _, _ = run_handshake()
    tx, _ = c.stream()
    _, rx = s.stream()
    recs = [tx.seal(bytes([i])) for i in range(10)]
    assert [rx.open(r) for r in recs] == [bytes([i]) for i in range(10)]
    # same plaintext in different epochs must not share key/nonce
    assert len({r[1:] for r in recs}) == 10


def test_decompression_bomb_limited():
    _, _, c, s, _, _ = run_handshake()
    tx, _ = c.stream()
    _, rx = s.stream(max_plaintext=1024)
    with pytest.raises(DecryptError):
        rx.open(tx.seal(b"\0" * 100_000, compress=True))


def test_key_encoding_and_files(tmp_path):
    for kem in KEMId:
        sk = PrivateKey.generate(kem)
        assert PrivateKey.from_text(sk.to_text()).public_key == sk.public_key
        assert PublicKey.from_text(sk.public_key.to_text()) == sk.public_key
    p = tmp_path / "server.key"
    sk = PrivateKey.load_or_create(p)
    if os.name == "posix":
        assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    assert PrivateKey.load_or_create(p).kid == sk.kid
    assert PublicKey.from_text((tmp_path / "server.key.pub").read_text()) == sk.public_key
    assert len(sk.to_text()) < 140  # 96-byte seed form


def test_version_and_suite_negotiation():
    from pqwire.handshake import VersionError
    sk = PrivateKey.generate()
    m1 = bytearray(Initiator(sk.public_key).start())
    m1[1] = 9  # future protocol version
    with pytest.raises(VersionError) as e:
        Responder(sk).read(bytes(m1))
    rej = e.value.reject
    assert rej[0] == 0x7F and e.value.versions == (1,)
    i = Initiator(sk.public_key)
    i.start()
    with pytest.raises(VersionError) as e2:
        i.finish(rej)
    assert e2.value.versions == (1,) and 0x10 in e2.value.suites
    # AEAD not allowed -> reject lists what is allowed
    with pytest.raises(VersionError) as e3:
        Responder(sk, allowed_aeads=(AEADId.AES256_GCM,)).read(
            Initiator(sk.public_key, aead=AEADId.CHACHA20_POLY1305).start())
    assert e3.value.suites == (0x10,)


def test_downgrade_of_version_byte_breaks_handshake():
    sk = PrivateKey.generate()
    # version byte is in the transcript: flipping it to another *supported* value must fail
    import pqwire.handshake as hs
    old = hs.SUPPORTED_VERSIONS
    hs.SUPPORTED_VERSIONS = (1, 2)
    try:
        m1 = bytearray(Initiator(sk.public_key).start())
        m1[1] = 2
        with pytest.raises(HandshakeError):
            Responder(sk).read(bytes(m1))
    finally:
        hs.SUPPORTED_VERSIONS = old


def test_legacy_expanded_key_files_still_load():
    from pqwire.suites import KEMS
    sk = PrivateKey.generate()
    kem = KEMS[sk.kem_id]
    expanded = kem.expand(sk.secret_bytes())
    legacy = PrivateKey(sk.kem_id, expanded)
    assert legacy.public_key == sk.public_key
