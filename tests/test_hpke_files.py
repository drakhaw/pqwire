import io
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from pqwire import DecryptError, KEMId, PrivateKey, hpke
from pqwire.keyfile import PassphraseRequired
from pqwire.sealed import (open_bytes_stream, open_file, open_sealed, seal, seal_bytes_stream,
                               seal_file)

INTEROP = Path(__file__).resolve().parent.parent / "interop"
HAVE_NODE = shutil.which("node") is not None and (INTEROP / "node_modules").exists()


# ------------------------------------------------------------------ HPKE

@pytest.mark.parametrize("kem", [hpke.KEM_XWING, hpke.KEM_MLKEM768, hpke.KEM_DHKEM_X25519,
                                 hpke.KEM_QSF_P256_MLKEM768, hpke.KEM_QSF_P384_MLKEM1024])
@pytest.mark.parametrize("aead", [hpke.AEAD_AES128_GCM, hpke.AEAD_AES256_GCM, hpke.AEAD_CHACHA20_POLY1305])
def test_hpke_roundtrip(kem, aead):
    sk, pk = hpke.generate_key_pair(kem)
    ctx, enc = hpke.setup_sender(pk, b"info", kem_id=kem, aead_id=aead)
    cts = [ctx.seal(b"m%d" % i, b"aad") for i in range(3)]
    r = hpke.setup_recipient(enc, sk, b"info", kem_id=kem, aead_id=aead)
    assert [r.open(c, b"aad") for c in cts] == [b"m0", b"m1", b"m2"]
    assert r.export(b"x", 16) == ctx.export(b"x", 16)
    with pytest.raises(DecryptError):
        hpke.setup_recipient(enc, sk, b"other-info", kem_id=kem, aead_id=aead).open(cts[0], b"aad")


def test_hpke_psk_and_auth_modes():
    sk, pk = hpke.generate_key_pair()
    enc, ct = hpke.seal(pk, b"hi", psk=b"k" * 32, psk_id=b"id")
    assert hpke.open(sk, enc, ct, psk=b"k" * 32, psk_id=b"id") == b"hi"
    with pytest.raises(DecryptError):
        hpke.open(sk, enc, ct, psk=b"j" * 32, psk_id=b"id")
    with pytest.raises(hpke.HPKEError):
        hpke.seal(pk, b"x", psk=b"k" * 32)  # psk without id
    rs, rp = hpke.generate_key_pair(hpke.KEM_DHKEM_X25519)
    ss, sp = hpke.generate_key_pair(hpke.KEM_DHKEM_X25519)
    ctx, enc = hpke.setup_sender(rp, kem_id=hpke.KEM_DHKEM_X25519, sk_s=ss)
    ct = ctx.seal(b"authed")
    assert hpke.setup_recipient(enc, rs, kem_id=hpke.KEM_DHKEM_X25519, pk_s=sp).open(ct) == b"authed"
    other = hpke.generate_key_pair(hpke.KEM_DHKEM_X25519)[1]
    with pytest.raises(DecryptError):
        hpke.setup_recipient(enc, rs, kem_id=hpke.KEM_DHKEM_X25519, pk_s=other).open(ct)
    with pytest.raises(hpke.HPKEError):
        hpke.setup_sender(pk, sk_s=ss)  # X-Wing has no auth mode


def test_pyhpke_interop():
    pytest.importorskip("pyhpke")
    sys.path.insert(0, str(INTEROP))
    from hpke_crosscheck_pyhpke import run
    run()


@pytest.mark.skipif(not HAVE_NODE, reason="node + interop/node_modules needed (cd interop && npm ci)")
def test_hpkejs_xwing_interop():
    sys.path.insert(0, str(INTEROP))
    from hpke_crosscheck_xwing import run
    run(rounds=2)


@pytest.mark.skipif(not HAVE_NODE, reason="node + interop/node_modules needed (cd interop && npm ci)")
def test_hpkejs_mlkem768_interop():
    sys.path.insert(0, str(INTEROP))
    from hpke_crosscheck_mlkem import run
    run(rounds=2)


@pytest.mark.skipif(not HAVE_NODE, reason="node + interop/node_modules needed (cd interop && npm ci)")
def test_noble_kem_interop():
    sys.path.insert(0, str(INTEROP))
    from crosscheck import check
    check(rounds=5)


def test_sealed_message_is_plain_hpke():
    """After the 10-byte header a sealed message is standard HPKE X-Wing base mode."""
    sk = PrivateKey.generate()
    blob = seal(sk.public_key, b"interop", info=b"ctx")
    header, enc, ct = blob[:10], blob[10:1130], blob[1130:]
    pt = hpke.open(sk.secret_bytes(), enc, ct, info=b"PQCH/1/sealed" + header + b"ctx")
    assert pt == b"interop" and open_sealed(sk, blob, info=b"ctx") == b"interop"


# ------------------------------------------------------------------ streams / files

@pytest.mark.parametrize("size", [0, 1, 1023, 1024, 1025, 5000, 3 * 1024])
def test_stream_roundtrip_boundaries(size):
    sk = PrivateKey.generate()
    data = os.urandom(size)
    blob = seal_bytes_stream(sk.public_key, data, chunk_log2=10)
    assert open_bytes_stream(sk, blob) == data


def test_stream_tampering_detected():
    sk = PrivateKey.generate()
    data = os.urandom(5000)
    blob = seal_bytes_stream(sk.public_key, data, chunk_log2=10)
    hdr = 16 + 1120
    c = 1024 + 16
    chunks = [blob[hdr + i:hdr + i + c] for i in range(0, len(blob) - hdr, c)]
    attacks = {
        "truncate last chunk": blob[:hdr] + b"".join(chunks[:-1]),
        "drop middle chunk": blob[:hdr] + chunks[0] + b"".join(chunks[2:]),
        "swap chunks": blob[:hdr] + chunks[1] + chunks[0] + b"".join(chunks[2:]),
        "append data": blob + b"x",
        "flip bit": blob[:-3] + bytes([blob[-3] ^ 1]) + blob[-2:],
        "cut mid-chunk": blob[:hdr + c + 100],
    }
    for name, bad in attacks.items():
        with pytest.raises(DecryptError):
            open_bytes_stream(sk, bad)
        assert name


def test_open_file_releases_nothing_on_failure(tmp_path):
    sk = PrivateKey.generate()
    src, enc, out = tmp_path / "a", tmp_path / "a.pqc", tmp_path / "a.out"
    src.write_bytes(os.urandom(200_000))
    seal_file(sk.public_key, src, enc)
    assert open_file(sk, enc, out) == 200_000 and out.read_bytes() == src.read_bytes()
    out.unlink()
    bad = bytearray(enc.read_bytes())
    bad[-1] ^= 1
    enc.write_bytes(bytes(bad))
    with pytest.raises(DecryptError):
        open_file(sk, enc, out)
    assert not out.exists() and not list(tmp_path.glob(".pqc-*"))


def test_stream_constant_memory_large_input():
    sk = PrivateKey.generate()

    class Gen(io.RawIOBase):  # 20 MiB generated on the fly
        def __init__(self):
            self.left = 20 * 1024 * 1024

        def readable(self):
            return True

        def readinto(self, b):
            n = min(len(b), self.left)
            b[:n] = b"\xab" * n
            self.left -= n
            return n

    class Sink(io.RawIOBase):
        def __init__(self):
            self.n = 0

        def writable(self):
            return True

        def write(self, b):
            self.n += len(b)
            return len(b)

    from pqwire.sealed import seal_stream
    sink = Sink()
    seal_stream(sk.public_key, Gen(), sink)
    assert sink.n == 16 + 1120 + 20 * 1024 * 1024 + 320 * 16  # 320 full chunks, last one flagged final


# ------------------------------------------------------------------ key files

def test_passphrase_protected_keys(tmp_path):
    sk = PrivateKey.generate(KEMId.P256_MLKEM768)
    p = tmp_path / "k"
    sk.save(p, passphrase="correct horse")
    assert p.read_text().startswith("pqch-enc1.")
    with pytest.raises(PassphraseRequired):
        PrivateKey.load(p)
    with pytest.raises(DecryptError):
        PrivateKey.load(p, "wrong")
    assert PrivateKey.load(p, "correct horse").kid == sk.kid


def test_cli_encrypt_decrypt(tmp_path, monkeypatch):
    from pqwire import cli
    monkeypatch.setenv("PQC_KEY_PASSPHRASE", "pw-123456")
    k = tmp_path / "k.key"
    assert cli.main([str(k), "--encrypt"]) == 0
    src = tmp_path / "d"
    src.write_bytes(os.urandom(70_000))
    assert cli.encrypt_main([str(k) + ".pub", str(src), str(tmp_path / "d.pqc")]) == 0
    assert cli.decrypt_main([str(k), str(tmp_path / "d.pqc"), str(tmp_path / "d2")]) == 0
    assert (tmp_path / "d2").read_bytes() == src.read_bytes()
    r = subprocess.run([sys.executable, "-m", "pqwire.cli", "--show", str(k) + ".pub"],
                       capture_output=True, text=True)
    assert "X-Wing" in r.stdout
