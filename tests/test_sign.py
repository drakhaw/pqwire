"""Public hybrid signature API (pqwire.sign)."""
import os
from pathlib import Path

import pytest

from pqwire.manifest import ManifestError, SigningPrivateKey, build_manifest, verify_manifest
from pqwire.keys import PrivateKey
from pqwire.sign import (ALG_MLDSA, ALG_SLHDSA, SignatureError, generate_signing_key, load_signing_key,
                         load_verify_key, sign, verify)


def test_roundtrip_and_rejections():
    key = generate_signing_key()
    assert key.public_key.to_text().startswith("pqch-spk1.")
    sig = sign(key, b"invoice 42", context=b"invoices")
    assert len(sig) == 3373
    verify(key.public_key, sig, b"invoice 42", context=b"invoices")
    bad = [
        (key.public_key, sig, b"invoice 43", b"invoices"),             # other data
        (key.public_key, sig, b"invoice 42", b"invoice"),              # other context
        (key.public_key, sig, b"invoice 42", b""),                     # no context
        (generate_signing_key().public_key, sig, b"invoice 42", b"invoices"),  # other key
        (key.public_key, sig[:-1], b"invoice 42", b"invoices"),        # truncated
    ]
    for i in (5, 100):  # Ed25519 half, ML-DSA half
        t = bytearray(sig)
        t[i] ^= 1
        bad.append((key.public_key, bytes(t), b"invoice 42", b"invoices"))
    for pk, s, d, c in bad:
        with pytest.raises(SignatureError):
            verify(pk, s, d, context=c)


def test_one_half_alone_is_not_enough():
    a, b = generate_signing_key(), generate_signing_key()
    sa, sb = sign(a, b"m"), sign(b, b"m")
    with pytest.raises(SignatureError):  # a's Ed25519 half + b's ML-DSA half
        verify(a.public_key, sa[:64] + sb[64:], b"m")


def test_no_cross_use_with_manifests():
    anchor = SigningPrivateKey.generate()
    blob = build_manifest(anchor, [PrivateKey.generate().public_key])
    verify_manifest(anchor.public_key, blob)
    body, msig = blob[:-3373], blob[-3373:]
    with pytest.raises(SignatureError):  # a manifest signature is not a general signature
        verify(anchor.public_key, msig, body)
    forged = body + sign(anchor, body)   # a general signature is not a manifest signature
    with pytest.raises(ManifestError):
        verify_manifest(anchor.public_key, forged)


def test_context_limits():
    key = generate_signing_key()
    sign(key, b"x", context=b"c" * 200)
    with pytest.raises(ValueError):
        sign(key, b"x", context=b"c" * 201)
    with pytest.raises(TypeError):
        sign(key, b"x", context="text")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        generate_signing_key("rsa")


def test_save_load(tmp_path: Path):
    key = generate_signing_key()
    key.save(tmp_path / "s.key")
    if os.name == "posix":  # Windows has no POSIX permission bits
        assert (tmp_path / "s.key").stat().st_mode & 0o777 == 0o600
    sig = sign(load_signing_key(tmp_path / "s.key"), b"d")
    verify(load_verify_key(tmp_path / "s.key.pub"), sig, b"d")
    verify(load_verify_key(key.public_key.to_text()), sig, b"d")
    key.save(tmp_path / "e.key", passphrase="correct horse")
    sig2 = sign(load_signing_key(tmp_path / "e.key", passphrase="correct horse"), b"d")
    verify(key.public_key, sig2, b"d")
    with pytest.raises(FileExistsError):
        key.save(tmp_path / "s.key")


@pytest.fixture(scope="module")
def slh_key():
    # liboqs-python downloads and builds liboqs on import when none is installed: never in tests
    if not (os.environ.get("OQS_INSTALL_PATH") or (Path.home() / "_oqs").exists()):
        pytest.skip("set OQS_INSTALL_PATH to a liboqs build")
    try:
        import importlib
        importlib.import_module("oqs")
    except (ImportError, SystemExit, OSError, RuntimeError) as e:
        pytest.skip(f"liboqs-python not available: {e}")
    return generate_signing_key(ALG_SLHDSA)


def test_slhdsa_roundtrip_and_rejections(slh_key, tmp_path: Path):
    sig = sign(slh_key, b"release 1.0.0", context=b"releases")
    assert len(sig) == 64 + 7856 and len(slh_key.public_key.raw) == 64
    verify(slh_key.public_key, sig, b"release 1.0.0", context=b"releases")
    for pk, s, d, c in [
        (slh_key.public_key, sig, b"release 1.0.1", b"releases"),
        (slh_key.public_key, sig, b"release 1.0.0", b"other"),
        (slh_key.public_key, sig[:64] + bytes(7856), b"release 1.0.0", b"releases"),
        (slh_key.public_key, bytes(64) + sig[64:], b"release 1.0.0", b"releases"),
    ]:
        with pytest.raises(SignatureError):
            verify(pk, s, d, context=c)
    slh_key.save(tmp_path / "slh.key")
    loaded = load_signing_key(tmp_path / "slh.key")
    assert loaded.public_key == slh_key.public_key
    verify(load_verify_key(tmp_path / "slh.key.pub"), sign(loaded, b"x"), b"x")


def test_algorithms_do_not_mix(slh_key):
    ml = generate_signing_key(ALG_MLDSA)
    with pytest.raises(SignatureError):
        verify(ml.public_key, sign(slh_key, b"m"), b"m")
    with pytest.raises(SignatureError):
        verify(slh_key.public_key, sign(ml, b"m"), b"m")


def test_corrupt_slh_key_never_signs(slh_key):
    from pqwire.sign import SLHSigningKey
    raw = bytearray(slh_key._raw)
    raw[-1] ^= 1  # stored public root no longer matches the secret seeds
    with pytest.raises(SignatureError):
        sign(SLHSigningKey(bytes(raw)), b"m")
