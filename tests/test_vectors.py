"""The committed vectors pin the wire format: any change to it fails here."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from pqwire import vectors

ROOT = Path(__file__).resolve().parent.parent
VEC = ROOT / "vectors" / "pqch-v1.json"


def test_committed_vectors_verify():
    checks = vectors.verify(json.loads(VEC.read_text()))
    assert len(checks) == 6


def test_fresh_vectors_roundtrip():
    assert len(vectors.verify(vectors.generate())) == 6


def test_tampered_vector_is_caught():
    v = json.loads(VEC.read_text())
    m = bytearray.fromhex(v["handshake"][0]["master"])
    m[0] ^= 1
    v["handshake"][0]["master"] = m.hex()
    with pytest.raises(AssertionError):
        vectors.verify(v)


@pytest.mark.skipif(shutil.which("node") is None or not (ROOT / "interop" / "node_modules").exists(),
                    reason="node + interop/node_modules needed")
def test_vectors_with_independent_js_libraries():
    r = subprocess.run(["node", "interop/verify_vectors.mjs", str(VEC)], cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert "OK noble" in r.stdout and "OK hpke-js" in r.stdout
