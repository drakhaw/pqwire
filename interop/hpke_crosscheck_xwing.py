"""Cross-check pqwire.hpke X-Wing (base + psk, AES-256-GCM + ChaCha20) against hpke-js."""
import json, os, shutil, subprocess, sys  # nosec B404 nosemgrep: gitlab.bandit.B404 - runs node on our own fixed scripts
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from pqwire import hpke

HERE = os.path.dirname(os.path.abspath(__file__))
NODE = shutil.which("node") or "node"  # full path when available


def node(reqs):
    r = subprocess.run([NODE, "hpke_xwing.mjs"], input=json.dumps(reqs).encode(), cwd=HERE,  # nosec B603 - fixed script, JSON on stdin
                       capture_output=True)
    if r.returncode:
        raise RuntimeError(r.stderr.decode())
    return json.loads(r.stdout)


def run(rounds=5):
    n = 0
    for aead in (hpke.AEAD_AES256_GCM, hpke.AEAD_CHACHA20_POLY1305):
        for use_psk in (False, True):
            for _ in range(rounds):
                sk, pk = hpke.generate_key_pair()
                info, aad, pt = os.urandom(16), os.urandom(5), os.urandom(64)
                psk, psk_id = (os.urandom(32), b"pid") if use_psk else (b"", b"")
                kw = dict(aead_id=aead, psk=psk, psk_id=psk_id)
                common = {"aead": aead, "info": info.hex(), "aad": aad.hex()}
                if use_psk:
                    common.update(psk=psk.hex(), psk_id=psk_id.hex())
                # ours -> hpke-js
                ctx, enc = hpke.setup_sender(pk, info, **kw)
                ct = ctx.seal(pt, aad)
                (r,) = node([{**common, "op": "open", "sk": sk.hex(), "enc": enc.hex(), "ct": ct.hex()}])
                if not (r["pt"] == pt.hex() and r["exp"] == ctx.export(b"exp", 32).hex()):
                    raise SystemExit('check failed: r["pt"] == pt.hex() and r["exp"] == ctx.export(b"exp", 32).h')
                # hpke-js -> ours
                (s,) = node([{**common, "op": "seal", "pk": pk.hex(), "pt": pt.hex()}])
                rc = hpke.setup_recipient(bytes.fromhex(s["enc"]), sk, info, **kw)
                if not (rc.open(bytes.fromhex(s["ct"]), aad) == pt and rc.export(b"exp", 32).hex() == s["exp"]):
                    raise SystemExit('check failed: rc.open(bytes.fromhex(s["ct"]), aad) == pt and rc.export(b"e')
                n += 1
    print(f"OK HPKE X-Wing: {n} rounds interoperate with hpke-js both ways (base+psk, AES-256-GCM+ChaCha20, exporter)")


if __name__ == "__main__":
    run()
