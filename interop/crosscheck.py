"""Run: python interop/crosscheck.py  (needs node + npm install in interop/)."""
import json, os, shutil, subprocess, sys  # nosec B404 nosemgrep: gitlab.bandit.B404 - runs node on our own fixed scripts
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from pqwire.suites import KEMS, KEMId

HERE = os.path.dirname(os.path.abspath(__file__))
NODE = shutil.which("node") or "node"  # full path when available


def node(reqs):
    r = subprocess.run([NODE, "kem_crosscheck.mjs"], input=json.dumps(reqs).encode(), cwd=HERE,  # nosec B603 - fixed script, JSON on stdin
                       capture_output=True, check=True)
    return json.loads(r.stdout)


def check(rounds=20):
    for kem_id in KEMId:
        kem = KEMS[kem_id]
        seeds = [os.urandom(32) for _ in range(rounds)]
        loaded = [kem.load_private(s) for s in seeds]
        res = node([{"op": "keygen", "kem": int(kem_id), "seed": s.hex()} for s in seeds])
        if not (all(r["pk"] == l.public_bytes.hex() for r, l in zip(res, loaded))):
            raise SystemExit(f"{kem.name}: keygen mismatch")
        enc = node([{"op": "encap", "kem": int(kem_id), "pk": l.public_bytes.hex()} for l in loaded])
        if not (all(l.decap(bytes.fromhex(e["ct"])).hex() == e["ss"] for e, l in zip(enc, loaded))):
            raise SystemExit(f"{kem.name}: noble encap -> python decap mismatch")
        mine = [kem.encap(l.public_bytes) for l in loaded]
        dec = node([{"op": "decap", "kem": int(kem_id), "ct": ct.hex(), "sk": s.hex()}
                    for (ss, ct), s in zip(mine, seeds)])
        if not (all(d["ss"] == ss.hex() for d, (ss, _) in zip(dec, mine))):
            raise SystemExit(f"{kem.name}: python encap -> noble decap mismatch")
        print(f"OK {kem.name}: {rounds} keygen + {rounds} encap/decap each way byte-identical with @noble/post-quantum")


if __name__ == "__main__":
    check()
