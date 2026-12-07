"""Wire sizes and speed for every suite, printed as Markdown tables.

    python bench/benchmark.py            # ~1 minute
    python bench/benchmark.py --quick    # rough numbers in a few seconds

Single thread, one process. Handshakes are measured per side, so "server handshakes/s"
is what one CPU core can accept. Set OQS_INSTALL_PATH (or install liboqs in ~/_oqs) to
include the liboqs-based rows (X-Wing + HQC, SLH-DSA); they are skipped otherwise.
"""

from __future__ import annotations

import io
import os
import platform
import sys
import time
from pathlib import Path

import cryptography
from cryptography.hazmat.backends.openssl import backend as _ossl

import pqwire
from pqwire import AEADId, Initiator, KEMId, KeyRing, PrivateKey, Responder, open_sealed, seal
from pqwire.http import HTTPClientCrypto, HTTPServerCrypto
from pqwire.record import DatagramOpener, DatagramSealer, StreamOpener, StreamSealer
from pqwire.sealed import open_stream, seal_stream
from pqwire.sign import ALG_MLDSA, ALG_SLHDSA, generate_signing_key, sign, verify
from pqwire.suites import KEMS, Suite

QUICK = "--quick" in sys.argv
BUDGET = 0.05 if QUICK else 0.5  # seconds per measurement


def per_op(fn, budget: float = BUDGET) -> float:
    """Seconds per call: repeat until the time budget is used (at least 3 calls)."""
    fn()  # warm up
    n, t0 = 0, time.perf_counter()
    while True:
        fn()
        n += 1
        dt = time.perf_counter() - t0
        if dt >= budget and n >= 3:
            return dt / n


def cpu_name() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or platform.machine()


def oqs_available() -> bool:
    # liboqs-python builds liboqs on import when it finds none: only import it when installed
    if not (os.environ.get("OQS_INSTALL_PATH") or (Path.home() / "_oqs").exists()):
        return False
    try:
        import importlib
        importlib.import_module("oqs")
        return True
    except Exception:
        return False


def table(head: list[str], rows: list[list[object]]) -> None:
    print("| " + " | ".join(head) + " |")
    print("|" + "|".join("---" if i == 0 else "---:" for i in range(len(head))) + "|")
    for r in rows:
        print("| " + " | ".join(str(c) for c in r) + " |")
    print()


def seal_open_rate(new_sealer, new_opener, payload: bytes) -> tuple[float, float]:
    """Seconds per seal and per open. Records carry implicit sequence numbers, so the
    timed sealer is thrown away and a fresh sealer/opener pair is used for opening."""
    timed = new_sealer()
    t_seal = per_op(lambda: timed.seal(payload))
    n = max(3, int(BUDGET / t_seal))
    sealer, opener = new_sealer(), new_opener()
    recs = [sealer.seal(payload) for _ in range(n)]
    t0 = time.perf_counter()
    for rec in recs:
        opener.open(rec)
    return t_seal, (time.perf_counter() - t0) / n


def fmt_ms(s: float) -> str:
    return f"{s * 1e3:.2f}"


def main() -> None:
    oqs = oqs_available()
    kems = list(KEMId)
    if oqs:
        from pqwire.backends.oqs import enable_xwing_hqc
        try:
            kems.append(enable_xwing_hqc())  # type: ignore[arg-type]
        except RuntimeError:
            pass

    print(f"pqwire {pqwire.__version__}, Python {platform.python_version()}, cryptography "
          f"{cryptography.__version__} ({_ossl.openssl_version_text()}), {cpu_name()}, 1 thread"
          + (", rough (--quick)" if QUICK else "") + "\n")

    print("### Handshake\n")
    rows = []
    for kem in kems:
        sk, ck = PrivateKey.generate(kem), PrivateKey.generate(kem)
        ring = KeyRing([ck.public_key])
        for fs, mutual in ((True, False), (True, True), (False, False)):
            cli_key = ck if mutual else None

            def client_start():
                return Initiator(sk.public_key, forward_secrecy=fs, client_key=cli_key)

            i = client_start()
            m1 = i.start()

            def server():
                r = Responder(sk, client_keys=ring if mutual else None)
                r.read(m1)
                r.session()
                return r.write()

            m2 = server()
            t_server = per_op(server)

            def full():
                c = client_start()
                mm1 = c.start()
                r = Responder(sk, client_keys=ring if mutual else None)
                r.read(mm1)
                r.session()
                c.finish(r.write())

            t_full = per_op(full)
            mode = ("FS" if fs else "no FS") + (" + client auth" if mutual else "")
            rows.append([KEMS[kem].name, mode, len(m1), len(m2), fmt_ms(t_full - t_server),
                         fmt_ms(t_server), f"{1 / t_server:,.0f}"])
    table(["KEM", "mode", "msg1 B", "msg2 B", "client ms", "server ms", "server handshakes/s"], rows)

    print("### Records (after the handshake)\n")
    sk = PrivateKey.generate()
    i = Initiator(sk.public_key)
    r = Responder(sk)
    r.read(i.start())
    srv = r.session()
    cli, _ = i.finish(r.write())
    rows = []
    for aead in AEADId:
        suite = Suite(cli.suite.kem, aead)
        secret = cli.send_secret
        t_seal, t_open = seal_open_rate(lambda: StreamSealer(suite, secret),
                                        lambda: StreamOpener(suite, secret), os.urandom(16384))
        t_dg, t_dgo = seal_open_rate(lambda: DatagramSealer(suite, secret),
                                     lambda: DatagramOpener(suite, secret), os.urandom(1400))
        rows.append([aead.name, f"{16384 / t_seal / 1e6:,.0f}", f"{16384 / t_open / 1e6:,.0f}",
                     f"{1 / t_dg:,.0f}", f"{1 / t_dgo:,.0f}"])
    table(["AEAD", "stream seal MB/s (16 KiB)", "stream open MB/s", "UDP seal pkts/s (1400 B)",
           "UDP open pkts/s"], rows)
    del srv
    print("Overhead: stream record 17 B; UDP packet 23-26 B.\n")

    print("### One-shot and file encryption (X-Wing)\n")
    msg = os.urandom(1024)
    blob = seal(sk.public_key, msg)
    data = os.urandom(32 << 20 if not QUICK else 4 << 20)

    def file_seal():
        out = io.BytesIO()
        seal_stream(sk.public_key, io.BytesIO(data), out)
        return out.getvalue()

    enc = file_seal()
    t_fs = per_op(file_seal, budget=BUDGET)
    t_fo = per_op(lambda: open_stream(sk, io.BytesIO(enc), io.BytesIO()), budget=BUDGET)
    table(["operation", "time", "size overhead"], [
        ["seal 1 KiB", f"{per_op(lambda: seal(sk.public_key, msg)) * 1e3:.2f} ms", f"{len(blob) - len(msg)} B"],
        ["open 1 KiB", f"{per_op(lambda: open_sealed(sk, blob)) * 1e3:.2f} ms", ""],
        [f"seal_stream {len(data) >> 20} MiB", f"{len(data) / t_fs / 1e6:,.0f} MB/s",
         f"{len(enc) - len(data)} B"],
        [f"open_stream {len(data) >> 20} MiB", f"{len(data) / t_fo / 1e6:,.0f} MB/s", ""],
    ])

    print("### HTTP (per request, after the session handshake)\n")
    http_server = HTTPServerCrypto(sk)
    client = HTTPClientCrypto(sk.public_key)
    client.handshake_complete(http_server.handshake(client.handshake_request()))
    body = b'{"id": 1, "items": [1, 2, 3]}'

    def http_round():
        h, b, pending = client.seal_request("POST", "/api/v1/orders", body, "application/json")
        ctx, _ = http_server.open_request(ticket=h["x-pqc-ticket"], msg=h["x-pqc-msg"], method="POST",
                                     target="/api/v1/orders", body=b)
        mh, rb = http_server.seal_response(ctx, 200, b'{"ok": true}', "application/json")
        client.open_response(pending, 200, mh, rb)
        return h, b

    h, b = http_round()
    t_http = per_op(http_round)
    table(["request + response (both sides)", "requests/s", "added headers", "body overhead"], [
        [f"{t_http * 1e6:.0f} µs", f"{1 / t_http:,.0f}", f"{sum(len(k) + len(v) + 4 for k, v in h.items())} B",
         f"{len(b) - len(body)} B"]])

    print("### Signatures (pqwire.sign)\n")
    rows = []
    for alg in (ALG_MLDSA, ALG_SLHDSA) if oqs else (ALG_MLDSA,):
        budget = BUDGET if alg == ALG_MLDSA else max(BUDGET, 1.0)
        key = generate_signing_key(alg)
        sig = sign(key, b"x" * 1024)
        t_kg = per_op(lambda: generate_signing_key(alg), budget)
        t_s = per_op(lambda: sign(key, b"x" * 1024), budget)
        t_v = per_op(lambda: verify(key.public_key, sig, b"x" * 1024), budget)
        pk_len = len(key.public_key.raw)
        rows.append([alg, pk_len, len(sig), fmt_ms(t_kg), fmt_ms(t_s), fmt_ms(t_v)])
    table(["algorithm", "public key B", "signature B", "keygen ms", "sign ms", "verify ms"], rows)


if __name__ == "__main__":
    main()
