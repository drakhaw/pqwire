"""Cross-check pqwire.hpke (DHKEM-X25519, all 4 modes, 3 AEADs, 3 KDFs, exporter) against pyhpke."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from pyhpke import AEADId, CipherSuite, KDFId, KEMId
from pqwire import hpke

AEADS = {hpke.AEAD_AES128_GCM: AEADId.AES128_GCM, hpke.AEAD_AES256_GCM: AEADId.AES256_GCM,
         hpke.AEAD_CHACHA20_POLY1305: AEADId.CHACHA20_POLY1305}
KDFS = {hpke.KDF_HKDF_SHA256: KDFId.HKDF_SHA256, hpke.KDF_HKDF_SHA384: KDFId.HKDF_SHA384,
        hpke.KDF_HKDF_SHA512: KDFId.HKDF_SHA512}


def run():
    n = 0
    for aead, paead in AEADS.items():
        for kdf, pkdf in KDFS.items():
            suite = CipherSuite.new(KEMId.DHKEM_X25519_HKDF_SHA256, pkdf, paead)
            for mode in ("base", "psk", "auth", "auth_psk"):
                skr, pkr = hpke.generate_key_pair(hpke.KEM_DHKEM_X25519)
                sks, pks = hpke.generate_key_pair(hpke.KEM_DHKEM_X25519)
                psk, psk_id = (os.urandom(32), b"id-1") if "psk" in mode else (b"", b"")
                auth = "auth" in mode
                kw = dict(kem_id=hpke.KEM_DHKEM_X25519, kdf_id=kdf, aead_id=aead, psk=psk, psk_id=psk_id)
                info, aad, msg = os.urandom(20), os.urandom(7), os.urandom(100)
                P_skr = suite.kem.deserialize_private_key(skr)
                P_pkr = suite.kem.deserialize_public_key(pkr)
                P_sks = suite.kem.deserialize_private_key(sks) if auth else None
                P_pks = suite.kem.deserialize_public_key(pks) if auth else None
                # ours -> pyhpke
                ctx, enc = hpke.setup_sender(pkr, info, sk_s=sks if auth else None, **kw)
                cts = [ctx.seal(msg + bytes([i]), aad) for i in range(3)]
                rc = suite.create_recipient_context(enc, P_skr, info=info, pks=P_pks, psk=psk, psk_id=psk_id)
                if not ([rc.open(c, aad) for c in cts] == [msg + bytes([i]) for i in range(3)]):
                    raise SystemExit('check failed: [rc.open(c, aad) for c in cts] == [msg + bytes([i]) for i in')
                if not (rc.export(b"ctx", 42) == ctx.export(b"ctx", 42)):
                    raise SystemExit('check failed: rc.export(b"ctx", 42) == ctx.export(b"ctx", 42)')
                # pyhpke -> ours
                enc2, sc = suite.create_sender_context(P_pkr, info=info, sks=P_sks, psk=psk, psk_id=psk_id)
                c2 = sc.seal(msg, aad)
                r2 = hpke.setup_recipient(enc2, skr, info, pk_s=pks if auth else None, **kw)
                if not (r2.open(c2, aad) == msg and r2.export(b"e", 32) == sc.export(b"e", 32)):
                    raise SystemExit('check failed: r2.open(c2, aad) == msg and r2.export(b"e", 32) == sc.export')
                n += 1
    print(f"OK HPKE DHKEM-X25519: {n} suite/mode combinations interoperate with pyhpke both ways (incl. exporter)")


if __name__ == "__main__":
    run()
