"""pqwire-keygen: create or inspect hybrid key files.

    pqwire-keygen server.key                      # X25519+ML-KEM-768
    pqwire-keygen client.key --kem p256-mlkem768
    pqwire-keygen --show server.key.pub
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from .keys import PrivateKey, PublicKey
from .suites import KEMS, KEMId

_KEMS = {"xwing": KEMId.X25519_MLKEM768, "x25519-mlkem768": KEMId.X25519_MLKEM768,
         "p384-mlkem1024": KEMId.P384_MLKEM1024, "p256-mlkem768": KEMId.P256_MLKEM768}


def _passphrase(prompt: str = "Key passphrase: ") -> str:
    import getpass

    from .keys import passphrase_from_env
    env = passphrase_from_env()
    if env:
        return env
    try:
        return getpass.getpass(prompt)
    except EOFError:
        raise ValueError("passphrase needed: set PQC_KEY_PASSPHRASE or run in a terminal") from None


def _new_passphrase() -> str:
    import getpass

    from .keys import passphrase_from_env
    env = passphrase_from_env()
    if env:
        return env
    try:
        a, b = getpass.getpass("New passphrase: "), getpass.getpass("Repeat: ")
    except EOFError:
        raise ValueError("passphrase needed: set PQC_KEY_PASSPHRASE or run in a terminal") from None
    if a != b or not a:
        raise SystemExit("passphrases differ or are empty")
    return a


def _cli(prog: str):
    """Turn expected failures into one line on stderr and exit code 1 (no tracebacks)."""
    import functools

    from ._util import PQCError

    def wrap(fn):
        @functools.wraps(fn)
        def run(argv=None) -> int:
            try:
                return fn(argv)
            except (PQCError, ValueError, OSError, KeyError, EOFError) as e:
                print(f"{prog}: {e}", file=sys.stderr)
                return 1
            except KeyboardInterrupt:
                return 130
        return run
    return wrap


def load_signing(path: str):
    """Load a manifest signing key, asking for the passphrase only if it is encrypted."""
    from .keyfile import is_encrypted
    from .manifest import SigningPrivateKey
    text = Path(path).read_text()
    return SigningPrivateKey.from_text(text, _passphrase("Anchor passphrase: ") if is_encrypted(text) else None)


def load_private(path: str) -> PrivateKey:
    """Load a key file, asking for the passphrase only if it is encrypted."""
    from .keyfile import is_encrypted
    text = Path(path).read_text()
    return PrivateKey.from_text(text, _passphrase() if is_encrypted(text) else None)


@_cli("pqwire-keygen")
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="pqwire-keygen", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("path")
    ap.add_argument("--kem", choices=sorted(_KEMS), default="xwing")
    ap.add_argument("--show", action="store_true", help="print key id and sizes of an existing key")
    ap.add_argument("--force", action="store_true", help="overwrite an existing private key")
    ap.add_argument("--encrypt", action="store_true",
                    help="protect the private key with a passphrase (Argon2id); prompts, or reads "
                         "PQC_KEY_PASSPHRASE")
    a = ap.parse_args(argv)
    p = Path(a.path)
    if a.show:
        text = p.read_text()
        pk = (PublicKey.from_text(text) if text.startswith("pqch-pk1.") else load_private(str(p)).public_key)
        print(f"kem        {KEMS[pk.kem_id].name}\nkid        {pk.kid.hex()}\n"
              f"public key {len(pk.raw)} bytes\nciphertext {KEMS[pk.kem_id].ct_len} bytes")
        return 0
    pub = p.with_suffix(p.suffix + ".pub")
    if not a.force and (os.path.lexists(p) or os.path.lexists(pub)):
        print(f"{p if os.path.lexists(p) else pub} exists (use --force)", file=sys.stderr)
        return 1
    sk = PrivateKey.generate(_KEMS[a.kem])
    sk.save(p, _new_passphrase() if a.encrypt else None, overwrite=a.force)
    print(f"wrote {p} (mode 600) and {p}.pub\nkid {sk.kid.hex()}  <- pin this fingerprint in clients")
    return 0


if __name__ == "__main__":
    sys.exit(main())


@_cli("pqwire-manifest")
def manifest_main(argv=None) -> int:
    """pqwire-manifest: offline trust anchor and signed key manifests.

    pqwire-manifest anchor anchor.key                       # once, on an offline machine
    pqwire-manifest sign anchor.key keys.manifest server.key.pub [next.key.pub] --days 30
    pqwire-manifest verify anchor.key.pub keys.manifest
    """
    from .manifest import SigningPrivateKey, SigningPublicKey, build_manifest, verify_manifest

    ap = argparse.ArgumentParser(prog="pqwire-manifest", description=manifest_main.__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("anchor")
    a.add_argument("path")
    a.add_argument("--encrypt", action="store_true",
                   help="protect the anchor with a passphrase (prompts, or PQC_KEY_PASSPHRASE)")
    s = sub.add_parser("sign")
    s.add_argument("anchor")
    s.add_argument("out")
    s.add_argument("keys", nargs="+")
    s.add_argument("--days", type=float, default=30, help="validity, at most 400 days")
    s.add_argument("--serial", type=int, default=None,
                   help="must grow with every manifest (default: current unix time)")
    s.add_argument("--service", default="", help="label clients can require (fetch_server_key service=)")
    s.add_argument("--force", action="store_true", help="overwrite an existing output file")
    v = sub.add_parser("verify")
    v.add_argument("anchor_pub")
    v.add_argument("manifest")
    args = ap.parse_args(argv)

    if args.cmd == "anchor":
        p = Path(args.path)
        if os.path.lexists(p) or os.path.lexists(p.with_suffix(p.suffix + ".pub")):
            print(f"{p} exists", file=sys.stderr)
            return 1
        SigningPrivateKey.generate().save(p, _new_passphrase() if args.encrypt else None)
        print(f"wrote {p} (keep OFFLINE) and {p}.pub (ship to every client)")
    elif args.cmd == "sign":
        signer = load_signing(args.anchor)
        keys = [PublicKey.from_text(Path(k).read_text()) for k in args.keys]
        try:
            blob = build_manifest(signer, keys, valid_days=args.days, serial=args.serial,
                                  service=args.service)
        except ValueError as e:
            print(f"pqwire-manifest: {e}", file=sys.stderr)
            return 1
        from ._files import atomic_write
        atomic_write(args.out, blob, mode=0o644, overwrite=args.force)
        print(f"wrote {args.out}: {len(keys)} key(s), valid {args.days:g} days")
    else:
        m = verify_manifest(SigningPublicKey.load(args.anchor_pub), Path(args.manifest).read_bytes())
        import datetime as dt
        exp = dt.datetime.fromtimestamp(m.expires, dt.timezone.utc).isoformat()
        print(f"valid until {exp}, serial {m.serial}" + (f", service {m.service!r}" if m.service else ""))
        for k in m.keys:
            print(f"  {k.kid.hex()}  {KEMS[k.kem_id].name}")
    return 0


@_cli("pqwire-encrypt")
def encrypt_main(argv=None) -> int:
    """pqwire-encrypt: encrypt a file to a public key (chunked, any size).

    pqwire-encrypt server.key.pub backup.tar backup.tar.pqc
    pqwire-encrypt server.key.pub - out.pqc < data        (stdin)
    """
    ap = argparse.ArgumentParser(prog="pqwire-encrypt", description=encrypt_main.__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("public_key")
    ap.add_argument("input")
    ap.add_argument("output")
    ap.add_argument("--info", default="", help="context string; must match on decrypt")
    ap.add_argument("--chacha", action="store_true", help="ChaCha20-Poly1305 instead of AES-256-GCM")
    ap.add_argument("--force", action="store_true", help="overwrite an existing output file")
    a = ap.parse_args(argv)
    from ._files import atomic_output
    from .sealed import _refuse_same_file, seal_stream
    from .suites import AEADId
    try:
        if a.input != "-":
            _refuse_same_file(a.input, a.output)
        if os.path.lexists(a.output) and not a.force:
            raise FileExistsError(f"{a.output} exists (use --force)")
        pk = PublicKey.from_text(Path(a.public_key).read_text())
        src = sys.stdin.buffer if a.input == "-" else open(a.input, "rb")
        # written to a temp file and renamed when complete: no partial or clobbered output
        with src, atomic_output(a.output, mode=0o644, overwrite=a.force) as dst:
            n = seal_stream(pk, src, dst, info=a.info.encode(),
                            aead=AEADId.CHACHA20_POLY1305 if a.chacha else AEADId.AES256_GCM)
    except (OSError, ValueError) as e:
        print(f"pqwire-encrypt: {e}", file=sys.stderr)
        return 1
    print(f"wrote {a.output} ({n} bytes) for key {pk.kid.hex()}", file=sys.stderr)
    return 0


@_cli("pqwire-decrypt")
def decrypt_main(argv=None) -> int:
    """pqwire-decrypt: decrypt a pqwire-encrypt file. Output appears only if fully authentic.

    pqwire-decrypt server.key backup.tar.pqc backup.tar
    """
    ap = argparse.ArgumentParser(prog="pqwire-decrypt", description=decrypt_main.__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("private_key")
    ap.add_argument("input")
    ap.add_argument("output")
    ap.add_argument("--info", default="")
    ap.add_argument("--force", action="store_true", help="overwrite an existing output file")
    a = ap.parse_args(argv)
    from ._util import DecryptError
    from .sealed import open_file
    if os.path.lexists(a.output) and not a.force:
        print(f"pqwire-decrypt: {a.output} exists (use --force)", file=sys.stderr)
        return 1
    try:
        n = open_file(load_private(a.private_key), a.input, a.output, info=a.info.encode(),
                      overwrite=a.force)
    except DecryptError as e:
        print(f"decryption failed: {e}", file=sys.stderr)
        return 1
    print(f"wrote {a.output} ({n} bytes)", file=sys.stderr)
    return 0
