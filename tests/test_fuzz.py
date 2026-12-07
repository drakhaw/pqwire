"""Fuzz every parser that sees attacker-controlled bytes.

Contract: malformed input may only raise PQCError (or a subclass). Any other
exception (IndexError, struct.error, ValueError...) is a bug: it can crash a
server loop or leak which check failed.
"""

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from pqwire import Initiator, KeyRing, PQCError, PrivateKey, Responder, open_sealed, seal
from pqwire.http import HTTPClientCrypto, HTTPServerCrypto
from pqwire.record import DatagramOpener, StreamOpener

SK = PrivateKey.generate()
CK = PrivateKey.generate()
FUZZ = settings(max_examples=int(__import__("os").environ.get("FUZZ_EXAMPLES", 300)), deadline=None, suppress_health_check=list(HealthCheck))


def _session_pair():
    i = Initiator(SK.public_key)
    r = Responder(SK)
    r.read(i.start())
    s = r.session()
    c, _ = i.finish(r.write())
    return c, s


C, S = _session_pair()
MSG1 = Initiator(SK.public_key, client_key=CK).start(b"payload")
SEALED = seal(SK.public_key, b"hello world" * 30, compress=True)


def mutate(base: bytes):
    """Strategy: flip bytes, truncate, extend or splice a valid message."""
    return st.one_of(
        st.binary(max_size=4096),
        st.tuples(st.integers(0, len(base) - 1), st.integers(1, 255)).map(
            lambda t: base[:t[0]] + bytes([base[t[0]] ^ t[1]]) + base[t[0] + 1:]),
        st.integers(0, len(base)).map(lambda n: base[:n]),
        st.binary(min_size=1, max_size=64).map(lambda b: base + b),
    )


def only_pqc_errors(fn, *a, **kw):
    try:
        fn(*a, **kw)
    except PQCError:
        pass


@FUZZ
@given(mutate(MSG1))
def test_fuzz_responder_read(data):
    r = Responder(SK, client_keys=KeyRing([CK.public_key]))
    only_pqc_errors(r.read, data)


@FUZZ
@given(st.binary(max_size=4096))
def test_fuzz_initiator_finish(data):
    i = Initiator(SK.public_key)
    i.start()
    only_pqc_errors(i.finish, data)


@FUZZ
@given(mutate(SEALED))
def test_fuzz_open_sealed(data):
    only_pqc_errors(open_sealed, SK, data)


C_TX, _ = C.stream()
C2, S2 = _session_pair()
C2_DTX, _ = C2.datagram(send_header=b"\x04abcd")


@FUZZ
@given(mutate(C_TX.seal(b"x" * 300, compress=True)))
def test_fuzz_stream_open(data):
    only_pqc_errors(StreamOpener(S.suite, S.recv_secret).open, data)


@FUZZ
@given(mutate(C2_DTX.seal(b"y" * 100)))
def test_fuzz_datagram_open(data):
    only_pqc_errors(DatagramOpener(S2.suite, S2.recv_secret, 5).open, data)


_SRV = HTTPServerCrypto(SK)
_CLI = HTTPClientCrypto(SK.public_key)
_CLI.handshake_complete(_SRV.handshake(_CLI.handshake_request()))
_H, _BODY, _ = _CLI.seal_request("POST", "/x", b'{"a":1}', "application/json")


@FUZZ
@given(st.text(max_size=200), st.text(max_size=80), mutate(_BODY))
def test_fuzz_http_open_request(ticket, msg, body):
    only_pqc_errors(_SRV.open_request, ticket=ticket, msg=msg, method="POST", target="/x", body=body)


@FUZZ
@given(mutate(_BODY))
def test_fuzz_http_body_with_valid_headers(body):
    # fresh server so the replay cache does not mask decrypt paths
    srv = HTTPServerCrypto(SK)
    only_pqc_errors(srv.open_request, ticket=_H["x-pqc-ticket"], msg=_H["x-pqc-msg"],
                    method="POST", target="/x", body=body)


@FUZZ
@given(st.binary(max_size=3000))
def test_fuzz_http_handshake(data):
    only_pqc_errors(_SRV.handshake, data)


@pytest.mark.parametrize("kind", [0x01, 0x02, 0x04, 0x05, 0xFF])
def test_fuzz_udp_endpoint_never_raises(kind):
    from hypothesis import given as g

    from pqwire.transport.udp import UDPEndpoint

    ep = UDPEndpoint(server_keys=SK)

    class _T:
        def sendto(self, *a):
            pass

    ep.transport = _T()

    @FUZZ
    @g(st.binary(max_size=1500))
    def run(data):
        ep.datagram_received(bytes([kind]) + data, ("1.2.3.4", 5))  # must never raise

    run()


# ---- parsers added with the hardening features
from pqwire.http import ResponseStreamOpener, _decode_inner, FLAG_HEADERS  # noqa: E402
from pqwire.manifest import SigningPrivateKey, build_manifest, verify_manifest  # noqa: E402

_ANCHOR = SigningPrivateKey.generate()
_MANIFEST = build_manifest(_ANCHOR, [SK.public_key])


@FUZZ
@given(st.binary(max_size=600))
def test_fuzz_inner_message(data):
    only_pqc_errors(_decode_inner, FLAG_HEADERS, data)


@FUZZ
@given(st.lists(st.binary(max_size=300), max_size=6))
def test_fuzz_response_stream(chunks):
    _, _, pending = _CLI.seal_request("GET", "/s")
    o = ResponseStreamOpener(pending, 200)

    def run():
        for ch in chunks:
            o.feed(ch)
        o.finish()

    only_pqc_errors(run)


@FUZZ
@given(mutate(_MANIFEST))
def test_fuzz_manifest(data):
    only_pqc_errors(verify_manifest, _ANCHOR.public_key, data)


# ---- v0.3 parsers
import io as _io  # noqa: E402

from pqwire.handshake import parse_reject  # noqa: E402
from pqwire.keyfile import decrypt_text  # noqa: E402
from pqwire.sealed import open_stream, seal_bytes_stream  # noqa: E402

_STREAM = seal_bytes_stream(SK.public_key, b"z" * 3000, chunk_log2=10)


@FUZZ
@given(mutate(_STREAM))
def test_fuzz_open_stream(data):
    only_pqc_errors(open_stream, SK, _io.BytesIO(data), _io.BytesIO())


@FUZZ
@given(st.binary(max_size=64))
def test_fuzz_reject_parser(data):
    e = parse_reject(b"\x7f" + data)
    assert isinstance(e, PQCError)


@settings(max_examples=50, deadline=None)
@given(st.binary(max_size=120))
def test_fuzz_keyfile(data):
    from pqwire._util import b64e
    only_pqc_errors(decrypt_text, "pqch-enc1." + b64e(data), "pw")


@FUZZ
@given(st.binary(min_size=1, max_size=40))
def test_fuzz_hpke_open(data):
    from pqwire import hpke
    sk, pk = hpke.generate_key_pair()
    enc, ct = hpke.seal(pk, b"m")
    only_pqc_errors(hpke.open, sk, enc, data)
    only_pqc_errors(hpke.open, sk, bytes(1120), ct)
