"""Add post-quantum protection to an existing WireGuard tunnel.

WireGuard's handshake is classical (X25519) but accepts a 32-byte PresharedKey
mixed into its key schedule. Run a hybrid PQC handshake out of band, export a
PSK from it on both ends, install it with `wg set`, repeat every 2 minutes.
(Same idea as Rosenpass.) Here both ends run in one process for illustration.
"""

import base64

from pqwire import Initiator, PrivateKey, Responder

server_key = PrivateKey.generate()

client = Initiator(server_key.public_key)          # on the WG client
server = Responder(server_key)                     # on the WG server
server.read(client.start())                        # msg1 over any channel (TCP, HTTPS...)
srv_session = server.session()
cli_session, _ = client.finish(server.write())     # msg2 back

psk_client = cli_session.export("wireguard-psk", 32)
psk_server = srv_session.export("wireguard-psk", 32)
if not (psk_client == psk_server):
    raise SystemExit('check failed: psk_client == psk_server')
psk = base64.b64encode(psk_client).decode()
print("install on both ends:")
print(f"  echo {psk} > /run/wg-psk && wg set wg0 peer <PEER_PUBKEY> preshared-key /run/wg-psk")
