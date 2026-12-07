"""Minimal point-to-point VPN over a Linux TUN device (needs root / CAP_NET_ADMIN).

Server (10.66.0.1):
    sudo python examples/udp_vpn_tun.py server 0.0.0.0:51900
    sudo ip addr add 10.66.0.1/24 dev pqc0 && sudo ip link set pqc0 mtu 1420 up

Client (10.66.0.2):
    sudo python examples/udp_vpn_tun.py client SERVER_IP:51900
    sudo ip addr add 10.66.0.2/24 dev pqc0 && sudo ip link set pqc0 mtu 1420 up
    ping 10.66.0.1

Keys: server.key on the server; server.key.pub + client.key on the client;
client.key.pub on the server (mutual authentication).
MTU 1420 = 1500 - 20 (IPv4) - 8 (UDP) - 26 (PQC data overhead) - margin, as WireGuard.
Re-handshakes every 2 minutes for fresh post-quantum forward secrecy: the server erases
a client's older session `rekey_grace` seconds after the new one is confirmed.
This is a demonstration for ONE client, not a hardened VPN. Like WireGuard's AllowedIPs, each
side only accepts tunnel packets whose inner source address is the other end's tunnel IP,
and only sends packets addressed to it (IPv4 only). Supporting more clients needs a peer
table keyed by tunnel IP.
"""

import asyncio
from pathlib import Path
import fcntl
import os
import struct
import sys

from pqwire import KeyRing, PrivateKey, PublicKey
from pqwire.transport.udp import UDPEndpoint

TUNSETIFF, IFF_TUN, IFF_NO_PI = 0x400454CA, 0x0001, 0x1000
SERVER_IP, CLIENT_IP = "10.66.0.1", "10.66.0.2"


def _ipv4(packet: bytes, offset: int) -> str | None:
    if len(packet) < 20 or packet[0] >> 4 != 4:
        return None
    return ".".join(str(b) for b in packet[offset:offset + 4])


def open_tun(name: str = "pqc0") -> int:
    fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
    fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH", name.encode(), IFF_TUN | IFF_NO_PI))
    return fd


async def run(mode: str, addr: str):
    host, port = addr.rsplit(":", 1)
    host = host.strip("[]")                   # [2001:db8::1]:51900
    loop = asyncio.get_running_loop()
    tun = open_tun()
    state = {"peer": None}
    remote_ip = CLIENT_IP if mode == "server" else SERVER_IP

    def on_data(peer, packet):
        if _ipv4(packet, 12) != remote_ip:
            return                      # inner source not allowed for this peer: drop
        state["peer"] = peer            # also follows client roaming
        os.write(tun, packet)

    def on_tun():
        packet = os.read(tun, 65535)
        peer = state["peer"]
        if peer is None or peer.closed or _ipv4(packet, 16) != remote_ip:  # route only to the peer's IP
            return
        try:
            peer.send(packet)
        except Exception as e:                # session expired between checks: wait for the next one
            print("send failed:", e)

    if mode == "server":
        ep = await UDPEndpoint.create((host or "0.0.0.0", int(port)), server_keys=PrivateKey.load("server.key"),  # nosec B104
                                      client_keys=KeyRing([PublicKey.from_text(Path("client.key.pub").read_text())]),
                                      require_client_auth=True, require_forward_secrecy=True,
                                      on_data=on_data, on_peer=lambda p: state.update(peer=p))
        loop.add_reader(tun, on_tun)
        print("listening on", addr)
        await asyncio.Event().wait()
    else:
        local = ("::", 0) if ":" in host else ("0.0.0.0", 0)  # nosec B104
        ep = await UDPEndpoint.create(local, on_data=on_data)
        server_pk = PublicKey.from_text(Path("server.key.pub").read_text())
        client_sk = PrivateKey.load("client.key")
        loop.add_reader(tun, on_tun)
        backoff = 1.0
        while True:
            old = state["peer"]
            try:
                # keepalive: the server keeps the session and we notice if it goes away
                new = await ep.connect((host, int(port)), server_pk, client_key=client_sk, keepalive=25)
            except (OSError, asyncio.TimeoutError, Exception) as e:  # retry with backoff
                print(f"handshake failed ({e}); retrying in {backoff:.0f} s")
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, 60)
                continue
            backoff = 1.0
            state["peer"] = new
            if old:
                ep.remove_peer(old)
            print("tunnel up, session", new.session.handshake_hash[:6].hex())
            await asyncio.sleep(120)


if __name__ == "__main__":
    asyncio.run(run(sys.argv[1], sys.argv[2]))
