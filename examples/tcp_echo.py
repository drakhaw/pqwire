"""Mutually authenticated PQC channel over plain TCP (any custom protocol, IoT, RPC)."""

import asyncio

from pqwire import KeyRing, PrivateKey
from pqwire.transport.stream import connect, serve


async def main():
    server_key, client_key = PrivateKey.generate(), PrivateKey.generate()

    async def handle(stream):
        async for msg in stream:
            # peer_kid is set once the client's first record has authenticated
            print("server: message from client", stream.peer_kid.hex())
            await stream.send(msg.upper())

    server = await serve(handle, "127.0.0.1", 9000, server_key=server_key,
                         client_keys=KeyRing([client_key.public_key]), require_client_auth=True)
    async with server:
        s = await connect("127.0.0.1", 9000, server_key.public_key, client_key=client_key)
        await s.send(b"hello post-quantum world")
        print("client got:", await s.recv())
        await s.close()

asyncio.run(main())
