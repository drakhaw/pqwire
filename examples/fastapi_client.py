"""Run the server first, then:  python examples/fastapi_client.py"""

import asyncio
from pathlib import Path

from pqwire import PublicKey
from pqwire.integrations.httpx_client import async_pqc_client, pqc_client

# Pin the server key from a trusted channel (config management, image, DNS+DNSSEC...).
server_key = PublicKey.from_text(Path("server.key.pub").read_text())

with pqc_client("http://127.0.0.1:8000", server_key) as c:
    print(c.post("/transfer", json={"to": "alice", "amount": 10}).json())
    print(c.get("/balance/alice").json())


async def main():
    async with async_pqc_client("http://127.0.0.1:8000", server_key, compress=True) as c:
        results = await asyncio.gather(*(c.get(f"/balance/user{i}") for i in range(20)))
        print(len(results), "concurrent requests over one PQC session")

asyncio.run(main())
