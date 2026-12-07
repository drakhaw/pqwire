"""Run:  uvicorn examples.fastapi_server:app --workers 4
Workers share server.key, so stateless tickets work on every worker.
For replay protection across workers pass RedisReplayCache(redis.Redis()).
"""

from fastapi import FastAPI, Request
from pydantic import BaseModel

from pqwire import PrivateKey
from pqwire.http import HTTPServerCrypto
from pqwire.integrations.fastapi import PQCMiddleware, pqc_context

key = PrivateKey.load_or_create("server.key")
print(f"server key id {key.kid.hex()} (clients pin this)")

app = FastAPI()
app.add_middleware(PQCMiddleware, crypto=HTTPServerCrypto(key, ticket_ttl=3600))


class Transfer(BaseModel):
    to: str
    amount: float


@app.post("/transfer")
async def transfer(t: Transfer, request: Request):
    ctx = pqc_context(request)  # authenticated session info
    return {"status": "ok", "to": t.to, "amount": t.amount, "client": ctx.client_id}


@app.get("/balance/{account}")
async def balance(account: str):
    return {"account": account, "balance": 1234.56}
