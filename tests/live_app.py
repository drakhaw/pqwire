"""Small app used by live interop tests (TypeScript client, WSGI etc.)."""
import asyncio
import os

from fastapi import FastAPI, Request, Response
from fastapi.responses import StreamingResponse

from pqwire import KeyRing, PrivateKey, PublicKey
from pqwire.http import HTTPServerCrypto
from pqwire.integrations.fastapi import PQCMiddleware, pqc_context

SERVER = PrivateKey.from_text(os.environ["PQC_TEST_SERVER_KEY"])
clients = os.environ.get("PQC_TEST_CLIENT_PUB")
app = FastAPI()
app.add_middleware(PQCMiddleware, crypto=HTTPServerCrypto(
    SERVER, client_keys=KeyRing([PublicKey.from_text(clients)]) if clients else None,
    require_client_auth=bool(clients)))


@app.post("/echo")
async def echo(data: dict, request: Request, q: str = ""):
    return {"got": data, "auth": request.headers.get("authorization"), "q": q,
            "client": pqc_context(request).client_id}


@app.get("/items/{item}")
async def item(item: str):
    return {"item": item}


@app.delete("/thing", status_code=204)
async def thing():
    return Response(status_code=204)


@app.post("/login")
async def login():
    r = Response('{"ok":true}', media_type="application/json")
    r.set_cookie("session", "s3cr3t")
    return r


@app.get("/sse")
async def sse():
    async def gen():
        for i in range(3):
            yield f"data: tick {i}\n\n".encode()
            await asyncio.sleep(0.3)
    return StreamingResponse(gen(), media_type="text/event-stream")
