"""Production-style FastAPI setup: several workers, shared replay cache and
rotating ticket keys, key from a secrets manager, signed key manifest.

    export PQC_SERVER_KEY=file:/run/secrets/pqc_server_key   # mounted secret
    export REDIS_URL=redis://redis:6379/0
    # Ticket keys decrypt live sessions: keep them in a Redis without persistence
    # (no RDB/AOF) that only the API workers can read. Can be a separate instance:
    export PQC_TICKET_REDIS_URL=redis://redis-tickets:6379/0
    uvicorn deploy.multi_worker_server:app --workers 8 --proxy-headers

Put deploy/nginx-hybrid-tls.conf in front.
"""

import os
from pathlib import Path

import redis
from fastapi import FastAPI

from pqwire import PrivateKey
from pqwire.http import HTTPServerCrypto, RedisReplayCache, RedisTicketKeys
from pqwire.integrations.fastapi import PQCMiddleware

key = PrivateKey.from_env("PQC_SERVER_KEY")
manifest_path = Path(os.environ.get("PQC_MANIFEST", "/run/secrets/pqc_keys.manifest"))

crypto = HTTPServerCrypto(
    key,
    replay_cache=RedisReplayCache(redis.Redis.from_url(os.environ["REDIS_URL"])),  # shared by all workers
    # Random ticket keys shared by all workers, rotated every 15 min and dropped after 30 min,
    # so recorded HTTP traffic stays safe even if the server key leaks later.
    ticket_keys=RedisTicketKeys(
        redis.Redis.from_url(os.environ.get("PQC_TICKET_REDIS_URL", os.environ["REDIS_URL"])),
        rotate_every=900, max_ticket_ttl=900),
    ticket_ttl=900,             # 15 min sessions
    max_skew=30,                # +-30 s request timestamps
    require_forward_secrecy=True,
    pad_to=256,                 # hide exact response sizes
    manifest=manifest_path.read_bytes() if manifest_path.exists() else None,
)

app = FastAPI()
# the host names this service answers to: requests bound to any other host are refused
app.add_middleware(PQCMiddleware, crypto=crypto,
                   allowed_authorities=os.environ.get("PQC_AUTHORITIES", "api.example.com").split(","))
