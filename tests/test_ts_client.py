"""Run the TypeScript client against a live uvicorn server (anonymous and mutual auth)."""
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

from pqwire import PrivateKey

ROOT = Path(__file__).resolve().parent.parent
TS = ROOT / "clients" / "typescript"
pytestmark = pytest.mark.skipif(shutil.which("node") is None or not (TS / "dist" / "index.js").exists(),
                                reason="node and a built TS client (npm ci && npm run build) needed")


def _serve(env):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    p = subprocess.Popen([sys.executable, "-m", "uvicorn", "live_app:app", "--port", str(port), "--log-level",
                          "warning"], cwd=ROOT / "tests", env={**os.environ, **env})
    url = f"http://127.0.0.1:{port}"
    for _ in range(100):
        # Wait for a real HTTP answer: a bare TCP connect can succeed before uvicorn serves
        # (some sandboxes accept loopback connections early), which made this test flaky.
        try:
            with urllib.request.urlopen(url + "/pqc/keys", timeout=0.5) as r:  # nosec B310
                if r.status == 200:
                    return p, url
        except OSError:
            pass
        time.sleep(0.1)
    p.kill()
    raise RuntimeError("server did not start")


@pytest.mark.parametrize("mutual", [False, True])
def test_typescript_client_live(mutual):
    server = PrivateKey.generate()
    client = PrivateKey.generate() if mutual else None
    env = {"PQC_TEST_SERVER_KEY": server.to_text()}
    if client:
        env["PQC_TEST_CLIENT_PUB"] = client.public_key.to_text()
    proc, url = _serve(env)
    try:
        nenv = {**os.environ, "PQC_URL": url, "PQC_PUBKEY": server.public_key.to_text()}
        if client:
            nenv["PQC_CLIENT_KEY"] = client.to_text()
        r = subprocess.run(["node", "--test", "--test-reporter=tap", "test/live.test.mjs"], cwd=TS, env=nenv,
                           capture_output=True, text=True, timeout=60)
        assert r.returncode == 0 and "# fail 0" in r.stdout and "# skipped 0" in r.stdout, r.stdout + r.stderr
    finally:
        proc.terminate()
        proc.wait(5)
