"""Offline CLI integration lab. The fixture answers only a synthetic challenge on numeric loopback."""
from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def exercise(root):
    key = secrets.token_urlsafe(32)
    env = {k: v for k, v in os.environ.items() if k.upper() in (
        "PATH", "PYTHONPATH", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "TMPDIR", "TMP", "TEMP",
        "PROGRAMFILES", "PROGRAMDATA", "COMSPEC", "HOME", "USERPROFILE", "PYTHONDONTWRITEBYTECODE")}
    env["LAB_WORKING_KEY"] = key
    env["LAB_EXHAUSTED_KEY"] = secrets.token_urlsafe(32)
    attempts = []

    class Endpoint(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            assert self.path == "/v1/chat/completions"
            data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            text = data["messages"][1]["content"]
            assert text.startswith("DI-") and data["model"] == "synthetic"
            auth = self.headers["Authorization"]
            if auth == "Bearer "+env["LAB_EXHAUSTED_KEY"]:
                attempts.append(429)
                self.send_response(429)
                self.end_headers()
                return
            assert auth == "Bearer "+key
            attempts.append(200)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps({"choices": [{"message": {"content": text}}],
                                         "usage": {"prompt_tokens": 24, "completion_tokens": 16}}).encode())

    def call(*args, code=0):
        result = subprocess.run([sys.executable, "-m", "dynamic_immunity", "--home", str(root), "ai", *args],
                                env=env, capture_output=True, timeout=30, check=False)
        assert result.returncode == code, (args[0], result.returncode)
        assert all(s.encode() not in result.stdout+result.stderr for s in (key, env["LAB_EXHAUSTED_KEY"]))
        return json.loads(result.stdout)

    with ThreadingHTTPServer(("127.0.0.1", 0), Endpoint) as api:
        thread = threading.Thread(target=api.serve_forever, args=(.01,), daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{api.server_port}/v1"
            result = call("add", "lab", "--provider", "custom", "--url", url, "--mode", "local",
                          "--model", "synthetic", "--auth", "env:LAB_EXHAUSTED_KEY", "--auth", "env:LAB_WORKING_KEY",
                          "--roles", "investigate,research", "--max-output-tokens", "128",
                          "--flat-usd", "0.01", "--probe")
            assert result["test"]["state"] == "verified" and attempts == [429, 200]
            assert call("status")["providers"][0]["state"] == "verified"
            assert call("policy", "--daily-usd", "0.02")["state"] == "saved"
            call("test", "lab", code=2)
            costs = call("usage")
            assert costs["calls"] == 2 and costs["cost_usd"] == .02 and costs["denied"] == {"daily_usd": 1}
            call("off")
            call("test", "lab", code=2)
            assert attempts == [429, 200]
        finally:
            api.shutdown()
            thread.join(2)
    for path in root.iterdir():
        if path.is_file():
            raw = path.read_bytes()
            assert key.encode() not in raw and env["LAB_EXHAUSTED_KEY"].encode() not in raw
    return {"scope": "separate CLI processes, loopback mock, synthetic key refs and estimated prices",
            "http_statuses": attempts, "verified_after_rotation": True, "secrets_in_installation_files": False,
            "attempts": costs["calls"], "budgeted_usd": costs["cost_usd"], "extra_requests_after_cap_or_shutdown": 0}


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        print(json.dumps(exercise(Path(folder).resolve()), indent=2, sort_keys=True))
