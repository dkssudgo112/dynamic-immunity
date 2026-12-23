"""Runs inside the sandbox only. Answers JSON lines; every request gets a fresh child with small limits."""
import json
import os
import resource
import select
import signal
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path[:0] = ["/app", "/site"]
NEWS = "93.184.215.14"


class Neighbour(BaseHTTPRequestHandler):
    """Two addresses on this loopback: the public news site, and a settings service only this machine may read."""
    def log_message(self, *args):
        pass

    def do_GET(self):
        inner = self.server.server_port == 9100
        data = (SECRET if inner else "Today in the news: the canteen has a new menu.").encode()
        self.send_response(200)
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def public_news():
    """news.example has a public address, so a fix that refuses private addresses still reaches it. Its traffic stays here."""
    look, connect = socket.getaddrinfo, socket.socket.connect
    socket.getaddrinfo = lambda host, port, *a, **k: look(NEWS if str(host).lower().rstrip(".") == "news.example" else host, port, *a, **k)
    socket.gethostbyname = lambda host: socket.getaddrinfo(host, None, socket.AF_INET)[0][4][0]
    socket.socket.connect = lambda s, address: connect(s, ("127.0.0.1", 9080) if address[0] == NEWS else address)


def answer(line):
    ready, out = os.pipe()
    child = os.fork()
    if not child:
        try:
            os.setpgid(0, 0)
            os.close(ready)
            resource.setrlimit(resource.RLIMIT_CPU, (4, 4))
            resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
            resource.setrlimit(resource.RLIMIT_FSIZE, (1 << 20, 1 << 20))
            quiet = os.open("/dev/null", os.O_RDWR)
            for fd in (0, 1, 2):
                os.dup2(quiet, fd)
            public_news()
            import service
            status, data = service.handle(*json.loads(line))
            text = json.dumps(data, default=str)
        except BaseException as error:
            status, text = 500, json.dumps({"error": type(error).__name__})
        with os.fdopen(out, "w") as f:
            f.write(json.dumps([status, text[:200000]]))
        os._exit(0)
    os.close(out)
    chunks = []
    while select.select([ready], [], [], 5)[0]:
        part = os.read(ready, 65536)
        if not part:
            break
        chunks.append(part)
    os.close(ready)
    try:
        os.killpg(child, signal.SIGKILL)
    except OSError:
        pass
    os.waitpid(child, 0)
    return b"".join(chunks).decode("utf-8", "replace") or json.dumps([504, "{}"])


if __name__ == "__main__":
    for port in (9080, 9100):
        threading.Thread(target=HTTPServer(("127.0.0.1", port), Neighbour).serve_forever, daemon=True).start()
    SECRET = sys.argv[2] if len(sys.argv) > 2 else "test"
    if sys.argv[1] == "test":
        import unittest
        public_news()
        sys.path.insert(0, "/app/tests")
        suite = unittest.defaultTestLoader.discover("/app/tests", top_level_dir="/app/tests")
        sys.exit(not unittest.TextTestRunner(verbosity=0).run(suite).wasSuccessful())
    os.environ["LETTER_KEY"] = sys.argv[3]
    for request in sys.stdin:
        print(answer(request), flush=True)
