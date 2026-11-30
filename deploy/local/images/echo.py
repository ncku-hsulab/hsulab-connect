# DEV ONLY. The public-route upstream of the e2e stack: it answers every GET with the request headers as
# JSON, so the harness can check what the relay forwarded (X-HsuLab-Route must be gone).
import http.server
import json
import sys


class Echo(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"path": self.path, "headers": dict(self.headers.items())}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


port = int(sys.argv[1]) if len(sys.argv) > 1 else 8889
http.server.ThreadingHTTPServer(("0.0.0.0", port), Echo).serve_forever()
