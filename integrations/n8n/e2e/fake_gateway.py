"""A stand-in for the euRedact gateway, for the n8n node's end-to-end run.

Finds a fixed list of names in whatever text it is sent, numbers people as the
gateway's resolver does (by surname), and records every request: path, the
headers the node must send, and the body (rules-engine#242).
"""
import json
from http.server import BaseHTTPRequestHandler, HTTPServer

NAMES = ["Bas Verhoeven", "Verhoeven", "Anna de Wit"]
#: Other things the model finds, by type.
FINDS = {"diabetes": "MEDICAL_CONDITION"}
KEY = "erk_local_test_key"


class Handler(BaseHTTPRequestHandler):
    #: Every request, in order; shared by the handler instances.
    requests: list[dict] = []

    def _log(self, body):
        self.requests.append({
            "method": self.command, "path": self.path,
            "auth": self.headers.get("Authorization"),
            "client": self.headers.get("X-Euredact-Client"),
            "sdk": self.headers.get("X-Euredact-SDK"),
            "idem": self.headers.get("Idempotency-Key"),
            "body": body,
        })

    def _send(self, status, payload):
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._log(None)
        if self.headers.get("Authorization") != f"Bearer {KEY}":
            return self._send(401, {"error": "invalid API key"})
        if self.path == "/v1/account":
            return self._send(200, {"workspace": "local test"})
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        self._log(body)
        if self.headers.get("Authorization") != f"Bearer {KEY}":
            return self._send(401, {"error": "invalid API key"})
        if self.path == "/v1/people/group":
            ids = {}
            return self._send(200, {"entity": [ids.setdefault(n.split()[-1], len(ids) + 1) for n in body["names"]]})
        if self.path != "/v1/redact":
            return self._send(404, {"error": "not found"})
        text, spans, taken = body["text"], [], []
        for name in NAMES:
            at = text.find(name)
            while at >= 0:
                end = at + len(name)
                if not any(s < end and at < e for s, e in taken):
                    taken.append((at, end))
                    # One person per surname, as the gateway's resolver groups them.
                    person = 1 if "Verhoeven" in name else 2
                    # The service counts code points.
                    cp = len(text[:at])
                    spans.append({"start": cp, "end": cp + len(name), "text": name,
                                  "type": "PERSON_NAME", "source": "model", "entity": person})
                at = text.find(name, at + 1)
        for value, type_ in FINDS.items():
            at = text.find(value)
            if at >= 0:
                cp = len(text[:at])
                spans.append({"start": cp, "end": cp + len(value), "text": value,
                              "type": type_, "source": "model"})
        self._send(200, {"job_id": "job-local", "status": "succeeded", "redacted_text": text,
                         "entities": spans, "unlocated": [], "model_version": "fake@local"})

    def log_message(self, *args):
        pass


def serve(port: int = 0) -> HTTPServer:
    """A server on 127.0.0.1; port 0 picks a free one."""
    return HTTPServer(("127.0.0.1", port), Handler)
