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
    #: Markers in the text that change the answer, for the transport's paths:
    #: "[[slow]]" answers 202 and the job, polled, is still running once;
    #: "[[busy]]" answers 429 once per text.
    jobs: dict[str, dict] = {}
    polled: set[str] = set()
    busy_seen: set[str] = set()

    def _log(self, body):
        self.requests.append({
            "method": self.command, "path": self.path,
            "auth": self.headers.get("Authorization"),
            "client": self.headers.get("X-Euredact-Client"),
            "sdk": self.headers.get("X-Euredact-SDK"),
            "idem": self.headers.get("Idempotency-Key"),
            "body": body,
        })

    def _send(self, status, payload, headers=None):
        data = json.dumps(payload).encode()
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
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
        if self.path.startswith("/v1/jobs/") and self.path[9:] in self.jobs:
            job = self.path[9:]
            if job not in self.polled:
                self.polled.add(job)
                return self._send(200, {"job_id": job, "status": "running"})
            return self._send(200, self.jobs[job])
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        self._log(body)
        if self.headers.get("Authorization") != f"Bearer {KEY}":
            return self._send(401, {"error": "invalid API key"})
        if self.path == "/v1/people/group":
            # With `parts` and `groups` (rules-engine#247), one row per (part,
            # name), aligned, as the gateway validates them; the numbers are
            # still by surname.
            parts, groups = body.get("parts"), body.get("groups")
            if (parts is None) != (groups is None) or (
                    parts is not None and not len(parts) == len(groups) == len(body["names"])):
                return self._send(422, {"error": "parts and groups must have one entry per name"})
            ids = {}
            return self._send(200, {"entity": [ids.setdefault(n.split()[-1], len(ids) + 1) for n in body["names"]]})
        if self.path != "/v1/redact":
            return self._send(404, {"error": "not found"})
        # euredact-inference#470: `countries_inferred` must be a boolean, and an
        # answer to a request without a country says which it inferred.
        if "countries_inferred" in body and not isinstance(body["countries_inferred"], bool):
            return self._send(422, {"error": "countries_inferred must be a boolean"})
        named = body.get("country") or body.get("countries")
        if "[[busy]]" in body["text"] and body["text"] not in self.busy_seen:
            self.busy_seen.add(body["text"])
            return self._send(429, {"error": "rate limited"}, {"Retry-After": "0"})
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
        answer = {"job_id": "job-local", "status": "succeeded", "redacted_text": text,
                  "entities": spans, "unlocated": [], "model_version": "fake@local",
                  **({} if named else {"inferred_countries": []})}
        if "[[slow]]" in text:
            job = f"job-{len(self.jobs) + 1}"
            self.jobs[job] = {**answer, "job_id": job}
            return self._send(202, {"job_id": job}, {"Location": f"/v1/jobs/{job}"})
        self._send(200, answer)

    def log_message(self, *args):
        pass


def serve(port: int = 0) -> HTTPServer:
    """A server on 127.0.0.1; port 0 picks a free one."""
    return HTTPServer(("127.0.0.1", port), Handler)
