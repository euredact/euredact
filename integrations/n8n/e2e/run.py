#!/usr/bin/env python3
"""The n8n node in a real n8n, end to end (rules-engine#242).

Builds and packs the node, installs it into a throwaway n8n home the way n8n
installs a community package (~/.n8n/nodes/node_modules), starts a fake
euRedact gateway on 127.0.0.1, imports a credential and four workflows, runs
each with `n8n execute` in n8n's Docker image, and asserts the output:

  1. rules   Redact with reversible tokens, an "LLM" step, Restore
  2. rules   Detect, then Redact with partial masking and a mask character
  3. cloud   Redact with the same token in every item, Restore
  4. cloud   a wrong API key, with the node set to continue on error
  5. rules   Check: items routed to Found / Not Found
  6. cloud   Check for special categories (GDPR Art. 9 and 10)

and then starts n8n as a server and has it test both credentials, as the
editor's Test button does (GET /v1/account with the key).

    python3 e2e/run.py [--image docker.n8n.io/n8nio/n8n:2.50.7] [--keep]

Needs Docker and npm. Nothing leaves this machine: the gateway is local.
"""

from __future__ import annotations

import argparse
import http.cookiejar
import json
import os
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import fake_gateway  # noqa: E402

EU = "n8n-nodes-euredact.euredact"
KEY = fake_gateway.KEY
TICKETS = [
    "Klant Jan Jansen, IBAN NL91 ABNA 0417 1643 00, mail jan.jansen@example.nl, belt over factuur.",
    "Bel terug op 06 12345678, BSN 111222333.",
    "Geen persoonsgegevens in dit bericht.",
]
MAILS = [
    "Bas Verhoeven (IBAN NL91 ABNA 0417 1643 00) schreef: Verhoeven komt dinsdag.",
    "Anna de Wit belde voor Bas Verhoeven, mail bas@example.nl.",
]
NOTES = [
    "Bas Verhoeven heeft diabetes en komt later.",
    "Anna de Wit komt om tien uur.",
]
LLM = 'return { json: { output: "Antwoord: " + $json.redacted } };'


def node(id_, name, type_, params, x, version=1, **extra):
    return {"id": id_, "name": name, "type": type_, "typeVersion": version,
            "position": [x, 0], "parameters": params, **extra}


def items_code(field, values):
    js = "return " + json.dumps([{"json": {"id": i + 1, field: v}} for i, v in enumerate(values)],
                                ensure_ascii=False) + ";"
    return node("c1", "Items", "n8n-nodes-base.code", {"jsCode": js}, 200, version=2)


def llm():
    return node("c2", "LLM", "n8n-nodes-base.code",
                {"jsCode": LLM, "mode": "runOnceForEachItem"}, 600, version=2)


def workflow(id_, nodes):
    names = [n["name"] for n in nodes]
    return {
        "id": id_, "name": id_, "active": False, "settings": {"executionOrder": "v1"},
        "nodes": [node("t", "Start", "n8n-nodes-base.manualTrigger", {}, 0), *nodes],
        "connections": {a: {"main": [[{"node": b, "type": "main", "index": 0}]]}
                        for a, b in zip(["Start", *names], names)},
    }


def restore(x):
    return node("r2", "Restore", EU, {"operation": "restore", "text": "={{ $json.output }}",
                                      "tokens": "={{ $('Redact').item.json.tokens }}",
                                      "options": {}}, x)


def workflows():
    cred = {"euredactApi": {"id": "eurLocal1", "name": "euRedact local"}}
    bad = {"euredactApi": {"id": "eurBad1", "name": "euRedact wrong key"}}
    return [
        workflow("e2eRules1", [
            items_code("ticket", TICKETS),
            node("r1", "Redact", EU, {"operation": "redact", "text": "={{ $json.ticket }}", "mode": "rules",
                                      "countries": "NL", "replacement": "token", "options": {}}, 400),
            llm(), restore(800)]),
        workflow("e2eRules2", [
            items_code("ticket", TICKETS),
            node("d1", "Detect", EU, {"operation": "detect", "text": "={{ $json.ticket }}", "mode": "rules",
                                      "countries": "NL", "options": {}}, 400),
            node("m1", "Mask", EU, {"operation": "redact", "text": "={{ $json.ticket }}", "mode": "rules",
                                    "countries": "NL", "replacement": "partial",
                                    "options": {"maskChar": "#"}}, 600)]),
        workflow("e2eCloud1", [
            items_code("mail", MAILS),
            node("r1", "Redact", EU, {"operation": "redact", "text": "={{ $json.mail }}", "mode": "cloud",
                                      "countries": "NL", "replacement": "token", "stableTokens": True,
                                      "options": {}}, 400, credentials=cred),
            llm(), restore(800)]),
        workflow("e2eRules3", [
            items_code("ticket", TICKETS),
            node("k1", "Check", EU, {"operation": "check", "text": "={{ $json.ticket }}", "mode": "rules",
                                     "countries": ["NL"], "lookFor": "all", "options": {}}, 400)]),
        workflow("e2eCloud3", [
            items_code("note", NOTES),
            node("k1", "Check", EU, {"operation": "check", "text": "={{ $json.note }}", "mode": "cloud",
                                     "countries": ["NL"], "lookFor": "special", "options": {}},
                 400, credentials=cred)]),
        workflow("e2eCloud2", [
            items_code("mail", MAILS),
            node("r1", "Redact", EU, {"operation": "redact", "text": "={{ $json.mail }}", "mode": "cloud",
                                      "countries": "NL", "replacement": "label", "options": {}},
                 400, credentials=bad, onError="continueRegularOutput")]),
    ]


def credentials(port):
    base = f"http://localhost:{port}"
    return [
        {"id": "eurLocal1", "name": "euRedact local", "type": "euredactApi",
         "data": {"apiKey": KEY, "tokenKey": "e2e-test-token-key-0123", "baseUrl": base}},
        {"id": "eurBad1", "name": "euRedact wrong key", "type": "euredactApi",
         "data": {"apiKey": "erk_wrong", "tokenKey": "", "baseUrl": base}},
    ]


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Runner:
    def __init__(self, image: str, work: Path):
        self.image, self.work = image, work

    def docker_args(self) -> list[str]:
        # Host networking, so n8n reaches the gateway on 127.0.0.1. The task
        # broker gets a port of its own: n8n's default 5679 clashes with any
        # other n8n on this machine.
        return ["--network", "host", "--user", f"{os.getuid()}:{os.getgid()}",
                "-e", "N8N_USER_FOLDER=/n8n", "-e", "N8N_DIAGNOSTICS_ENABLED=false",
                "-e", "N8N_RUNNERS_ENABLED=true", "-e", f"N8N_RUNNERS_BROKER_PORT={free_port()}",
                "-v", f"{self.work / 'home'}:/n8n", "-v", f"{self.work / 'in'}:/in:ro"]

    def n8n(self, *args: str) -> str:
        cmd = ["docker", "run", "--rm", *self.docker_args(), "--entrypoint", "n8n", self.image, *args]
        done = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        if done.returncode != 0:
            raise RuntimeError(f"n8n {' '.join(args)} failed:\n{done.stdout}\n{done.stderr}")
        return done.stdout

    def execute(self, workflow_id: str) -> dict:
        out = self.n8n("execute", f"--id={workflow_id}", "--rawOutput")
        return json.loads(out[out.index("\n{") + 1:])


class Server:
    """n8n's server, for what only it does: testing a credential, as the
    editor's Test button asks it to."""

    def __init__(self, runner: Runner):
        self.port = free_port()
        self.name = f"euredact-n8n-e2e-{self.port}"
        self.base = f"http://127.0.0.1:{self.port}"
        subprocess.run(["docker", "run", "-d", "--name", self.name, *runner.docker_args(),
                        "-e", f"N8N_PORT={self.port}", "-e", "N8N_SECURE_COOKIE=false", runner.image],
                       check=True, capture_output=True)
        self.http = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def call(self, method: str, path: str, body: dict | None = None) -> dict:
        request = urllib.request.Request(
            self.base + path, method=method, headers={"Content-Type": "application/json"},
            data=None if body is None else json.dumps(body).encode())
        with self.http.open(request, timeout=30) as response:
            return json.loads(response.read())["data"]

    def set_up_owner(self) -> None:
        # The health check answers before the REST routes exist: retry the
        # setup itself until it is served.
        deadline = time.monotonic() + 180
        while True:
            try:
                self.call("POST", "/rest/owner/setup", {"email": "e2e@example.com", "firstName": "E2E",
                                                        "lastName": "Test", "password": "E2e-test-Passw0rd"})
                return
            except (urllib.error.URLError, ConnectionError, json.JSONDecodeError):
                if time.monotonic() > deadline:
                    raise
                time.sleep(2)

    def test_credential(self, credential_id: str) -> dict:
        # As the editor does: the stored credential, its secrets blanked by
        # n8n, sent back to be tested.
        stored = self.call("GET", f"/rest/credentials/{credential_id}?includeData=true")
        fields = {k: stored[k] for k in ("id", "name", "type", "data")}
        return self.call("POST", "/rest/credentials/test", {"credentials": fields})

    def stop(self) -> None:
        subprocess.run(["docker", "rm", "-f", self.name], capture_output=True)


def outputs(run: dict, node_name: str, output: int = 0) -> list[dict]:
    result = run["data"]["resultData"]
    assert not result.get("error"), result["error"].get("message")
    [node_run] = result["runData"][node_name]
    return [item["json"] for item in node_run["data"]["main"][output] or []]


def install(work: Path) -> str:
    """Build, pack and install the node as n8n installs a community package."""
    subprocess.run(["npm", "run", "-s", "build"], cwd=ROOT, check=True)
    packed = subprocess.run(["npm", "pack", "--silent", "--pack-destination", str(work)], cwd=ROOT,
                            check=True, capture_output=True, text=True).stdout.strip().splitlines()[-1]
    target = work / "home/.n8n/nodes/node_modules/n8n-nodes-euredact"
    target.mkdir(parents=True)
    with tarfile.open(work / packed) as tar:
        for member in tar.getmembers():
            member.name = member.name.removeprefix("package/")
            tar.extract(member, target, filter="data")
    version = json.loads((target / "package.json").read_text())["version"]
    (work / "home/.n8n/nodes/package.json").write_text(json.dumps(
        {"name": "installed-nodes", "private": True, "dependencies": {"n8n-nodes-euredact": version}}))
    return version


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--image", default="docker.n8n.io/n8nio/n8n:2.50.7")
    ap.add_argument("--keep", action="store_true", help="keep the n8n home and print where")
    args = ap.parse_args()

    work = Path(tempfile.mkdtemp(prefix="euredact-n8n-e2e-"))
    server = fake_gateway.serve()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    seen = fake_gateway.Handler.requests
    failures: list[str] = []

    def check(name, condition, detail=""):
        print(("PASS " if condition else "FAIL ") + name + ("" if condition else f": {detail}"))
        if not condition:
            failures.append(name)

    try:
        version = install(work)
        (work / "in/flows").mkdir(parents=True)
        for wf in workflows():
            (work / "in/flows" / f"{wf['id']}.json").write_text(json.dumps(wf, ensure_ascii=False))
        (work / "in/credentials.json").write_text(json.dumps(credentials(server.server_address[1])))
        n8n = Runner(args.image, work)
        n8n.n8n("import:credentials", "--input=/in/credentials.json")
        n8n.n8n("import:workflow", "--separate", "--input=/in/flows")

        # 1. Rules: tokens through an LLM step and back.
        run = n8n.execute("e2eRules1")
        red, back = outputs(run, "Redact"), outputs(run, "Restore")
        check("rules: every item comes out, in order", [r["id"] for r in red] == [1, 2, 3])
        check("rules: values replaced by tokens",
              "NL91" not in red[0]["redacted"] and "111222333" not in red[1]["redacted"], red)
        check("rules: restore puts every value back",
              [b["restored"] for b in back] == [f"Antwoord: {t}" for t in TICKETS], back)

        # 2. Rules: detect, then partial masking.
        run = n8n.execute("e2eRules2")
        det, mask = outputs(run, "Detect"), outputs(run, "Mask")
        check("rules: detect lists the detections",
              [[d["type"] for d in x["detections"]] for x in det]
              == [["BANK_ACCOUNT", "EMAIL"], ["PHONE", "NATIONAL_ID"], []], det)
        check("rules: partial masking with #", mask[1]["redacted"] == "Bel terug op ## ####5678, BSN #####2333.",
              mask[1]["redacted"])

        # 5. Rules: Check routes the items.
        run = n8n.execute("e2eRules3")
        found, clean = outputs(run, "Check", 0), outputs(run, "Check", 1)
        check("check: items with personal data go to the first output",
              [f["id"] for f in found] == [1, 2] and [c["id"] for c in clean] == [3],
              ([f["id"] for f in found], [c["id"] for c in clean]))
        check("check: a summary of types, no values",
              found[0]["personalData"] == {"found": True, "count": 2, "types": ["BANK_ACCOUNT", "EMAIL"]},
              found[0].get("personalData"))

        # 6. Cloud: Check for special categories only.
        run = n8n.execute("e2eCloud3")
        found, clean = outputs(run, "Check", 0), outputs(run, "Check", 1)
        check("check: special categories count health data, not names",
              [f["id"] for f in found] == [1] and [c["id"] for c in clean] == [2]
              and found[0]["personalData"]["types"] == ["MEDICAL_CONDITION"],
              (found, clean))

        # 3. Cloud: what is sent, and stable tokens.
        seen.clear()
        run = n8n.execute("e2eCloud1")
        red, back = outputs(run, "Redact"), outputs(run, "Restore")
        sent = [r for r in seen if r["path"] == "/v1/redact"]
        check("cloud: one request per item", len(sent) == 2, seen)
        check("cloud: only masked text is sent",
              all("NL91" not in r["body"]["text"] and "bas@example.nl" not in r["body"]["text"] for r in sent),
              [r["body"]["text"] for r in sent])
        check("cloud: the key comes from the n8n credential", all(r["auth"] == f"Bearer {KEY}" for r in sent))
        check("cloud: says who is calling",
              all(r["client"] == f"n8n/{version}" and (r["sdk"] or "").startswith("euredact-js/") for r in sent),
              [(r["client"], r["sdk"]) for r in sent])
        bas = [next(t for t, v in r["tokens"].items() if v == "Bas Verhoeven" and t[-1].islower()) for r in red]
        check("cloud: same token for a person in every item", bas[0] == bas[1], bas)
        check("cloud: restore puts every value back",
              [b["restored"] for b in back] == [f"Antwoord: {m}" for m in MAILS], back)

        # 4. Cloud: a wrong key, continue on error.
        seen.clear()
        run = n8n.execute("e2eCloud2")
        out = outputs(run, "Redact")
        check("cloud: a wrong key fails each item with its error",
              [o.get("error") for o in out] == ["The euRedact API key was not accepted"] * 2, out)
        check("cloud: a 401 is not retried", len(seen) == 2, len(seen))

        # The credential's Test button, through n8n's server.
        seen.clear()
        server_n8n = Server(n8n)
        try:
            server_n8n.set_up_owner()
            good = server_n8n.test_credential("eurLocal1")
            wrong = server_n8n.test_credential("eurBad1")
        finally:
            server_n8n.stop()
        check("credential test: a valid key connects", good.get("status") == "OK", good)
        check("credential test: a wrong key is refused", wrong.get("status") == "Error", wrong)
        tests = [r for r in seen if r["path"] == "/v1/account"]
        check("credential test: GET /v1/account with the stored key",
              bool(tests) and tests[0]["method"] == "GET" and tests[0]["auth"] == f"Bearer {KEY}",
              [(r["method"], r["path"], (r["auth"] or "")[:12]) for r in seen])
    finally:
        server.shutdown()
        if args.keep:
            print(f"n8n home kept at {work}")
        else:
            shutil.rmtree(work, ignore_errors=True)

    print(f"\n{'FAILED' if failures else 'passed'}: {len(failures)} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
