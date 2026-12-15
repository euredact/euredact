"""Every operation of the node in many configurations, end to end.

Two workflows, one per mode, each fanning one set of items out to every
configuration of Check, Detect, Redact and Restore. Each configuration is
checked against an exact expectation computed here from the spans a reference
Detect node in the same workflow reports (same mode, same ignored types, same
allowlist):

- label       every span becomes [TYPE], the rest of the text is unchanged
- mask        an identifier (card, account, phone, ID ...) keeps its format with
              every letter and digit masked; any other value is a fixed shape,
              ***** or *****@***.** for an e-mail address (rules-engine#293)
- partial     as mask, keeping the last four of an identifier that has eight or
              more
- token       the text restores exactly, no value is left, every token is mapped
- check       the branch follows Look For; the summary counts only the types
              looked for; the redacted text masks every type

Restore runs after Redact and after Check, behind "LLM" steps that do what a
model does to tokens: echo them, reorder and repeat them, glue a letter to
them, drop a person token's form letter, merge several items into one answer,
and pass the mapping on as a JSON string. Plus a mapping from another item, an
empty one, and the field options. Offsets are JavaScript's (UTF-16).
"""

from __future__ import annotations

import json
import re

EU = "n8n-nodes-euredact.euredact"

RULES_ITEMS = [
    "Klant Jan Jansen, IBAN NL91 ABNA 0417 1643 00, mail jan.jansen@example.nl, belt over factuur.",
    "Bel terug op 06 12345678, BSN 111222333, IBAN NL91 ABNA 0417 1643 00.",
    "Geen persoonsgegevens in dit bericht.",
    "Factuur naar info@acme.nl en jan.jansen@example.nl.",
    "Geboren op 12-03-1985, mail piet@example.nl.",
]
CLOUD_ITEMS = [
    "Bas Verhoeven (IBAN NL91 ABNA 0417 1643 00) schreef: Verhoeven komt dinsdag.",
    "Anna de Wit belde voor Bas Verhoeven, mail bas@example.nl.",
    "Bas Verhoeven heeft diabetes.",
    "Gewone tekst zonder gegevens.",
    "Anna de Wit 📞 mail anna@example.nl ✉️ 𝔡𝔦𝔞",
    "Geboren op 12-03-1985, mail piet@example.nl.",
]
SPECIAL = {"MEDICAL_CONDITION", "BIOMETRIC_REF", "SENSITIVE_ATTRIBUTE"}
#: Identifiers, masked in their own format, as in the core (rules-engine#293).
PARTIAL_TYPES = {
    "CREDIT_CARD", "BANK_ACCOUNT", "IBAN", "PHONE", "NATIONAL_ID", "SSN", "TAX_ID",
    "VAT", "PASSPORT", "DRIVERS_LICENSE", "RESIDENCE_PERMIT", "HEALTH_INSURANCE",
    "HEALTHCARE_PROVIDER", "CHAMBER_OF_COMMERCE", "INTERNAL_ID", "IMEI", "VIN",
}
TOKEN = re.compile(r"[A-Z][A-Z_]*_[A-Z0-9]{4,}[a-z]*")

# What the "LLM" steps do to the redacted text. Each keeps the item's fields.
ECHO = 'return { json: { ...$json, output: "Antwoord: " + $json.redacted } };'
REORDER = ('const ts = $json.redacted.match(/[A-Z][A-Z_]*_[A-Z0-9]{4,}[a-z]*/g) || [];\n'
           'return { json: { ...$json, output: ts.reverse().map(t => t + " en " + t).join("; ") } };')
GLUED = ('return { json: { ...$json, output: $json.redacted.replace(/[A-Z][A-Z_]*_[A-Z0-9]{4,}[a-z]*/g,'
         ' t => t.startsWith("PERSON_NAME_") ? t.replace(/[a-z]+$/, "") : t + "s") } };')
AS_STRING = 'return { json: { output: $json.redacted, tokens: JSON.stringify($json.tokens) } };'
MERGE = ('const tokens = Object.assign({}, ...$input.all().map(i => i.json.tokens));\n'
         'return [{ json: { output: $input.all().map(i => i.json.redacted).join("\\n"), tokens } }];')
OTHER = ('const all = $input.all();\n'
         'return all.map((it, i) => ({ json: { output: it.json.redacted,'
         ' tokens: all[(i + 1) % all.length].json.tokens } }));')
CUSTOM = 'return { json: { ...$json, output: $json.out } };'


class Builder:
    """One workflow: Start -> Items -> every configuration."""

    def __init__(self, wf_id: str, items: list[str]):
        self.id, self.items = wf_id, items
        self.nodes: list[dict] = []
        self.links: dict[str, list[list[dict]]] = {}
        self.add("Start", "n8n-nodes-base.manualTrigger", {}, version=1)
        js = "return " + json.dumps([{"json": {"id": i + 1, "text": t}} for i, t in enumerate(items)],
                                    ensure_ascii=False) + ";"
        self.add("Items", "n8n-nodes-base.code", {"jsCode": js}, after="Start", version=2)

    def add(self, name, type_, params, *, after=None, output=0, version=1, **extra):
        self.nodes.append({"id": f"n{len(self.nodes)}", "name": name, "type": type_, "typeVersion": version,
                           "position": [220 * len(self.nodes), 0], "parameters": params, **extra})
        for source, out in ([(after, output)] if isinstance(after, str) else (after or [])):
            outs = self.links.setdefault(source, [])
            while len(outs) <= out:
                outs.append([])
            outs[out].append({"node": name, "type": "main", "index": 0})
        return name

    def eu(self, name, params, *, after="Items", output=0, **extra):
        # "countries" may be given at the top; the node reads it from Options.
        params = dict(params)
        if "countries" in params:
            params["options"] = {"countries": params.pop("countries"), **params.get("options", {})}
        return self.add(name, EU, {"text": "={{ $json.text }}", **params}, after=after, output=output, **extra)

    def code(self, name, js, *, after, each=True):
        params = {"jsCode": js, **({"mode": "runOnceForEachItem"} if each else {})}
        return self.add(name, "n8n-nodes-base.code", params, after=after, version=2)

    def workflow(self) -> dict:
        return {"id": self.id, "name": self.id, "active": False, "settings": {"executionOrder": "v1"},
                "nodes": self.nodes, "connections": {k: {"main": v} for k, v in self.links.items()}}


# -- the matrix ----------------------------------------------------------------

def _base(mode, cred):
    return {"mode": mode, "countries": ["NL"]}, ({"credentials": cred} if mode == "cloud" else {})


def build(mode: str, cred: dict) -> tuple[dict, list[dict]]:
    """The workflow for *mode* and the list of what to check in its output."""
    b = Builder(f"e2eMatrix{mode.title()}", RULES_ITEMS if mode == "rules" else CLOUD_ITEMS)
    base, extra = _base(mode, cred)
    checks: list[dict] = []
    ignored = ["EMAIL"]
    allow = ["info@acme.nl"] if mode == "rules" else ["Anna de Wit"]

    # Reference detections, one per detection setting.
    refs = {
        (): b.eu("ref", {**base, "operation": "detect", "options": {}}, **extra),
        ("ignore",): b.eu("ref ignore", {**base, "operation": "detect",
                                         "options": {"excludeTypes": ignored}}, **extra),
        ("allow",): b.eu("ref allow", {**base, "operation": "detect",
                                       "options": {"allowlist": ", ".join(allow)}}, **extra),
    }
    if mode == "rules":
        refs[("dates",)] = b.eu("ref dates", {**base, "operation": "detect", "options": {"detectDates": True}})

    # Detect.
    checks.append({"kind": "detect", "node": refs[()], "ref": refs[()], "field": "detections"})
    checks.append({"kind": "detect", "node": refs[("ignore",)], "ref": refs[("ignore",)],
                   "field": "detections", "absent": ignored})
    checks.append({"kind": "detect", "node": refs[("allow",)], "ref": refs[("allow",)],
                   "field": "detections", "not_values": allow})
    if mode == "rules":
        # A date of birth only with the option.
        checks.append({"kind": "detect", "node": refs[("dates",)], "ref": refs[("dates",)],
                       "field": "detections", "dob": True, "on_item": len(b.items)})
        checks.append({"kind": "detect", "node": refs[()], "ref": refs[()],
                       "field": "detections", "dob": False, "on_item": len(b.items)})
    else:
        # Cloud mode masks the dates the rules can place, always.
        checks.append({"kind": "detect", "node": refs[()], "ref": refs[()],
                       "field": "detections", "dob": True, "on_item": len(b.items)})
    name = b.eu("detect field", {**base, "operation": "detect", "options": {"outputField": "pii"}}, **extra)
    checks.append({"kind": "detect", "node": name, "ref": refs[()], "field": "pii"})

    # Redact: every replacement, the options that change it.
    for repl, opts, ref, tag in [
        ("label", {}, (), "label"),
        ("mask", {}, (), "mask"),
        ("mask", {"maskChar": "#"}, (), "mask #"),
        ("partial", {}, (), "partial"),
        ("partial", {"maskChar": "x"}, (), "partial x"),
        ("label", {"excludeTypes": ignored}, ("ignore",), "label ignore"),
        ("label", {"allowlist": ", ".join(allow)}, ("allow",), "label allow"),
        ("label", {"outputField": "masked"}, (), "label field"),
    ] + ([("label", {"detectDates": True}, ("dates",), "label dates")] if mode == "rules" else []):
        name = b.eu(f"redact {tag}", {**base, "operation": "redact", "replacement": repl, "options": opts}, **extra)
        checks.append({"kind": "redact", "node": name, "ref": refs[ref], "repl": repl,
                       "char": opts.get("maskChar", "*"), "field": opts.get("outputField", "redacted")})

    # Tokens, each through a Restore.
    def tokens(tag, params, opts=None, ref=(), restores=(("echo", ECHO),)):
        # Same Token in Every Item takes its key from the credential, in
        # either mode.
        own = {"credentials": cred} if params.get("stableTokens") else extra
        name = b.eu(f"redact {tag}", {**base, "operation": "redact", "replacement": "token",
                                      **params, "options": opts or {}}, **own)
        checks.append({"kind": "redact", "node": name, "ref": refs[ref], "repl": "token",
                       "field": (opts or {}).get("outputField", "redacted"),
                       "map": (opts or {}).get("mappingField", "tokens"),
                       "stable": params.get("stableTokens", False),
                       "grouped": mode == "cloud" and (opts or {}).get("groupNames", True)})
        for how, js in restores:
            llm = b.code(f"llm {tag} {how}", js, after=name, each=how not in ("merge", "other"))
            back = b.eu(f"restore {tag} {how}", {"operation": "restore", "text": "={{ $json.output }}",
                                                 "tokens": "={{ $json.tokens }}", "options": {}}, after=llm)
            checks.append({"kind": "restore", "node": back, "source": name, "how": how})
        return name

    tokens("token", {}, restores=[("echo", ECHO), ("reorder", REORDER), ("glued", GLUED),
                                  ("string", AS_STRING), ("other", OTHER)])
    tokens("token stable", {"stableTokens": True}, restores=[("echo", ECHO), ("merge", MERGE)])
    tokens("token ignore", {}, {"excludeTypes": ignored}, ref=("ignore",))
    if mode == "cloud":
        tokens("token ungrouped", {}, {"groupNames": False}, restores=[("echo", ECHO), ("reorder", REORDER)])
        tokens("token stable ungrouped", {"stableTokens": True}, {"groupNames": False})

    # The field options: the mapping and the result where the next step reads them.
    name = b.eu("redact token fields", {**base, "operation": "redact", "replacement": "token",
                                        "options": {"mappingField": "map", "outputField": "out"}}, **extra)
    llm = b.code("llm fields", CUSTOM, after=name)
    back = b.eu("restore fields", {"operation": "restore", "text": "={{ $json.output }}",
                                   "tokens": "={{ $json.map }}", "options": {"outputField": "answer"}}, after=llm)
    checks.append({"kind": "redact", "node": name, "ref": refs[()], "repl": "token", "field": "out",
                   "map": "map", "stable": False, "grouped": mode == "cloud"})
    checks.append({"kind": "restore", "node": back, "source": name, "how": "echo-plain",
                   "field": "answer", "map": "map", "text": "out"})

    # Restore by the Redact node's name, through a step that drops the mapping.
    name = b.eu("redact token named", {**base, "operation": "redact", "replacement": "token", "options": {}}, **extra)
    llm = b.code("llm named", 'return { json: { output: "Antwoord: " + $json.redacted } };', after=name)
    back = b.eu("restore named", {"operation": "restore", "text": "={{ $json.output }}",
                                  "tokens": "={{ $('redact token named').item.json.tokens }}", "options": {}},
                after=llm)
    checks.append({"kind": "restore", "node": back, "source": name, "how": "echo"})

    # An empty mapping: each item fails alone, with continue on fail.
    back = b.eu("restore empty", {"operation": "restore", "text": "={{ $json.text }}", "tokens": "",
                                  "options": {}}, onError="continueRegularOutput")
    checks.append({"kind": "error", "node": back, "message": "'Tokens' is empty"})

    # Check: every Look For, each replacement, routed and redacted.
    look = [("all", None), ("selected", ["EMAIL"] if mode == "rules" else ["PERSON_NAME"])]
    if mode == "cloud":
        look.append(("special", None))
    for look_for, types in look:
        for repl in ("label", "mask", "token"):
            params = {**base, "operation": "check", "lookFor": look_for, "replacement": repl, "options": {}}
            if types:
                params["types"] = types
            name = b.eu(f"check {look_for} {repl}", params, **extra)
            wanted = None if look_for == "all" else set(types or SPECIAL)
            checks.append({"kind": "check", "node": name, "ref": refs[()], "repl": repl, "wanted": wanted,
                           "char": "*", "grouped": mode == "cloud"})
            if repl == "token":
                llm = b.code(f"llm check {look_for}", ECHO, after=[(name, 0), (name, 1)])
                back = b.eu(f"restore check {look_for}", {"operation": "restore", "text": "={{ $json.output }}",
                                                          "tokens": "={{ $json.tokens }}", "options": {}}, after=llm)
                checks.append({"kind": "restore", "node": back, "source": name, "how": "echo-check"})
    name = b.eu("check ignore field", {**base, "operation": "check", "lookFor": "all", "replacement": "label",
                                       "options": {"excludeTypes": ignored, "outputField": "pd"}}, **extra)
    checks.append({"kind": "check", "node": name, "ref": refs[("ignore",)], "repl": "label", "wanted": None,
                   "char": "*", "field": "pd", "grouped": False})

    # Settings the node must refuse, item by item.
    if mode == "rules":
        name = b.eu("check special in rules", {**base, "operation": "check", "lookFor": "special",
                                               "replacement": "label", "options": {}},
                    onError="continueRegularOutput")
        checks.append({"kind": "error", "node": name, "message": "Local rules cannot find the selected types",
                       "outputs": 2})
    else:
        # Seventeen countries: one more than a request takes. A request
        # without one is no error any more (rules-engine#281).
        many = ["AT", "BE", "BG", "CH", "CY", "CZ", "DE", "DK", "EE", "EL", "ES", "FI", "FR", "HR",
                "HU", "IE", "IS"]
        name = b.eu("redact 17 countries", {**base, "countries": many, "operation": "redact",
                                            "replacement": "label", "options": {}},
                    onError="continueRegularOutput", **extra)
        checks.append({"kind": "error", "node": name, "message": "cloud mode takes at most 16 countries"})
    return b.workflow(), checks


# -- expectations --------------------------------------------------------------

def u16(text: str, start: int, end: int) -> str:
    """text[start:end] in UTF-16 units, as JavaScript slices it."""
    data = text.encode("utf-16-le")
    return data[2 * start:2 * end].decode("utf-16-le")


def spans_of(text: str, detections: list[dict]) -> list[tuple[int, int, str, str]]:
    """(start, end) in code points, type, value."""
    out = []
    for d in detections:
        start = len(u16(text, 0, d["start"]))
        out.append((start, start + len(d["text"]), d["type"], d["text"]))
    return sorted(out)


def replaced(text: str, spans, f) -> str:
    out, pos = [], 0
    for s, e, type_, value in spans:
        out += [text[pos:s], f(type_, value)]
        pos = e
    return "".join(out) + text[pos:]


def masked(value: str, char: str, visible: int) -> str:
    left, out = sum(c.isalnum() for c in value), []
    for c in value:
        if c.isalnum():
            out.append(c if left <= visible else char)
            left -= 1
        else:
            out.append(c)
    return "".join(out)


def styled(repl: str, char: str):
    if repl == "label":
        return lambda t, v: f"[{t}]"
    visible = 4 if repl == "partial" else 0

    def label(t, v):
        if t not in PARTIAL_TYPES:
            return f"{char * 5}@{char * 3}.{char * 2}" if t == "EMAIL" else char * 5
        return masked(v, char, visible if sum(c.isalnum() for c in v) >= 8 else 0)
    return label


def restore(text: str, tokens: dict[str, str]) -> str:
    """The SDK's restore: every token, longest first, also glued to letters."""
    if not tokens:
        return text
    pattern = re.compile("|".join(re.escape(t) for t in sorted(tokens, key=len, reverse=True)))
    return pattern.sub(lambda m: tokens[m.group(0)], text)


def token_problems(text, redacted, mapping, spans, grouped) -> list[str]:
    problems = []
    if restore(redacted, mapping) != text:
        problems.append(f"does not restore: {redacted!r}")
    for _s, _e, type_, value in spans:
        if value in redacted:
            problems.append(f"{type_} value left in the text")
    for t in TOKEN.findall(redacted):
        if t not in mapping:
            problems.append(f"{t} not in the mapping")
        elif t[-1].islower() != (grouped and t.startswith("PERSON_NAME_")):
            problems.append(f"{t}: a form letter only on grouped person tokens")
    return problems


def evaluate(check: dict, out, items: list[str]) -> tuple[bool, object]:
    """Whether a node's output meets *check*; the detail when it does not.
    *out(node, output)* is the node's items' json."""
    kind = check["kind"]
    node = check["node"]

    if kind == "error":
        got = [o for k in range(check.get("outputs", 1)) for o in out(node, k)]
        ok = len(got) == len(items) and all(check["message"] in str(o.get("error", "")) for o in got)
        return ok, got[:2]

    if kind == "detect":
        got = out(node, 0)
        problems = []
        for text, o in zip(items, got):
            for d in o.get(check["field"], []):
                if u16(text, d["start"], d["end"]) != d["text"]:
                    problems.append(("offsets", d))
                if d["type"] in check.get("absent", []) or d["text"] in check.get("not_values", []):
                    problems.append(("should be left out", d))
        if "dob" in check:
            types = [d["type"] for d in got[check["on_item"] - 1]["detections"]]
            if ("DOB" in types) is not check["dob"]:
                problems.append(("date of birth", check["dob"], types))
        if check["node"] != check["ref"]:
            problems += [] if [o["pii"] for o in got] == [r["detections"] for r in out(check["ref"], 0)] \
                else ["differs from the reference"]
        return len(got) == len(items) and not problems, problems

    if kind == "restore":
        return _restored(check, out, items)

    ref = [spans_of(t, r["detections"]) for t, r in zip(items, out(check["ref"], 0))]

    if kind == "redact":
        got = out(node, 0)
        problems = []
        for text, spans, o in zip(items, ref, got):
            red = o.get(check["field"])
            if check["repl"] == "token":
                problems += token_problems(text, red, o.get(check["map"], {}), spans, check["grouped"])
            elif red != replaced(text, spans, styled(check["repl"], check["char"])):
                problems.append(red)
        if check.get("stable"):
            # One value, one token, in every item.
            by_value: dict[str, set[str]] = {}
            for o in got:
                for t, v in o[check["map"]].items():
                    if not t[-1].islower() or not t.startswith("PERSON_NAME_"):
                        by_value.setdefault(v, set()).add(t)
            problems += [(v, ts) for v, ts in by_value.items() if len(ts) > 1]
        return len(got) == len(items) and not problems, problems

    if kind == "check":
        found, clean = out(node, 0), out(node, 1)
        field = check.get("field", "personalData")
        routed = {o["id"]: (True, o) for o in found} | {o["id"]: (False, o) for o in clean}
        problems = []
        for i, (text, spans) in enumerate(zip(items, ref), 1):
            hits = [s for s in spans if check["wanted"] is None or s[2] in check["wanted"]]
            is_found, o = routed.get(i, (None, {}))
            want = {"found": bool(hits), "count": len(hits), "types": sorted({s[2] for s in hits})}
            if is_found is not bool(hits) or o.get(field) != want:
                problems.append((i, is_found, o.get(field), want))
            if check["repl"] == "token":
                problems += token_problems(text, o.get("redacted"), o.get("tokens", {}), spans, check["grouped"])
            elif o.get("redacted") != replaced(text, spans, styled(check["repl"], check["char"])):
                problems.append((i, o.get("redacted")))
        return len(routed) == len(items) and not problems, problems

    raise ValueError(kind)


def _restored(check: dict, out, items: list[str]) -> tuple[bool, object]:
    """Restore's output against what each "LLM" step makes of the tokens."""
    node = check["node"]
    got, red = out(node, 0), out(check["source"], 0) + out(check["source"], 1)
    red.sort(key=lambda o: o["id"])
    how = check["how"]
    field, mapf = check.get("field", "restored"), check.get("map", "tokens")
    if how == "merge":
        want = ["\n".join(items)]
    elif how == "other":
        # Another item's mapping: only the tokens the two share come back.
        want = [restore(r["redacted"], red[(i + 1) % len(red)]["tokens"]) for i, r in enumerate(red)]
    else:
        want = []
        for text, r in zip(items, red):
            mapping = r[mapf]
            if how in ("echo", "echo-check"):
                want.append("Antwoord: " + text)
            elif how == "echo-plain":
                want.append(text)
            elif how == "string":
                want.append(text)
            elif how == "reorder":
                ts = TOKEN.findall(r["redacted"])[::-1]
                want.append("; ".join(f"{mapping[t]} en {mapping[t]}" for t in ts))
            elif how == "glued":
                def one(m, mapping=mapping):
                    t = m.group(0)
                    if t.startswith("PERSON_NAME_"):
                        return mapping[re.sub(r"[a-z]+$", "", t)]
                    return mapping[t] + "s"
                want.append(TOKEN.sub(one, r["redacted"]))
    if how == "echo-check":
        got = sorted(got, key=lambda o: o["id"])
    values = [o.get(field) for o in got]
    return values == want, list(zip(values, want))[:3]

