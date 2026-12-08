"""Cloud mode for documents over the input cap (rules-engine#183).

Through the real client and a scripted service that refuses anything over its
cap with 413, finds the names it is told to in whatever text it receives, and
reports usage. The service never sees the original, so nothing here can lean
on it.
"""

from __future__ import annotations

import json
import re
import warnings
from pathlib import Path

import pytest

import euredact
from euredact import Chunking, EntityType
from euredact.cloud import CloudError, TooLargeError
from euredact.cloud import config as cloud_config
from euredact.cloud.chunking import plan
from euredact.types import DetectionSource

httpx = pytest.importorskip("httpx")

IBAN = "NL91 ABNA 0417 1643 00"
NAME = "Anneke Verbruggen"


def _document(paragraphs: int = 60) -> str:
    """A long Dutch letter: a name and an IBAN in every fourth paragraph."""
    out = []
    for i in range(paragraphs):
        body = ("De patiënt kwam op controle en vertelde over de klachten van "
                "de afgelopen weken. Er werd een vervolgafspraak gemaakt. ") * 4
        if i % 4 == 0:
            body += f"Contact: {NAME}, rekening {IBAN}. "
        out.append(f"Paragraaf {i}. {body}")
    return "\n\n".join(out)


class _Service:
    def __init__(self, *, cap: int = 13_000, find: tuple[str, ...] = (NAME,),
                 fail_on: int | None = None, find_only_first: bool = False,
                 entity: bool | list[dict[str, int]] = False,
                 people: dict[str, int] | None = None,
                 rows: dict[tuple[int, str], int] | None = None,
                 group_status: int = 200, parts_status: int = 200,
                 group_unreachable: bool = False,
                 named: list[dict[int, str]] | None = None,
                 group_named: list[dict] | None = None):
        self.cap, self.find, self.fail_on = cap, find, fail_on
        # True: each job numbers every person 1. A list: request i's numbers
        # by name, as the model groups the people of one part (rules-engine#247).
        self.entity = entity
        self.find_only_first = find_only_first
        self.sent: list[dict] = []
        self.keys: list[str] = []
        # POST /v1/people/group (rules-engine#233): the numbers it answers, by
        # name; a name it does not list is a person of its own. A gateway
        # before #247 ignores `parts` and `groups`, as pydantic does; with
        # *rows* it answers by (part, name) as a gateway with #247 does, and
        # *parts_status* is its answer to a request with parts.
        self.people = people or {}
        self.rows = rows
        self.group_status, self.parts_status = group_status, parts_status
        self.group_unreachable = group_unreachable
        # The service's names (rules-engine#248): request i's people by
        # number, and the grouping's people of the whole document.
        self.named, self.group_named = named, group_named
        self.grouped: list[dict] = []
        self.group_headers: list[dict] = []

    def handler(self, request):
        if request.url.path == "/v1/people/group":
            return self._group(request)
        body = json.loads(request.content)
        self.sent.append(body)
        self.keys.append(request.headers["Idempotency-Key"])
        text = body["text"]
        if len(text) > self.cap:
            return httpx.Response(413, json={"error": "input too large"})
        if self.fail_on is not None and len(self.sent) == self.fail_on:
            return httpx.Response(400, json={"error": "bad request"})
        entities = []
        numbers = (self.entity[len(self.sent) - 1] if isinstance(self.entity, list)
                   else {n: 1 for n in self.find} if self.entity else {})
        if not (self.find_only_first and len(self.sent) > 1):
            for needle in self.find:
                at = text.find(needle)
                while at >= 0:
                    # A name inside one found already is part of it, as the
                    # model answers: "Peeters" in "Jan Peeters" is no span.
                    if not any(e["start"] <= at < e["end"] for e in entities):
                        entities.append({"start": at, "end": at + len(needle), "text": needle,
                                         "type": "PERSON_NAME", "source": "model",
                                         "score": 0.97, "confidence": "high",
                                         # Each job numbers its people from 1.
                                         **({"entity": numbers[needle]} if needle in numbers else {})})
                    at = text.find(needle, at + 1)
        tokens = len(text) // 4
        people = ({"people": [{"entity": n, "name": name}
                              for n, name in self.named[len(self.sent) - 1].items()]}
                  if self.named else {})
        return httpx.Response(200, json={
            **people,
            "job_id": f"job-{len(self.sent)}", "status": "succeeded",
            "redacted_text": text, "entities": entities, "unlocated": [],
            "model_version": "euredact-4b@test",
            "usage": {"tokens": tokens, "billing_rate": 1.0, "credits": tokens, "factors": []},
        })

    def _group(self, request):
        body = json.loads(request.content)
        self.grouped.append(body)
        self.group_headers.append(dict(request.headers))
        if self.group_unreachable:
            raise httpx.ConnectError("unreachable", request=request)
        if self.group_status != 200:
            return httpx.Response(self.group_status, json={"error": "nope"})
        if "parts" in body and self.parts_status != 200:
            return httpx.Response(self.parts_status, json={"error": "unexpected fields"})
        named = {"people": self.group_named} if self.group_named is not None else {}
        if "parts" in body and self.rows is not None:
            return httpx.Response(200, json={**named, "entity": [
                self.rows[(p, n)] for p, n in zip(body["parts"], body["names"])]})
        numbers: dict[str, int] = {}
        for name in body["names"]:
            numbers.setdefault(name, self.people.get(name, 100 + len(numbers)))
        return httpx.Response(200, json={"entity": [numbers[n] for n in body["names"]]})

    @property
    def tokens(self) -> int:
        return sum(len(b["text"]) // 4 for b in self.sent if len(b["text"]) <= self.cap)


@pytest.fixture
def service(monkeypatch):
    cloud_config.configure(api_key="erk_test", base_url="https://api.test")
    holder = {"s": _Service()}
    from euredact.cloud.client import CloudClient

    def factory(*a, **kw):
        return CloudClient(client=httpx.Client(
            transport=httpx.MockTransport(lambda r: holder["s"].handler(r))))
    monkeypatch.setattr("euredact.cloud.client.CloudClient", factory)
    monkeypatch.setattr("euredact.cloud.client.time.sleep", lambda s: None)
    yield holder
    cloud_config.reset()


def _redact(text, **kw):
    return euredact.EuRedact().redact(text, countries=["NL"], mode="cloud", **kw)


def test_a_long_document_is_split_sent_and_merged_into_one_result(service):
    text = _document()
    assert len(text) > 20_000
    result = _redact(text)
    svc = service["s"]
    assert len(svc.sent) > 1
    # Every detection points at the characters it names in the original.
    for d in result.detections:
        assert text[d.start:d.end] == d.text
    names = [d for d in result.detections if d.entity_type == EntityType.PERSON_NAME]
    assert len(names) == text.count(NAME)
    assert NAME not in result.redacted_text and IBAN not in result.redacted_text
    # No span twice, though parts overlap.
    spans = [(d.start, d.end, d.entity_type) for d in result.detections]
    assert len(spans) == len(set(spans))
    # The parts: in order, covering the document, billed in sum.
    chunks = result.cloud.chunks
    assert len(chunks) == len(svc.sent) and chunks[0].start == 0 and chunks[-1].end == len(text)
    assert all(c.total == len(chunks) and c.job_id for c in chunks)
    assert result.cloud.usage.tokens == svc.tokens == sum(c.tokens for c in chunks)
    assert result.cloud.job_id is None


def test_only_masked_text_is_sent_and_no_placeholder_is_cut(service):
    _redact(_document())
    for body in service["s"].sent:
        part = body["text"]
        assert IBAN not in part
        assert part.count("[") == part.count("]")


def test_a_short_document_is_one_request_under_the_callers_key(service):
    result = _redact(f"Mail {NAME} over de afspraak.", idempotency_key="doc-7")
    assert service["s"].keys == ["doc-7"]
    assert result.cloud.chunks == () and result.cloud.job_id == "job-1"


def test_chunking_off_is_todays_behaviour(service):
    with pytest.raises(TooLargeError):
        _redact(_document(), chunking="off")
    assert len(service["s"].sent) == 1


def test_a_retried_document_reuses_every_part_key(service):
    text = _document()
    _redact(text, idempotency_key="letter-1")
    first = list(service["s"].keys)
    service["s"] = _Service()
    _redact(text, idempotency_key="letter-1")
    assert service["s"].keys == first and len(set(first)) == len(first)
    assert all(k.startswith("letter-1:") for k in first)


def test_a_failed_part_fails_the_document(service):
    service["s"] = _Service(fail_on=2)
    with pytest.raises(CloudError) as exc:
        _redact(_document())
    assert exc.value.chunks_completed == 1
    assert "1 completed and billed" in str(exc.value)


def test_a_part_the_service_still_refuses_is_halved(service):
    # The service's cap is below the part size: each part draws a 413 once.
    service["s"] = _Service(cap=5_000)
    text = _document()
    result = _redact(text, chunking=Chunking(max_chars=8_000))
    assert all(len(b["text"]) <= 8_000 for b in service["s"].sent)
    names = [d for d in result.detections if d.entity_type == EntityType.PERSON_NAME]
    assert len(names) == text.count(NAME)


def test_max_chunks_refuses_before_anything_is_sent(service):
    with pytest.raises(ValueError, match="max_chunks"):
        _redact(_document(), chunking=Chunking(max_chunks=1))
    assert service["s"].sent == []


def test_a_value_found_in_one_part_is_masked_in_the_others(service):
    service["s"] = _Service(find_only_first=True)
    text = _document()
    result = _redact(text)
    assert NAME not in result.redacted_text
    service["s"] = _Service(find_only_first=True)
    kept = _redact(text, chunking=Chunking(propagate=False))
    assert NAME in kept.redacted_text


def test_parts_sent_in_parallel_give_the_same_result(service):
    text = _document()
    one = _redact(text)
    service["s"] = _Service()
    many = _redact(text, chunking=Chunking(concurrency=3))
    assert [(d.start, d.end) for d in many.detections] == [(d.start, d.end) for d in one.detections]


def test_a_custom_splitter_and_progress(service):
    text = "\f".join(_document(10) for _ in range(3))
    seen = []
    result = _redact(text, chunking=Chunking(
        splitter=lambda t: [i for i, c in enumerate(t) if c == "\f"], on_chunk=seen.append))
    assert [c.index for c in seen] == list(range(len(result.cloud.chunks)))
    assert all(c.total == len(result.cloud.chunks) for c in seen)


def test_the_splitter_cuts_where_it_says(service):
    # Three sections that would go as one request: the splitter makes them three.
    text = "\f".join(_document(2) for _ in range(3))
    assert len(text) < 12_000
    result = _redact(text, chunking=Chunking(
        splitter=lambda t: [i for i, c in enumerate(t) if c == "\f"], overlap_chars=0))
    assert len(service["s"].sent) == 3
    first, *rest = text.split("\f")
    assert [text[c.start:c.end] for c in result.cloud.chunks] == [first, *("\f" + r for r in rest)]


def test_chunking_is_cloud_only():
    with pytest.raises(ValueError, match="cloud"):
        euredact.EuRedact().redact("x", chunking="off")


def test_the_plan_never_cuts_a_placeholder_and_stays_under_the_limit():
    text = ("woord " * 30 + "[BANK_ACCOUNT] ") * 20
    protected = []
    at = text.find("[BANK_ACCOUNT]")
    while at >= 0:
        protected.append((at, at + 14))
        at = text.find("[BANK_ACCOUNT]", at + 1)
    parts = plan(text, protected, 200, 20)
    assert parts[0][0] == 0 and parts[-1][1] == len(text)
    for start, end in parts:
        assert end - start <= 200
        assert not any(s < start < e or s < end < e for s, e in protected)
    assert all(b[0] < a[1] for a, b in zip(parts, parts[1:]))        # they overlap


def test_cloud_sources_are_kept(service):
    result = _redact(_document())
    assert {d.source for d in result.detections} == {DetectionSource.RULES, DetectionSource.CLOUD}


_CASES = json.loads(
    (__import__("pathlib").Path(__file__).resolve().parents[2]
     / "conformance" / "cloud_chunking.json").read_text(encoding="utf-8"))["cases"]


@pytest.mark.parametrize("case", _CASES, ids=lambda c: c["id"])
def test_both_sdks_cut_at_the_same_places(case):
    """``conformance/cloud_chunking.json``, run by the TypeScript SDK too."""
    parts = plan(case["text"], [tuple(p) for p in case["protected"]],
                 case["max_chars"], case["overlap"])
    assert [list(p) for p in parts] == case["expect"]


@pytest.mark.parametrize("kw", [{}, {"tokenize": True, "group_names": False}])
@pytest.mark.parametrize("chunking", ["auto", "off"])
def test_no_person_numbers_unless_tokens_use_them(service, kw, chunking):
    """The person numbers serve the tokens only: without tokenize, or with
    group_names off, no span carries one, long document or short
    (rules-engine#233)."""
    service["s"] = _Service(entity=True, cap=10**9 if chunking == "off" else 13_000)
    result = _redact(_document(), chunking=chunking, **kw)
    names = [d for d in result.detections if d.entity_type == EntityType.PERSON_NAME]
    assert names and all(d.entity is None for d in names)
    assert service["s"].grouped == []


# ── People over a document sent in parts (rules-engine#233) ─────────────────

FILLER = ("Het dossier werd besproken en de volgende stappen werden vastgelegd "
          "in het verslag van de vergadering. ") * 6


def _two_parts() -> str:
    """Two paragraphs that land in two parts at max_chars=1000, no overlap."""
    one = f"Jan Peeters belde. {FILLER}Peeters vroeg om een afspraak."
    two = f"Marie Peeters schreef. {FILLER}Peeters tekende. Jan Peeters keek mee."
    return one + "\n\n" + two


def _tokenized(text, **kw):
    kw.setdefault("chunking", Chunking(max_chars=1_000, overlap_chars=0))
    return _redact(text, tokenize=True, **kw)


def _people_service(**kw):
    kw.setdefault("entity", True)
    return _Service(find=("Marie Peeters", "Jan Peeters", "Peeters"), **kw)


def test_people_are_numbered_over_the_whole_document(service):
    service["s"] = _people_service(people={"Jan Peeters": 1, "Peeters": 2, "Marie Peeters": 3})
    text = _two_parts()
    result = _tokenized(text)
    svc = service["s"]
    assert len(result.cloud.chunks) == 2
    # One row per (part, name) with the part's number for it, and nothing
    # else (rules-engine#247). This gateway ignores the parts, as one
    # before #247 does, and numbers the names alone.
    assert svc.grouped == [{
        "names": ["Jan Peeters", "Peeters", "Marie Peeters", "Peeters", "Jan Peeters"],
        "parts": [0, 0, 1, 1, 1],
        "groups": [1, 1, 1, 1, 1],
    }]
    assert "Idempotency-Key" not in {k.title() for k in svc.group_headers[0]}
    by_name = {}
    for d in result.detections:
        if d.entity_type == EntityType.PERSON_NAME:
            by_name.setdefault(d.text, set()).add(d.entity)
    assert by_name == {"Jan Peeters": {1}, "Peeters": {2}, "Marie Peeters": {3}}
    tokens = re.findall(r"PERSON_NAME_[A-Z0-9]{4}[a-z]+", result.redacted_text)
    jan = [t for t in tokens if result.tokens[t] == "Jan Peeters"]
    peeters = [t for t in tokens if result.tokens[t] == "Peeters"]
    assert len(jan) == 2 and len(set(jan)) == 1
    assert peeters and peeters[0][:-1] != jan[0][:-1]
    assert euredact.restore(result.redacted_text, result.tokens) == text


def test_a_name_is_sent_once_per_part_the_overlap_included(service):
    service["s"] = _Service(entity=True)
    _redact(_document(), tokenize=True)
    [body] = service["s"].grouped
    total = len(service["s"].sent)
    assert body == {"names": [NAME] * total, "parts": list(range(total)), "groups": [1] * total}


#: What the model numbers in each part of _two_parts() (rules-engine#247):
#: part 0's "Peeters" is Jan, part 1's is Marie.
PART_NUMBERS = [{"Jan Peeters": 1, "Peeters": 1},
                {"Marie Peeters": 1, "Peeters": 1, "Jan Peeters": 2}]


def _person_entities(result, text):
    """Each person span as (name, which half of _two_parts() it is in, entity)."""
    half = text.index("\n\n")
    return sorted((d.text, d.start > half, d.entity) for d in result.detections
                  if d.entity_type == EntityType.PERSON_NAME)


def test_each_parts_grouping_is_sent_and_every_span_takes_its_rows_number(service):
    """The model's grouping of a part survives the split: one text, two
    people in two parts, keeps both numbers (rules-engine#247)."""
    service["s"] = _people_service(entity=PART_NUMBERS, rows={
        (0, "Jan Peeters"): 1, (0, "Peeters"): 1,
        (1, "Marie Peeters"): 2, (1, "Peeters"): 2, (1, "Jan Peeters"): 1})
    text = _two_parts()
    result = _tokenized(text)
    assert service["s"].grouped == [{
        "names": ["Jan Peeters", "Peeters", "Marie Peeters", "Peeters", "Jan Peeters"],
        "parts": [0, 0, 1, 1, 1],
        "groups": [1, 1, 1, 1, 2],
    }]
    assert _person_entities(result, text) == [
        ("Jan Peeters", False, 1), ("Jan Peeters", True, 1),
        ("Marie Peeters", True, 2), ("Peeters", False, 1), ("Peeters", True, 2)]
    # The tokens follow: part 0's Peeters shares Jan's id, part 1's Marie's.
    ids = {}
    for token, value in result.tokens.items():
        ids.setdefault(value, set()).add(re.match(r"PERSON_NAME_[A-Z0-9]{4}", token).group(0))
    assert len(ids["Peeters"]) == 2
    assert ids["Peeters"] == ids["Jan Peeters"] | ids["Marie Peeters"]
    assert euredact.restore(result.redacted_text, result.tokens) == text


def test_each_parts_names_go_as_bases_and_the_document_gets_the_services_people(service):
    """Each row carries its part's name for the person (`bases`); the
    grouping answers the people of the document, which restore writes into
    a sentence the reply changed (rules-engine#248)."""
    service["s"] = _people_service(
        entity=PART_NUMBERS,
        named=[{1: "Jan Peeters"}, {1: "Marie Peeters", 2: "Jan Peeters"}],
        rows={(0, "Jan Peeters"): 1, (0, "Peeters"): 1,
              (1, "Marie Peeters"): 2, (1, "Peeters"): 2, (1, "Jan Peeters"): 1},
        group_named=[{"entity": 1, "name": "Jan Peeters"}, {"entity": 2, "name": "Marie Peeters"}])
    text = _two_parts()
    result = _tokenized(text)
    [body] = service["s"].grouped
    assert body["bases"] == ["Jan Peeters", "Jan Peeters", "Marie Peeters", "Marie Peeters", "Jan Peeters"]
    assert [(p.entity, p.name) for p in result.people] == [(1, "Jan Peeters"), (2, "Marie Peeters")]
    jan, marie = (p.token for p in result.people)
    assert euredact.restore(result.redacted_text, result) == text
    reply = f"Groeten aan {jan}b en {marie}b."
    assert euredact.restore(reply, result) == "Groeten aan Jan Peeters en Marie Peeters."


def test_without_names_from_the_parts_no_bases_are_sent(service):
    service["s"] = _people_service(entity=PART_NUMBERS)
    result = _tokenized(_two_parts())
    assert "bases" not in service["s"].grouped[0] and result.people == []


def test_a_gateway_refusing_the_parts_gets_the_names_alone(service):
    """An older gateway that answers 422 on `parts`: the call of 1.2.0's
    first form, without a warning (rules-engine#247)."""
    service["s"] = _people_service(entity=PART_NUMBERS, parts_status=422,
                                   people={"Jan Peeters": 1, "Peeters": 2, "Marie Peeters": 3})
    text = _two_parts()
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        result = _tokenized(text)
    assert [sorted(b) for b in service["s"].grouped] == [["groups", "names", "parts"], ["names"]]
    assert service["s"].grouped[1] == {"names": ["Jan Peeters", "Peeters", "Marie Peeters"]}
    assert _person_entities(result, text) == [
        ("Jan Peeters", False, 1), ("Jan Peeters", True, 1),
        ("Marie Peeters", True, 3), ("Peeters", False, 2), ("Peeters", True, 2)]


def test_more_rows_than_the_endpoint_takes_go_as_names_alone(service, monkeypatch):
    monkeypatch.setattr("euredact.sdk._GROUP_MAX_NAMES", 4)
    service["s"] = _people_service(entity=PART_NUMBERS)
    _tokenized(_two_parts())
    # Five rows, three names: the names alone, in one call.
    assert service["s"].grouped == [{"names": ["Jan Peeters", "Peeters", "Marie Peeters"]}]


def test_parts_and_groups_come_together_with_one_entry_per_name():
    from euredact.cloud.client import CloudClient

    client = CloudClient(cloud_config.CloudConfig(api_key="erk_test", base_url="https://api.test"),
                         client=httpx.Client(transport=httpx.MockTransport(lambda r: None)))
    with pytest.raises(ValueError, match="come together"):
        client.group_people(["Jan"], parts=[0])
    with pytest.raises(ValueError, match="one entry per name"):
        client.group_people(["Jan", "Piet"], parts=[0], groups=[1])


_PEOPLE_GROUP = json.loads((Path(__file__).resolve().parents[2]
                            / "conformance" / "people_group.json").read_text(encoding="utf-8"))["cases"]


@pytest.mark.parametrize("case", _PEOPLE_GROUP, ids=lambda c: c["id"])
def test_people_group_conformance(case):
    """``conformance/people_group.json``, run by the TypeScript SDK too."""
    from euredact.cloud.chunking import people_by_row, people_request

    parts = [[(name, group) for name, group in part] for part in case["parts"]]
    names = [{int(n): v for n, v in d.items()} for d in case["names"]] if "names" in case else None
    body = people_request(parts, names)
    assert body == case["request"]
    numbers = people_by_row(body, case["entity"])
    assert [[numbers[(i, name)] for name, _ in part] for i, part in enumerate(parts)] == case["numbered"]


@pytest.mark.parametrize("failure", [{"group_status": 404}, {"group_status": 500},
                                     {"group_unreachable": True}])
def test_without_the_grouping_names_are_labelled_by_exact_text(service, failure):
    service["s"] = _people_service(**failure)
    text = _two_parts()
    with pytest.warns(UserWarning, match="numbered across the parts"):
        result = _tokenized(text)
    names = [d for d in result.detections if d.entity_type == EntityType.PERSON_NAME]
    assert names and all(d.entity is None for d in names)
    # One token per exact text, without a letter: no per-part ids.
    tokens = re.findall(r"PERSON_NAME_[A-Z0-9]{4}(?![A-Z0-9a-z])", result.redacted_text)
    assert len(tokens) == len(names) and len(set(tokens)) == 3
    assert euredact.restore(result.redacted_text, result.tokens) == text


@pytest.mark.parametrize("kw", [{"group_names": False}, {"tokenize": False}])
def test_no_grouping_without_tokenize_and_group_names(service, kw):
    service["s"] = _people_service()
    _redact(_two_parts(), chunking=Chunking(max_chars=1_000, overlap_chars=0),
            **{"tokenize": True, **kw})
    assert service["s"].grouped == []


def test_a_document_sent_whole_is_not_grouped(service):
    service["s"] = _people_service()
    _redact(f"Mail {NAME} over de afspraak.", tokenize=True)
    assert service["s"].grouped == []


def test_keyed_ids_of_a_split_document_equal_those_of_the_whole(service):
    key = "test-key-0123456789abcdef"
    service["s"] = _people_service(people={"Jan Peeters": 1, "Peeters": 2, "Marie Peeters": 3})
    text = _two_parts()
    split = _tokenized(text, token_key=key)
    # The same document sent whole, with the service numbering it the same way.
    service["s"] = _Service(find=(), entity=True)
    service["s"].handler = _whole_answer(text, {"Jan Peeters": 1, "Peeters": 2, "Marie Peeters": 3})
    whole = _redact(text, tokenize=True, token_key=key, chunking="off")
    assert split.redacted_text == whole.redacted_text


def _whole_answer(text, people):
    def handler(request):
        spans = []
        for name in ("Marie Peeters", "Jan Peeters", "Peeters"):
            at = text.find(name)
            while at >= 0:
                if not any(s <= at < e for s, e, _ in spans):
                    spans.append((at, at + len(name), name))
                at = text.find(name, at + 1)
        return httpx.Response(200, json={
            "job_id": "job-whole", "status": "succeeded", "redacted_text": text,
            "entities": [{"start": s, "end": e, "text": n, "type": "PERSON_NAME",
                          "source": "model", "entity": people[n]} for s, e, n in spans],
            "unlocated": []})
    return handler
