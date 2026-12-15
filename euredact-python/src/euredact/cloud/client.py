"""[CLOUD EXTENSION] The cloud client.

Speaks to the euRedact inference service: a fine-tuned model asked only *what
did the rules miss?* The service returns located spans, so this module's job is
transport and translation, not detection.

It sends the text it is given, as given. ``euredact.redact(mode="cloud")`` is
what runs the rules engine first and hands this client only the masked text;
call the client directly and whatever you pass is what leaves the machine. The
spans that come back index the text that was sent.

Three things it hides from the caller:

* **Whether the document finished inside the service's sync window.** A short
  document comes back on the original request; a long one, or one that arrives
  while a GPU node is cold, returns a job handle and is polled. Callers should
  never have to write that branch, so :meth:`CloudClient.redact` blocks either
  way and the difference is invisible.
* **Retries.** Every request carries an ``Idempotency-Key``, so a retry after a
  timeout cannot produce a second job or a second usage row. Without that a
  network blip on a slow document would double-bill it.
* **``Retry-After``.** When the service says how long to wait, that is obeyed
  rather than second-guessed with a backoff curve.
"""

from __future__ import annotations

import math
import random
import time
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from euredact.cloud.config import CloudConfig, get_config
from euredact.types import (
    CloudInfo,
    Detection,
    DetectionSource,
    EntityType,
    Person,
    RedactResult,
    Review,
    Unlocated,
    Usage,
    UsageFactor,
)

_RETRY_STATUS = frozenset({429, 500, 502, 503, 504})
_MAX_BACKOFF_S = 30.0


class CloudError(Exception):
    """The cloud tier could not answer."""

    def __init__(self, message: str, *, status: int | None = None,
                 detail: dict | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.detail = detail or {}


class NotConfiguredError(CloudError):
    """Raised when the cloud tier is used without configuration.

    This is deliberately an error rather than a quiet fallback to rules-only
    output. ``mode="cloud"`` that silently returns rules-only results is the
    worst failure this library can have: the caller believes names, employers
    and diagnoses were checked, sees a plausible redacted document, and ships it
    with the PII still in it.
    """

    def __init__(self, message: str | None = None) -> None:
        super().__init__(message or (
            "Cloud tier not configured. Call euredact.configure(api_key=...) "
            "first, or euredact.configure() with EUREDACT_API_KEY set."))


class QuotaExceededError(CloudError):
    """429: the account's daily document quota is used up.

    Raised at once, not after retries: the gateway's quota answer (JSON with
    ``detail.used`` and ``detail.limit``) will not change before the day does,
    and retrying it only delayed the error through every backoff
    (rules-engine#89). ``detail`` carries ``used`` and ``limit``.
    """


class RateLimitedError(QuotaExceededError):
    """429 from the edge's rate limit, still there after every retry.

    Unlike the quota, this one clears within seconds, so it is retried with
    backoff first. A subclass of :class:`QuotaExceededError`, which is what
    every 429 raised before the two were told apart.
    """


class InsufficientCreditsError(CloudError):
    """402: the account's Budget and extra volume are spent.

    Raised at once and never retried: like the daily quota, it holds until the
    next period or a top-up (rules-engine#145). The numbers come from the
    gateway's ``detail``; one it did not send, or sent malformed, is ``None``,
    and ``detail`` keeps the whole object.
    """

    def __init__(self, message: str, *, status: int | None = 402,
                 detail: dict | None = None) -> None:
        super().__init__(message, status=status, detail=detail)
        d = self.detail
        #: Credits left on the account.
        self.balance: int | None = _integer(d.get("balance"))
        #: Credits the request needed: its prompt plus the largest response.
        self.required: int | None = _integer(d.get("required"))
        #: ``required - balance``: what a top-up has to cover.
        self.shortfall: int | None = _integer(d.get("shortfall"))
        self.prompt_tokens: int | None = _integer(d.get("prompt_tokens"))
        self.max_response_tokens: int | None = _integer(d.get("max_response_tokens"))


class InferenceFailedError(CloudError):
    """502 with the gateway's "inference failed": the job ran and failed.

    Raised at once and never retried or polled again: the service has
    answered, and asking again returns the same failed job. A 502 without that
    body (the edge, a restarting gateway) is still transient and retried
    (rules-engine#184).
    """

    def __init__(self, message: str, *, status: int | None = 502,
                 detail: dict | None = None, job_id: str | None = None) -> None:
        super().__init__(message, status=status, detail=detail)
        #: The failed job's id, for support and for the gateway's logs.
        self.job_id: str | None = job_id or _string(self.detail.get("job_id"))
        #: Why it failed, as the service put it, or ``None``.
        self.reason: str | None = _string(self.detail.get("reason"))


class NotFoundError(CloudError):
    """404: no such job, batch or key -- or one belonging to another account,
    which the service deliberately does not distinguish."""


class ResultExpiredError(CloudError):
    """410: the job succeeded, but its result is no longer retained.

    Retention made visible: the payload was swept by the account's retention
    period, or discarded on delivery under no-retention. An empty result here
    would read like a document with no personal data in it.
    """


class TooLargeError(CloudError):
    """413. The document is over the service's input cap.

    Permanent and not retryable: the service refuses oversized input rather than
    splitting it. ``redact(mode="cloud")`` splits such a document itself unless
    ``chunking="off"`` (rules-engine#183); the client never does.
    """


def _require_httpx():
    try:
        import httpx
    except ImportError as exc:                             # pragma: no cover
        raise NotConfiguredError(
            "the cloud tier needs httpx. Install with: pip install 'euredact[cloud]'"
        ) from exc
    return httpx


@dataclass
class _Attempt:
    """Bookkeeping for one retry loop, shared by the sync and async clients."""

    max_retries: int
    attempt: int = 0

    def should_retry(self, status: int | None) -> bool:
        return self.attempt < self.max_retries and (
            status is None or status in _RETRY_STATUS)

    def backoff(self, retry_after: float | None) -> float:
        if retry_after is not None:
            # The service knows when it will be ready. Believe it.
            return min(retry_after, _MAX_BACKOFF_S)
        # Full jitter: a synchronised retry storm from many clients is how a
        # recovering service is knocked back over.
        return min(_MAX_BACKOFF_S, random.uniform(0, 2 ** self.attempt))


def _retry_after_seconds(headers: Any) -> float | None:
    raw = headers.get("Retry-After") if headers else None
    if not raw:
        return None
    try:
        return max(0.0, float(raw))
    except (TypeError, ValueError):
        return None                      # HTTP-date form: fall back to backoff


def _entity_type(raw: str) -> EntityType | str:
    """Canon name -> EntityType, tolerating one this build has not heard of.

    An unknown type is passed through as a plain string rather than dropped.
    `Detection.entity_type` is typed `EntityType | str` precisely so a client
    that is one release behind the service does not silently lose a whole
    category of PII.
    """
    try:
        return EntityType(raw)
    except ValueError:
        return raw


def _integer(value: object) -> int | None:
    """A JSON integer, or None. ``True`` is not one, nor is ``1.5``."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return int(value) if float(value).is_integer() else None


def _usage(raw: object) -> Usage | None:
    """The ``usage`` block, or None when absent or malformed.

    Shared rules with the TypeScript SDK (``conformance/cloud_usage.json``):
    ``tokens`` and ``credits`` are integers, ``billing_rate`` a number,
    ``factors`` a list whose entries carry a string ``code``. Anything else in
    those four places drops the whole block rather than reporting a cost
    nobody can trust; keys the SDK does not know are ignored.
    """
    if not isinstance(raw, dict):
        return None
    tokens, credits = _integer(raw.get("tokens")), _integer(raw.get("credits"))
    rate = raw.get("billing_rate")
    factors_raw = raw.get("factors")
    if (tokens is None or credits is None or isinstance(rate, bool)
            or not isinstance(rate, (int, float)) or not isinstance(factors_raw, list)):
        return None
    factors = []
    for f in factors_raw:
        if not isinstance(f, dict) or not isinstance(f.get("code"), str):
            return None
        detail = f.get("detail")
        types = f.get("types")
        factors.append(UsageFactor(
            code=f["code"],
            detail=detail if isinstance(detail, str) else "",
            types=(tuple(x for x in types if isinstance(x, str))
                   if isinstance(types, list) else None),
        ))
    return Usage(tokens=tokens, billing_rate=float(rate), credits=credits,
                 factors=tuple(factors))


def _string(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _entity_id(value: object) -> int | None:
    """The person a span belongs to (rules-engine#233), or None for anything
    that is not a whole number: an older gateway sends no key at all."""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _inferred_countries(value: object) -> tuple[tuple[str, float], ...]:
    """The countries the service inferred for a request sent without one,
    strongest first, as ``(code, score)`` pairs like the local engine's
    (rules-engine#279, euredact-inference#469). Absent when the request named
    countries; a pair it cannot read is left out."""
    if not isinstance(value, list):
        return ()
    out = []
    for pair in value:
        if (isinstance(pair, (list, tuple)) and len(pair) == 2
                and isinstance(pair[0], str) and pair[0].strip()
                and isinstance(pair[1], (int, float)) and not isinstance(pair[1], bool)
                and math.isfinite(pair[1])):
            out.append((pair[0].strip().upper(), float(pair[1])))
    return tuple(out)


def _people(value: object) -> list[Person]:
    """The service's name for each person it numbered (rules-engine#248). An
    entry it cannot read is left out: that person is restored by the fullest
    form the text writes instead."""
    if not isinstance(value, list):
        return []
    out = []
    for item in value:
        if not isinstance(item, dict):
            continue
        entity, name = _entity_id(item.get("entity")), item.get("name")
        if entity is not None and isinstance(name, str) and name.strip():
            out.append(Person(entity=entity, name=name))
    return out


@dataclass(frozen=True)
class Grouping:
    """``POST /v1/people/group``'s answer: one person number per name sent,
    and the name of each person, from a gateway that sends them
    (rules-engine#233, #248)."""

    entity: list[int]
    people: list[Person]


def _score(value: object) -> float | None:
    """A score in [0, 1], or None for anything else (a bool, NaN, out of range)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    score = float(value)
    return score if 0.0 <= score <= 1.0 else None


def _review(payload: dict, text: str) -> Review | None:
    """The service's review block (rules-engine#178), read as the TypeScript SDK
    reads it (``conformance/cloud_result.json``). A malformed field is absent,
    an uncertain span that does not fit *text* is skipped: the review never
    fails a redaction."""
    raw = payload.get("review")
    if not isinstance(raw, dict):
        return None
    flags = raw.get("flags")
    uncertain = []
    spans = raw.get("uncertain")
    for item in spans if isinstance(spans, list) else []:
        if not isinstance(item, dict):
            continue
        start, end = item.get("start"), item.get("end")
        if (isinstance(start, bool) or isinstance(end, bool)
                or not isinstance(start, int) or not isinstance(end, int)
                or not 0 <= start < end <= len(text)):
            continue
        kind = item.get("type")
        uncertain.append(Detection(
            entity_type=_entity_type(kind if isinstance(kind, str) else "OTHER"),
            start=start, end=end, text=text[start:end],
            source=DetectionSource.CLOUD, country=None, confidence="low",
            score=_score(item.get("score")),
        ))
    return Review(
        score=_score(raw.get("score")),
        recommended=raw.get("recommended") is True,
        basis=_string(raw.get("basis")),
        flags=(tuple(f for f in flags if isinstance(f, str))
               if isinstance(flags, list) else ()),
        uncertain=tuple(uncertain),
    )


def _cloud_info(payload: dict) -> CloudInfo:
    """The service's account of a request beside its spans.

    Shared rules with the TypeScript SDK (``conformance/cloud_result.json``): a
    field of the wrong type is read as absent, and an unlocated entry without
    string ``text`` is skipped -- what the service says about a request never
    fails the request.
    """
    unlocated = []
    raw = payload.get("unlocated")
    for item in raw if isinstance(raw, list) else []:
        if isinstance(item, dict) and isinstance(item.get("text"), str):
            unlocated.append(Unlocated(
                text=item["text"],
                entity_type=_entity_type(item.get("type") if isinstance(
                    item.get("type"), str) else "OTHER"),
            ))
    return CloudInfo(
        job_id=_string(payload.get("job_id")),
        model_version=_string(payload.get("model_version")),
        usage=_usage(payload.get("usage")),
        unlocated=tuple(unlocated),
    )


def _failure_message(job_id: object, reason: object) -> str:
    message = "inference failed"
    if isinstance(job_id, str) and job_id:
        message += f" for job {job_id}"
    if isinstance(reason, str) and reason:
        message += f": {reason}"
    return message


def _job_failed(status: int | None, payload: dict) -> bool:
    """The gateway's answer for a job that ran and failed (rules-engine#184):
    502 with ``{"error": "inference failed"}``. The edge's 502 is HTML."""
    return status == 502 and payload.get("error") == "inference failed"


def _is_quota(payload: dict) -> bool:
    """A 429 from the gateway's daily quota, as opposed to the edge's rate
    limit: the gateway answers in JSON with ``detail.used`` and
    ``detail.limit``; nginx answers in HTML."""
    detail = payload.get("detail")
    return isinstance(detail, dict) and "limit" in detail and "used" in detail


#: The most countries one request takes: the gateway's own ceiling.
MAX_COUNTRIES = 16


def _country_list(country: str | None, countries: Sequence[str] | None) -> list[str]:
    """*country* and *countries* as one list, upper case, first seen first.

    Empty is a request without a country: the service then infers the
    countries, as local mode does (rules-engine#279, euredact-inference#469).
    """
    out: list[str] = []
    for c in [*([country] if country else []), *(countries or [])]:
        code = str(c).strip().upper()
        if code and code not in out:
            out.append(code)
    if len(out) > MAX_COUNTRIES:
        raise ValueError(f"a cloud request takes at most {MAX_COUNTRIES} countries, "
                         f"not {len(out)}")
    return out


def _is_span(span: object) -> bool:
    """A placed entity: an object with whole-number offsets, start <= end."""
    if not isinstance(span, dict):
        return False
    start, end = span.get("start"), span.get("end")
    whole = all(isinstance(v, int) and not isinstance(v, bool) for v in (start, end))
    return whole and 0 <= start <= end


def _to_result(payload: dict, *, text: str) -> RedactResult:
    """Translate the wire response into the library's own types.

    An answer without a list of placed entities raises: an empty object, a
    proxy's or captive portal's HTML page answered with 200, a truncated body.
    Read as "nothing found", it left every name the model is there to find in
    clear (rules-engine#246).
    """
    entities = payload.get("entities")
    if not isinstance(entities, list) or not all(_is_span(s) for s in entities):
        raise CloudError("malformed answer from the euRedact service: no list of "
                         "placed entities, so what it found is unknown")
    detections: list[Detection] = []
    for span in entities:
        source = (DetectionSource.CLOUD if span.get("source") == "model"
                  else DetectionSource.RULES)
        detections.append(Detection(
            entity_type=_entity_type(span.get("type", "OTHER")),
            start=int(span["start"]),
            end=int(span["end"]),
            text=span.get("text", ""),
            source=source,
            country=None,
            # A model span carries no evidence of its own: report the service's
            # label when it sends one, never invent "high" (rules-engine#108);
            # with a calibrated model it sends one, and the score behind it
            # (rules-engine#178).
            confidence=(_string(span.get("confidence")) or None)
            if source is DetectionSource.CLOUD
            else (span.get("confidence") or "high"),
            score=(_score(span.get("score"))
                   if source is DetectionSource.CLOUD else None),
            entity=_entity_id(span.get("entity")),
        ))
    detections.sort(key=lambda d: (d.start, -d.end))
    return RedactResult(
        redacted_text=payload.get("redacted_text", text),
        detections=detections,
        source="cloud",
        cloud=_cloud_info(payload),
        review=_review(payload, text),
        people=_people(payload.get("people")),
        inferred_countries=_inferred_countries(payload.get("inferred_countries")),
    )


#: The header that names the SDK and its version on every request.
SDK_HEADER = "X-Euredact-SDK"


class _BaseClient:
    def __init__(self, config: CloudConfig | None = None) -> None:
        cfg = config or get_config()
        if cfg is None:
            raise NotConfiguredError()
        self.config = cfg

    def _headers(self, idempotency_key: str | None) -> dict[str, str]:
        from euredact import __version__

        headers = {
            "Authorization": f"Bearer {self.config.api_key}",
            "Content-Type": "application/json",
            # Which SDK and version made the call, always (rules-engine#235).
            SDK_HEADER: f"euredact-python/{__version__}",
        }
        if idempotency_key is not None:
            # A retry after a timeout must not create a second job or a second
            # usage row. The key is per logical document, not per attempt.
            headers["Idempotency-Key"] = idempotency_key
        return {**headers, **self.config.headers}

    def _body(self, text: str, countries: list[str], language: str,
              priority: str, countries_inferred: bool = False) -> dict:
        # One country goes as `country`, as every gateway has read it; several
        # also as `countries`, which the gateway merges with it (gateway #9,
        # rules-engine#209). None: neither field, and the service infers them
        # (rules-engine#279).
        body = {"text": text, "language": language, "priority": priority}
        if countries:
            body["country"] = countries[0]
        if len(countries) > 1:
            body["countries"] = countries
        # Countries the SDK inferred, so the service stores them as inferred;
        # never sent as false, and never without countries (rules-engine#279).
        if countries_inferred and countries:
            body["countries_inferred"] = True
        return body

    def _raise_failed(self, url: str, payload: dict) -> None:
        """A polled job that failed, with the id its URL names."""
        detail = payload.get("detail")
        detail = detail if isinstance(detail, dict) else {}
        job_id = (_string(detail.get("job_id"))
                  or url.rstrip("/").rsplit("/", 1)[-1] or None)
        raise InferenceFailedError(
            _failure_message(job_id, detail.get("reason")),
            status=502, detail=detail, job_id=job_id)

    def _raise_for(self, status: int, payload: dict) -> None:
        error = payload.get("error", f"HTTP {status}")
        detail = payload.get("detail") or {}
        if not isinstance(detail, dict):
            # A detail that is a sentence ("Budget spent") broke the typed
            # errors' parsing (rules-engine#159); keep it, under a key.
            detail = {"message": detail}
        if status == 401:
            raise CloudError(f"authentication failed: {error}", status=status)
        if status == 402:
            raise InsufficientCreditsError(error, status=status, detail=detail)
        if status == 404:
            raise NotFoundError(error, status=status, detail=detail)
        if status == 410:
            raise ResultExpiredError(error, status=status, detail=detail)
        if status == 413:
            raise TooLargeError(error, status=status, detail=detail)
        if _job_failed(status, payload):
            raise InferenceFailedError(
                _failure_message(detail.get("job_id"), detail.get("reason")),
                status=status, detail=detail)
        if status == 429:
            if _is_quota(payload):
                raise QuotaExceededError(error, status=status, detail=detail)
            raise RateLimitedError(
                "rate limited by the service (HTTP 429); try again shortly",
                status=status, detail=detail)
        raise CloudError(error, status=status, detail=detail)


class CloudClient(_BaseClient):
    """Synchronous client."""

    def __init__(self, config: CloudConfig | None = None, *, client=None) -> None:
        super().__init__(config)
        self._httpx = _require_httpx()
        self._client = client
        self._owned = client is None

    def _http(self):
        if self._client is None:
            self._client = self._httpx.Client(timeout=self.config.timeout_s)
        return self._client

    def close(self) -> None:
        if self._owned and self._client is not None:
            self._client.close()
            self._client = None

    def __enter__(self) -> "CloudClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def redact(self, text: str, *, country: str | None = None, language: str = "",
               priority: str = "interactive",
               idempotency_key: str | None = None,
               countries: Sequence[str] | None = None,
               countries_inferred: bool = False) -> RedactResult:
        """One cloud request. *country*, or *countries* for a document that
        spans several: the gateway's rules pass runs all of them, at most
        :data:`MAX_COUNTRIES` (rules-engine#209). Neither: the service infers
        the countries (rules-engine#279). *countries_inferred*: the countries
        were inferred, not named by the caller; the service stores them so."""
        key = idempotency_key or str(uuid.uuid4())
        payload = self._submit(text, _country_list(country, countries), language,
                               priority, key, countries_inferred)
        if payload.get("_accepted"):
            payload = self._poll(payload["location"], key)
        return _to_result(payload, text=text)

    def group_people(self, names: list[str], *, parts: list[int] | None = None,
                     groups: list[int | None] | None = None,
                     bases: list[str | None] | None = None) -> Grouping:
        """Number *names* as people over a whole document (rules-engine#233).

        ``POST /v1/people/group`` with the person names of a document sent in
        parts; the answer is one person number per name, as the service
        numbers the people of a document sent whole. With *parts* and *groups*
        each name is a row as one part numbered it -- ``parts[i]`` the part,
        ``groups[i]`` that part's number for it, None for a name it left on its
        own -- and the service keeps each part's grouping and joins the parts
        (rules-engine#247); a name may then repeat, once per part. *bases*,
        with them, is each row's person as its part named them (None when it
        did not); the service answers with each person's name for the whole
        document, ``Grouping.people`` (rules-engine#248). Without them, the
        distinct names are numbered alone. Not billed and pure, so it
        is retried as reads are and needs no Idempotency-Key. A gateway without
        the endpoint raises :class:`NotFoundError`; one that refuses *parts*
        raises :class:`CloudError` with status 422.
        """
        if (parts is None) != (groups is None):
            raise ValueError("parts and groups come together")
        body: dict = {"names": names}
        if parts is not None:
            if not len(parts) == len(groups) == len(names):
                raise ValueError("parts and groups need one entry per name")
            body.update(parts=parts, groups=groups)
        if bases is not None:
            if parts is None or len(bases) != len(names):
                raise ValueError("bases come with parts, one entry per name")
            body["bases"] = bases
        attempt = _Attempt(self.config.max_retries)
        url = f"{self.config.base_url}/v1/people/group"
        while True:
            status, data, headers = None, {}, None
            try:
                resp = self._http().post(url, json=body, headers=self._headers(None))
                status, headers = resp.status_code, resp.headers
                data = _json_or_empty(resp)
            except self._httpx.HTTPError as exc:
                if not attempt.should_retry(None):
                    raise CloudError(f"cloud request failed: {exc}") from exc
            else:
                if status == 200:
                    return Grouping(entity=_people_numbers(data, len(names)),
                                    people=_people(data.get("people")))
                if not attempt.should_retry(status):
                    self._raise_for(status, data)
            attempt.attempt += 1
            time.sleep(attempt.backoff(_retry_after_seconds(headers)))

    def _submit(self, text, countries, language, priority, key,
                countries_inferred: bool = False) -> dict:
        attempt = _Attempt(self.config.max_retries)
        url = f"{self.config.base_url}/v1/redact"
        body = self._body(text, countries, language, priority, countries_inferred)
        while True:
            status, data, headers = None, {}, None
            try:
                resp = self._http().post(url, json=body, headers=self._headers(key))
                status, headers = resp.status_code, resp.headers
                data = _json_or_empty(resp)
            except self._httpx.TimeoutException as exc:
                if not attempt.should_retry(None):
                    raise CloudError(f"cloud request timed out: {exc}") from exc
            except self._httpx.HTTPError as exc:
                if not attempt.should_retry(None):
                    raise CloudError(f"cloud request failed: {exc}") from exc
            else:
                if status == 202:
                    # Outlived the sync window. Location is where the answer
                    # will appear; polling it is this client's job, not the
                    # caller's.
                    location = (headers.get("Location")
                                or data.get("location")
                                or f"/v1/jobs/{data.get('job_id', '')}")
                    return {"_accepted": True, "location": location}
                if status == 200:
                    return data
                if (status not in _RETRY_STATUS or not attempt.should_retry(status)
                        or (status == 429 and _is_quota(data))
                        or _job_failed(status, data)):
                    self._raise_for(status, data)

            attempt.attempt += 1
            time.sleep(attempt.backoff(_retry_after_seconds(headers)))

    def _poll(self, location: str, key: str) -> dict:
        url = (location if location.startswith("http")
               else f"{self.config.base_url}{location}")
        deadline = time.monotonic() + self.config.poll_timeout_s
        delay = 0.5
        while True:
            resp = self._http().get(url, headers=self._headers(key))
            data = _json_or_empty(resp)
            if resp.status_code == 200 and "redacted_text" in data:
                return data
            if resp.status_code == 200:
                pass                                  # still queued or running
            elif _job_failed(resp.status_code, data):
                # The job failed: polling on until the deadline told the
                # caller, 15 minutes later, that it timed out (rules-engine#184).
                self._raise_failed(url, data)
            elif resp.status_code in _RETRY_STATUS:
                pass                                  # transient; keep polling
            else:
                self._raise_for(resp.status_code, data)

            if time.monotonic() >= deadline:
                raise CloudError(
                    f"document did not complete within "
                    f"{self.config.poll_timeout_s:.0f}s ({url})")
            retry_after = _retry_after_seconds(resp.headers)
            time.sleep(retry_after if retry_after is not None else delay)
            delay = min(delay * 1.5, 5.0)


class AsyncCloudClient(_BaseClient):
    """Async twin. Same contract, same retry and polling semantics."""

    def __init__(self, config: CloudConfig | None = None, *, client=None) -> None:
        super().__init__(config)
        self._httpx = _require_httpx()
        self._client = client
        self._owned = client is None

    def _http(self):
        if self._client is None:
            self._client = self._httpx.AsyncClient(timeout=self.config.timeout_s)
        return self._client

    async def aclose(self) -> None:
        if self._owned and self._client is not None:
            await self._client.aclose()
            self._client = None

    async def __aenter__(self) -> "AsyncCloudClient":
        return self

    async def __aexit__(self, *exc) -> None:
        await self.aclose()

    async def redact(self, text: str, *, country: str | None = None, language: str = "",
                     priority: str = "interactive",
                     idempotency_key: str | None = None,
                     countries: Sequence[str] | None = None,
                     countries_inferred: bool = False) -> RedactResult:
        import asyncio

        key = idempotency_key or str(uuid.uuid4())
        attempt = _Attempt(self.config.max_retries)
        url = f"{self.config.base_url}/v1/redact"
        body = self._body(text, _country_list(country, countries), language, priority,
                          countries_inferred)

        payload: dict | None = None
        while payload is None:
            status, data, headers = None, {}, None
            try:
                resp = await self._http().post(url, json=body,
                                               headers=self._headers(key))
                status, headers = resp.status_code, resp.headers
                data = _json_or_empty(resp)
            except self._httpx.TimeoutException as exc:
                if not attempt.should_retry(None):
                    raise CloudError(f"cloud request timed out: {exc}") from exc
            except self._httpx.HTTPError as exc:
                if not attempt.should_retry(None):
                    raise CloudError(f"cloud request failed: {exc}") from exc
            else:
                if status == 202:
                    location = (headers.get("Location") or data.get("location")
                                or f"/v1/jobs/{data.get('job_id', '')}")
                    payload = await self._poll(location, key)
                    break
                if status == 200:
                    payload = data
                    break
                if (status not in _RETRY_STATUS or not attempt.should_retry(status)
                        or (status == 429 and _is_quota(data))
                        or _job_failed(status, data)):
                    self._raise_for(status, data)

            attempt.attempt += 1
            await asyncio.sleep(attempt.backoff(_retry_after_seconds(headers)))

        return _to_result(payload, text=text)

    async def _poll(self, location: str, key: str) -> dict:
        import asyncio

        url = (location if location.startswith("http")
               else f"{self.config.base_url}{location}")
        loop_deadline = time.monotonic() + self.config.poll_timeout_s
        delay = 0.5
        while True:
            resp = await self._http().get(url, headers=self._headers(key))
            data = _json_or_empty(resp)
            if resp.status_code == 200 and "redacted_text" in data:
                return data
            if _job_failed(resp.status_code, data):
                self._raise_failed(url, data)
            if resp.status_code not in (200, *_RETRY_STATUS):
                self._raise_for(resp.status_code, data)
            if time.monotonic() >= loop_deadline:
                raise CloudError(
                    f"document did not complete within "
                    f"{self.config.poll_timeout_s:.0f}s ({url})")
            retry_after = _retry_after_seconds(resp.headers)
            await asyncio.sleep(retry_after if retry_after is not None else delay)
            delay = min(delay * 1.5, 5.0)


def _people_numbers(payload: dict, count: int) -> list[int]:
    """The ``entity`` list of a people-grouping answer, one whole number per
    name sent; anything else raises rather than mis-numbering people."""
    numbers = payload.get("entity")
    if (not isinstance(numbers, list) or len(numbers) != count
            or any(_entity_id(n) is None for n in numbers)):
        raise CloudError("malformed answer from /v1/people/group")
    return list(numbers)


def _json_or_empty(resp) -> dict:
    try:
        data = resp.json()
    except Exception:                                       # noqa: BLE001
        return {}
    return data if isinstance(data, dict) else {}
