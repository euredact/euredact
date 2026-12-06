"""[CLOUD EXTENSION] Cloud tier configuration."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

DEFAULT_BASE_URL = "https://api.euredact.dev"

#: How long to wait for a single document before giving up. The service holds a
#: connection open for its sync window and then hands back a job handle, so this
#: has to exceed that window or the client abandons requests the service is
#: about to answer.
DEFAULT_TIMEOUT_S = 90.0

#: Total wall-clock budget for a document that outlives the sync window and has
#: to be polled. Cold-starting a GPU node and loading an ~18 GB checkpoint takes
#: minutes, and an async job absorbs that invisibly -- but not forever.
DEFAULT_POLL_TIMEOUT_S = 900.0

DEFAULT_MAX_RETRIES = 3


@dataclass(frozen=True)
class CloudConfig:
    #: Kept out of ``repr()``. A frozen dataclass prints every field by default,
    #: so the key would otherwise reach anywhere the config is rendered -- a
    #: traceback frame, a debugger, a log line that formats the object -- and a
    #: credential that leaks does so long after the line that printed it was
    #: written. It is still an ordinary required argument.
    api_key: str = field(repr=False)
    base_url: str = DEFAULT_BASE_URL
    timeout_s: float = DEFAULT_TIMEOUT_S
    poll_timeout_s: float = DEFAULT_POLL_TIMEOUT_S
    max_retries: int = DEFAULT_MAX_RETRIES
    #: Extra headers, for a proxy or a self-hosted deployment.
    headers: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.api_key:
            raise ValueError("api_key must not be empty")
        object.__setattr__(self, "base_url", self.base_url.rstrip("/"))
        require_secure_base_url(self.base_url)


#: Hosts a plain-HTTP base URL may name: a gateway or TLS proxy on this machine.
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def require_secure_base_url(base_url: str) -> None:
    """Refuse a cloud address that would not use TLS.

    Everything sent to the cloud tier -- the API key, the masked text, and the
    names and diagnoses in it that the model is there to find -- must travel
    encrypted. The default is ``https``; this stops an override
    (``configure(base_url=...)``, ``EUREDACT_BASE_URL``, a ``CloudConfig``
    built by hand) from quietly turning that off. Plain ``http`` is allowed
    only to a loopback host, for a local gateway or a TLS-terminating proxy on
    the same machine (rules-engine#86).
    """
    parts = urlsplit(base_url)
    scheme = parts.scheme.lower()
    if scheme == "https" and parts.hostname:
        return
    if scheme == "http" and (parts.hostname or "").lower() in _LOOPBACK_HOSTS:
        return
    raise ValueError(
        f"refusing cloud base URL {base_url!r}: it must start with https:// "
        "(plain http:// is allowed only to localhost, 127.0.0.1 or ::1), "
        "because the API key and document text would otherwise travel "
        "unencrypted")


_config: CloudConfig | None = None

#: The header that names the integration calling the service.
CLIENT_HEADER = "X-Euredact-Client"
#: The integration's name and its own version: ``n8n/0.1.0``. The name is
#: lowercase letters, digits and hyphens; the SDK's own name and version travel
#: in ``X-Euredact-SDK``, so the name does not repeat them.
_CLIENT_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,31}/[A-Za-z0-9][A-Za-z0-9.+-]{0,31}")


def configure(
    api_key: str | None = None,
    *,
    base_url: str | None = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    poll_timeout_s: float = DEFAULT_POLL_TIMEOUT_S,
    max_retries: int = DEFAULT_MAX_RETRIES,
    headers: dict[str, str] | None = None,
    client: str | None = None,
) -> CloudConfig:
    """Configure the cloud tier.

    Falls back to ``EUREDACT_API_KEY`` and ``EUREDACT_BASE_URL`` so a key never
    has to be written into source to get started.

    *client* names the integration making the calls and its own version,
    ``"n8n/0.1.0"`` (falls back to ``EUREDACT_CLIENT``). It is sent as the
    ``X-Euredact-Client`` header on every request, so the service can tell
    which integration the traffic comes from. The name is up to 32 lowercase
    letters, digits and hyphens; the version after ``/`` up to 32 letters,
    digits and ``.+-``. Anything else raises.
    """
    client = client if client is not None else os.getenv("EUREDACT_CLIENT") or None
    if client is not None and not _CLIENT_NAME.fullmatch(client):
        raise ValueError(
            "client must be an integration name and its version such as "
            "'n8n/0.1.0': up to 32 lowercase letters, digits and hyphens, '/', "
            f"then up to 32 letters, digits and .+-; got {client!r}")
    key = api_key or os.getenv("EUREDACT_API_KEY", "")
    if not key:
        raise ValueError(
            "no API key: pass configure(api_key=...) or set EUREDACT_API_KEY")
    global _config
    _config = CloudConfig(
        api_key=key,
        base_url=base_url or os.getenv("EUREDACT_BASE_URL", DEFAULT_BASE_URL),
        timeout_s=timeout_s,
        poll_timeout_s=poll_timeout_s,
        max_retries=max_retries,
        headers={**({CLIENT_HEADER: client} if client else {}), **(headers or {})},
    )
    return _config


def get_config() -> CloudConfig | None:
    """The active configuration, or None. Never raises."""
    return _config


def reset() -> None:
    """Forget the configuration. Mainly for tests."""
    global _config
    _config = None
