"""HTTP layer with explicit, per-session cookie jars and evidence capture.

PAWS deliberately does *not* use a shared cookie jar: every persona/device
holds its own :class:`HttpSession`, so the tool always knows exactly which
identity sent which request. Each request/response pair is recorded as an
:class:`Exchange` with secrets redacted, ready to be attached to findings.
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from http.cookies import SimpleCookie
from typing import Any
from urllib.parse import urlsplit

import httpx

from .safety import assert_allowed

REDACT_KEYS = {"signature", "attestationObject", "authenticatorData", "clientDataJSON",
               "token", "userHandle", "challenge", "publicKey"}
MAX_BODY = 1500


def _redact_value(v: Any) -> Any:
    if isinstance(v, str):
        return f"<redacted {len(v)} chars>" if len(v) > 8 else "<redacted>"
    return "<redacted>"


def redact(obj: Any, depth: int = 0) -> Any:
    if depth > 8:
        return "..."
    if isinstance(obj, dict):
        return {k: (_redact_value(v) if k in REDACT_KEYS and not isinstance(v, dict) else
                    redact(v, depth + 1)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v, depth + 1) for v in obj[:20]]
    return obj


def redact_cookie_value(v: str) -> str:
    return (v[:4] + "..." + f"({len(v)} chars)") if v else v


@dataclass
class SetCookie:
    name: str
    value: str
    attributes: dict[str, str]          # lower-cased attribute -> value ('' for flags)
    raw: str

    @property
    def deleted(self) -> bool:
        if self.attributes.get("max-age") == "0":
            return True
        exp = self.attributes.get("expires", "")
        return "1970" in exp or (self.value == "" and "expires" in self.attributes)


def parse_set_cookie(header: str) -> SetCookie | None:
    parts = [p.strip() for p in header.split(";")]
    if not parts or "=" not in parts[0]:
        return None
    name, _, value = parts[0].partition("=")
    attrs: dict[str, str] = {}
    for p in parts[1:]:
        if not p:
            continue
        k, _, v = p.partition("=")
        attrs[k.strip().lower()] = v.strip()
    return SetCookie(name.strip(), value.strip().strip('"'), attrs, header)


@dataclass
class Exchange:
    """One request/response pair, redacted, for evidence."""
    step: str
    actor: str
    session_label: str
    method: str
    path: str
    request_body: Any
    status: int
    response_body: Any
    set_cookies: list[str]
    elapsed_ms: float
    at: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {"step": self.step, "actor": self.actor, "session": self.session_label,
                "request": {"method": self.method, "path": self.path,
                            "body": redact(self.request_body)},
                "response": {"status": self.status, "body": redact(self.response_body),
                             "set_cookie": [re.sub(r"=([^;]{4})[^;]*", r"=\1...", c)
                                            for c in self.set_cookies]},
                "elapsed_ms": round(self.elapsed_ms, 2)}


@dataclass
class Response:
    status: int
    data: Any
    headers: httpx.Headers
    set_cookies: list[SetCookie]
    exchange: Exchange

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    def json(self) -> Any:
        return self.data

    def get(self, *keys, default=None):
        cur = self.data
        for k in keys:
            if isinstance(cur, dict) and k in cur:
                cur = cur[k]
            else:
                return default
        return cur


class EvidenceLog:
    def __init__(self) -> None:
        self.exchanges: list[Exchange] = []
        self.request_count = 0

    def add(self, ex: Exchange) -> None:
        self.exchanges.append(ex)
        self.request_count += 1


class HttpSession:
    """One browser-like session: its own cookie jar, owned by one persona."""

    def __init__(self, transport: "Transport", actor: str, label: str) -> None:
        self.transport = transport
        self.actor = actor
        self.label = label
        self.cookies: dict[str, str] = {}
        self.history: list[SetCookie] = []

    def cookie(self, name: str) -> str | None:
        return self.cookies.get(name)

    def clone(self, label: str, actor: str | None = None) -> "HttpSession":
        """A copy of this session's cookies (e.g. a stolen or stale token)."""
        s = HttpSession(self.transport, actor or self.actor, label)
        s.cookies = dict(self.cookies)
        return s

    def request(self, method: str, path: str, *, json_body: Any = None, step: str = "",
                params: dict | None = None) -> Response:
        return self.transport.send(self, method, path, json_body=json_body, step=step,
                                   params=params)


class Transport:
    def __init__(self, base_url: str, allow_hosts: list[str], evidence: EvidenceLog,
                 timeout: float = 15.0) -> None:
        assert_allowed(base_url, allow_hosts)
        self.base_url = base_url.rstrip("/")
        self.allow_hosts = allow_hosts
        self.evidence = evidence
        self.client = httpx.Client(base_url=self.base_url, timeout=timeout,
                                   follow_redirects=False, trust_env=False)

    def session(self, actor: str, label: str) -> HttpSession:
        return HttpSession(self, actor, label)

    def send(self, sess: HttpSession, method: str, path: str, *, json_body: Any = None,
             step: str = "", params: dict | None = None) -> Response:
        url = path if path.startswith("http") else self.base_url + path
        assert_allowed(url, self.allow_hosts)
        headers = {"Accept": "application/json", "User-Agent": "PAWS/1.0 (lab scanner)"}
        if sess.cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in sess.cookies.items())
        if json_body is not None:
            headers["Content-Type"] = "application/json"
        t0 = time.perf_counter()
        # Never let httpx keep its own (shared) cookie jar: identity must come
        # only from this HttpSession, otherwise an "anonymous" probe could
        # silently carry another persona's cookie.
        self.client.cookies.clear()
        r = self.client.request(method, url, headers=headers, params=params,
                                content=json.dumps(json_body) if json_body is not None else None)
        elapsed = (time.perf_counter() - t0) * 1000
        self.client.cookies.clear()
        set_cookies = []
        for raw in r.headers.get_list("set-cookie"):
            sc = parse_set_cookie(raw)
            if sc is None:
                continue
            set_cookies.append(sc)
            sess.history.append(sc)
            if sc.deleted:
                sess.cookies.pop(sc.name, None)
            else:
                sess.cookies[sc.name] = sc.value
        try:
            data = r.json() if r.content else None
        except (json.JSONDecodeError, ValueError):
            data = r.text[:MAX_BODY]
        ex = Exchange(step=step or f"{method} {urlsplit(url).path}", actor=sess.actor,
                      session_label=sess.label, method=method, path=urlsplit(url).path,
                      request_body=json_body, status=r.status_code,
                      response_body=data if not isinstance(data, str) else data[:MAX_BODY],
                      set_cookies=[s.raw for s in set_cookies], elapsed_ms=elapsed)
        self.evidence.add(ex)
        return Response(r.status_code, data, r.headers, set_cookies, ex)

    def close(self) -> None:
        self.client.close()


def cookie_header_to_dict(header: str) -> dict[str, str]:
    c = SimpleCookie()
    c.load(header)
    return {k: m.value for k, m in c.items()}
