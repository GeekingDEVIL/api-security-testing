"""A thin httpx wrapper that keeps every exchange as evidence for the finding being built."""

from __future__ import annotations

import json
from typing import Any

import httpx

from secapi.findings import Exchange, Finding

MAX_BODY = 2000


def _body(response: httpx.Response) -> Any:
    text = response.text[:MAX_BODY]
    try:
        return json.loads(response.text) if len(response.text) <= MAX_BODY else text
    except ValueError:
        return text


def _summarize_body(json_body: Any, content: Any) -> Any:
    """Evidence must stay readable and small: a 5 MB payload is recorded by size, not by content."""
    if json_body is not None:
        serialized = json.dumps(json_body, default=str)
        return json_body if len(serialized) <= MAX_BODY else f"<json body, {len(serialized)} bytes>"
    if content is not None:
        if isinstance(content, bytes):
            return content[:200].decode(errors="replace") if len(content) <= MAX_BODY else f"<body, {len(content)} bytes>"
        return str(content)[:200]
    return None


class Client:
    def __init__(self, base_url: str, timeout: float = 10.0) -> None:
        # trust_env=False: the suite must talk to its targets directly, never through a corporate proxy.
        self.http = httpx.Client(base_url=base_url, timeout=timeout, trust_env=False, follow_redirects=False)
        self.base_url = base_url

    def close(self) -> None:
        self.http.close()

    def request(
        self,
        method: str,
        url: str,
        *,
        finding: Finding | None = None,
        note: str = "",
        **kwargs: Any,
    ) -> httpx.Response:
        response = self.http.request(method, url, **kwargs)
        if finding is not None:
            body = _summarize_body(kwargs.get("json"), kwargs.get("content"))
            finding.evidence.append(
                Exchange(
                    method=method,
                    url=str(response.request.url),
                    status=response.status_code,
                    request_headers={k: v for k, v in kwargs.get("headers", {}).items()},
                    request_body=body,
                    response_headers=dict(response.headers),
                    response_body=_body(response),
                    note=note,
                )
            )
        return response

    def get(self, url: str, **kw: Any) -> httpx.Response:
        return self.request("GET", url, **kw)

    def post(self, url: str, **kw: Any) -> httpx.Response:
        return self.request("POST", url, **kw)

    def patch(self, url: str, **kw: Any) -> httpx.Response:
        return self.request("PATCH", url, **kw)

    def delete(self, url: str, **kw: Any) -> httpx.Response:
        return self.request("DELETE", url, **kw)
