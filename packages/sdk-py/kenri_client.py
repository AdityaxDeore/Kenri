"""Zero-dependency Python SDK for the Kenri Tier 1 Stateless API."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, TypedDict


class PaginationMeta(TypedDict):
    total: int
    page: int
    per_page: int
    total_pages: int


class SchemeListResponse(TypedDict):
    data: list[dict[str, Any]]
    meta: PaginationMeta


class Decision(TypedDict, total=False):
    scheme_id: str
    version: str
    status: str
    as_of: str
    outcome: str
    missing_inputs: list[str] | None
    criteria: list[dict[str, Any]] | None
    verify: list[dict[str, Any]] | None
    hints: list[dict[str, Any]]
    assurance: str
    rulepack_digest: str
    decision_digest: str


class EvaluateResponse(TypedDict):
    data: Decision


class ScreenResponse(TypedDict):
    data: list[Decision]


class KenriApiError(Exception):
    def __init__(self, status: int, code: str, message: str, details: Any = None) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.details = details


class KenriClient:
    def __init__(self, base_url: str, timeout: float = 10.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _request(self, path: str, method: str = "GET", payload: dict[str, Any] | None = None) -> Any:
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Content-Type": "application/json"} if data is not None else {}
        req = urllib.request.Request(f"{self.base_url}{path}", data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", "replace")
            # A proxy or gateway can answer with plain text or HTML, so a body that
            # is not the API's JSON error still becomes a KenriApiError: the caller
            # gets the status and code instead of a JSONDecodeError.
            try:
                err = json.loads(raw).get("error", {}) if raw else {}
            except ValueError:
                err = {}
            if not isinstance(err, dict):
                err = {}
            raise KenriApiError(
                exc.code,
                err.get("code", "unknown_error"),
                err.get("message", str(exc)),
                err.get("details"),
            ) from exc

    def list_schemes(self, jurisdiction: str = "", category: str = "", q: str = "", page: int = 1, per_page: int = 20) -> SchemeListResponse:
        params = urllib.parse.urlencode(
            {
                k: v
                for k, v in {"jurisdiction": jurisdiction, "category": category, "q": q, "page": page, "per_page": per_page}.items()
                if v is not None and v != ""
            }
        )
        return self._request(f"/v1/schemes?{params}" if params else "/v1/schemes")

    def get_scheme_versions(self, scheme_id: str) -> Any:
        return self._request(f"/v1/schemes/{urllib.parse.quote(scheme_id, safe='')}/versions")

    def evaluate(self, rulepack: dict[str, Any], inputs: dict[str, Any], as_of: str) -> EvaluateResponse:
        return self._request("/v1/evaluate", method="POST", payload={"rulepack": rulepack, "inputs": inputs, "as_of": as_of})

    def screen(self, rulepacks: list[dict[str, Any]], inputs: dict[str, Any], as_of: str) -> ScreenResponse:
        return self._request("/v1/screen", method="POST", payload={"rulepacks": rulepacks, "inputs": inputs, "as_of": as_of})
