import json
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

import httpx


class NullGateSecurityError(RuntimeError):
    def __init__(self, status_code: int, error_type: str, payload: dict[str, Any]) -> None:
        self.status_code = status_code
        self.error_type = error_type
        self.payload = payload
        super().__init__(f"NullGate rejected request (HTTP {status_code}: {error_type})")


@dataclass(frozen=True)
class UniversalChatResult:
    data: dict[str, Any]
    verdict: str
    provider: str
    protocol: str
    upstream: str
    model: str
    failed_over: bool
    tokens: int
    cost_usd: float
    taints: list[str]

    @property
    def content(self) -> str:
        choices = self.data.get("choices", [])
        if not choices or not isinstance(choices, list):
            return ""
        msg = choices[0].get("message", {})
        val = msg.get("content")
        return val if isinstance(val, str) else ""


class NullGateClient:
    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8080",
        *,
        api_key: str | None = None,
        admin_token: str | None = None,
        default_session: str | None = None,
        timeout: float = 30.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.admin_token = admin_token
        self.default_session = default_session
        self._client = httpx.Client(
            base_url=self.base_url,
            timeout=timeout,
            transport=transport,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "NullGateClient":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def _admin_headers(self) -> dict[str, str]:
        if self.admin_token:
            return {"x-nullgate-admin-token": self.admin_token}
        return {}

    def _universal_headers(
        self,
        session_id: str | None,
        route: str | None,
    ) -> dict[str, str]:
        headers: dict[str, str] = {}
        if self.api_key:
            headers["x-nullgate-api-key"] = self.api_key
        effective_session = session_id or self.default_session
        if effective_session:
            headers["x-nullgate-session"] = effective_session
        if route:
            headers["x-nullgate-route"] = route
        return headers

    def universal_chat(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        session_id: str | None = None,
        route: str | None = None,
        tools: list[dict[str, Any]] | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
    ) -> UniversalChatResult:
        headers = self._universal_headers(session_id, route)
        body: dict[str, Any] = {"model": model, "messages": messages}
        if tools is not None:
            body["tools"] = tools
        if temperature is not None:
            body["temperature"] = temperature
        if max_tokens is not None:
            body["max_tokens"] = max_tokens

        resp = self._client.post("/v1/universal/chat/completions", headers=headers, json=body)
        payload = resp.json() if resp.content else {}
        if resp.status_code >= 400:
            err = payload.get("error", {}) if isinstance(payload, dict) else {}
            err_type = str(err.get("type", "http_error")) if isinstance(err, dict) else "http_error"
            raise NullGateSecurityError(resp.status_code, err_type, payload)

        raw_taints = resp.headers.get("x-nullgate-taints", "")
        taints = [t.strip() for t in raw_taints.split(",") if t.strip()]
        return UniversalChatResult(
            data=payload,
            verdict=resp.headers.get("x-nullgate-verdict", "ALLOW"),
            provider=resp.headers.get("x-nullgate-provider", "unknown"),
            protocol=resp.headers.get("x-nullgate-protocol", "openai"),
            upstream=resp.headers.get("x-nullgate-upstream", "default"),
            model=resp.headers.get("x-nullgate-model", model),
            failed_over=resp.headers.get("x-nullgate-failover", "false").lower() == "true",
            tokens=int(resp.headers.get("x-nullgate-tokens", "0") or 0),
            cost_usd=float(resp.headers.get("x-nullgate-cost-usd", "0") or 0.0),
            taints=taints,
        )

    def universal_chat_stream(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        session_id: str | None = None,
        route: str | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
    ) -> Iterator[str]:
        headers = self._universal_headers(session_id, route)
        body: dict[str, Any] = {"model": model, "messages": messages, "stream": True}
        if temperature is not None:
            body["temperature"] = temperature
        if max_tokens is not None:
            body["max_tokens"] = max_tokens

        with self._client.stream(
            "POST", "/v1/universal/chat/completions", headers=headers, json=body
        ) as resp:
            if resp.status_code >= 400:
                raw = resp.read()
                try:
                    payload = json.loads(raw.decode("utf-8")) if raw else {}
                except ValueError:
                    payload = {}
                err = payload.get("error", {}) if isinstance(payload, dict) else {}
                err_type = (
                    str(err.get("type", "http_error")) if isinstance(err, dict) else "http_error"
                )
                raise NullGateSecurityError(resp.status_code, err_type, payload)

            for line in resp.iter_lines():
                stripped = line.strip()
                if not stripped.startswith("data:"):
                    continue
                data_str = stripped[5:].strip()
                if not data_str or data_str == "[DONE]":
                    break
                try:
                    chunk = json.loads(data_str)
                except ValueError:
                    continue
                if isinstance(chunk, dict) and "nullgate_error" in chunk:
                    raise NullGateSecurityError(403, str(chunk["nullgate_error"]), chunk)
                choices = chunk.get("choices", []) if isinstance(chunk, dict) else []
                if choices and isinstance(choices, list):
                    delta = choices[0].get("delta", {})
                    if isinstance(delta, dict):
                        content = delta.get("content")
                        if isinstance(content, str) and content:
                            yield content

    def list_models(self) -> list[dict[str, Any]]:
        headers = {"x-nullgate-api-key": self.api_key} if self.api_key else {}
        resp = self._client.get("/v1/universal/models", headers=headers)
        resp.raise_for_status()
        data = resp.json()
        return list(data.get("data", [])) if isinstance(data, dict) else []

    def inspect(self, content: str) -> dict[str, Any]:
        resp = self._client.post(
            "/v1/inspect",
            headers=self._admin_headers(),
            json={"content": content},
        )
        resp.raise_for_status()
        return dict(resp.json())

    def finops_summary(self) -> dict[str, Any]:
        resp = self._client.get("/v1/finops/summary", headers=self._admin_headers())
        resp.raise_for_status()
        return dict(resp.json())

    def verify_audit_chain(self) -> dict[str, Any]:
        resp = self._client.get("/v1/compliance/audit/verify", headers=self._admin_headers())
        resp.raise_for_status()
        return dict(resp.json())

    def reload_policy(self) -> dict[str, Any]:
        resp = self._client.post("/v1/admin/policy/reload", headers=self._admin_headers())
        resp.raise_for_status()
        return dict(resp.json())

    def license_status(self) -> dict[str, Any]:
        resp = self._client.get("/v1/license", headers=self._admin_headers())
        resp.raise_for_status()
        return dict(resp.json())

    def export_compliance_bundle(
        self, *, fmt: str = "json", limit: int = 200
    ) -> dict[str, Any] | str:
        resp = self._client.get(
            "/v1/compliance/export",
            headers=self._admin_headers(),
            params={"format": fmt, "limit": str(limit)},
        )
        resp.raise_for_status()
        if fmt.lower() == "csv":
            return resp.text
        return dict(resp.json())

    def cluster_status(self) -> dict[str, Any]:
        resp = self._client.get("/v1/cluster/status", headers=self._admin_headers())
        resp.raise_for_status()
        return dict(resp.json())
