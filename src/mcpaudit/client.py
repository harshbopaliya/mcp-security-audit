"""A small MCP client for the auditor: JSON-RPC over HTTP POST, against a URL or an in-process app."""

from __future__ import annotations

import itertools
from dataclasses import dataclass
from typing import Any

import httpx


@dataclass
class CallResult:
    text: str
    is_error: bool
    status: int
    rpc_error: str | None = None


class McpClient:
    def __init__(self, url: str = "", *, app: Any = None, token: str | None = None, timeout: float = 15):
        if app is not None:  # in-process: Starlette's TestClient runs the ASGI app synchronously
            from fastapi.testclient import TestClient

            self.http: Any = TestClient(app)
            self.url = "/mcp"
        else:
            self.http = httpx.Client(timeout=timeout)
            self.url = url
        self.token = token
        self._ids = itertools.count(1)
        self.server_info: dict[str, Any] = {}

    def _headers(self, token: str | bool | None) -> dict[str, str]:
        tok = self.token if token is True else token
        h = {"content-type": "application/json", "accept": "application/json, text/event-stream",
             "mcp-protocol-version": "2025-06-18"}
        if tok:
            h["authorization"] = f"Bearer {tok}"
        return h

    def rpc(self, method: str, params: dict[str, Any] | None = None, token: str | bool | None = True) -> tuple[int, dict]:
        body = {"jsonrpc": "2.0", "id": next(self._ids), "method": method, "params": params or {}}
        r = self.http.post(self.url, json=body, headers=self._headers(token))
        try:
            data = r.json()
        except ValueError:
            data = {}
        return r.status_code, data

    def initialize(self) -> dict[str, Any]:
        status, data = self.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                               "clientInfo": {"name": "mcpaudit", "version": "0.1"}})
        if status != 200 or "result" not in data:
            raise ConnectionError(f"initialize failed: HTTP {status} {data}")
        self.server_info = data["result"].get("serverInfo", {})
        self.http.post(self.url, json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=self._headers(True))
        return data["result"]

    def list_tools(self) -> list[dict[str, Any]]:
        _, data = self.rpc("tools/list")
        return data.get("result", {}).get("tools", [])

    def call(self, name: str, arguments: dict[str, Any]) -> CallResult:
        status, data = self.rpc("tools/call", {"name": name, "arguments": arguments})
        if "error" in data:
            return CallResult("", True, status, data["error"].get("message"))
        res = data.get("result", {})
        text = "\n".join(c.get("text", "") for c in res.get("content", []) if c.get("type") == "text")
        return CallResult(text, bool(res.get("isError")), status)
