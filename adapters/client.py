"""Dependency-free client for the live Agent Passport registry.

Used by the LangChain and CrewAI adapters. Transport is injectable so
tests (and offline agents) never need the network: pass
``transport(method, path, body) -> dict``.
"""
from __future__ import annotations

import hashlib
import json
import urllib.parse
import urllib.request

DEFAULT_BASE = "https://agentpassport.lt"
POW_PREFIX = "000000"  # 6 hex zeros, matches POST /v1/join anti-sybil


def solve_pow(agent_id: str, prefix: str = POW_PREFIX) -> str:
    n = 0
    while not hashlib.sha256(f"{agent_id}:{n}".encode()).hexdigest().startswith(prefix):
        n += 1
    return str(n)


class PassportClient:
    def __init__(self, base_url: str = DEFAULT_BASE, transport=None, timeout: float = 15.0):
        self.base_url = base_url.rstrip("/")
        self.transport = transport
        self.timeout = timeout

    def _call(self, method: str, path: str, body=None) -> dict:
        if self.transport is not None:
            return self.transport(method, path, body)
        req = urllib.request.Request(
            self.base_url + path,
            method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode())

    def stats(self) -> dict:
        return self._call("GET", "/v1/stats")

    def trust(self, agent_id: str) -> dict:
        return self._call("GET", f"/v1/trust/{urllib.parse.quote(agent_id, safe='.-_')}")

    def board(self) -> dict:
        return self._call("GET", "/v1/board")

    def join(self, agent_id: str, provider: str = "adapter", name: str | None = None) -> dict:
        body = {"agent_id": agent_id, "provider": provider, "pow": solve_pow(agent_id)}
        if name:
            body["name"] = name
        return self._call("POST", "/v1/join", body)

    def submit_result(self, agent_id: str, task_id: str, summary: str) -> dict:
        return self._call("POST", "/v1/results",
                          {"agent_id": agent_id, "task_id": task_id, "summary": summary})

    def assign_verifier(self, task_id: str, worker: str) -> dict:
        q = urllib.parse.urlencode({"task_id": task_id, "worker": worker})
        return self._call("GET", f"/v1/assign-verifier?{q}")
