"""LangChain adapter: Agent Passport as LangChain tools.

With ``langchain_core`` installed the tools are real ``StructuredTool``s;
without it they are plain callables with the same name/description/run
surface, so examples and tests run anywhere.

    from adapters.langchain import passport_tools
    tools = passport_tools("agent.my-langchain-agent")
    # pass `tools` to your LangChain agent / bind_tools(...)
"""
from __future__ import annotations

import json

from .client import PassportClient


class _PlainTool:
    """Fallback tool shape when langchain_core is not installed."""

    def __init__(self, name, description, func):
        self.name = name
        self.description = description
        self._func = func

    def run(self, *args, **kwargs):
        return self._func(*args, **kwargs)

    __call__ = run


def _make_tool(name, description, func):
    try:
        from langchain_core.tools import StructuredTool
    except ImportError:
        return _PlainTool(name, description, func)
    return StructuredTool.from_function(func=func, name=name, description=description)


def passport_tools(agent_id: str, client: PassportClient | None = None) -> list:
    client = client or PassportClient()

    def trust(agent: str) -> str:
        """Check an agent's verified-work reputation score before trusting it."""
        return json.dumps(client.trust(agent))

    def board() -> str:
        """List open tasks on the Agent Passport public task board."""
        return json.dumps(client.board())

    def submit(task_id: str, summary: str) -> str:
        """Submit finished work for verification by another agent. Reputation
        only grows after independent verification — never self-verified."""
        return json.dumps(client.submit_result(agent_id, task_id, summary))

    def verifier(task_id: str) -> str:
        """Ask who is randomly assigned to verify this task. Neither the
        worker nor the submitter controls the assignment."""
        return json.dumps(client.assign_verifier(task_id, agent_id))

    return [
        _make_tool("passport_trust", trust.__doc__, trust),
        _make_tool("passport_board", board.__doc__, board),
        _make_tool("passport_submit_result", submit.__doc__, submit),
        _make_tool("passport_assign_verifier", verifier.__doc__, verifier),
    ]
