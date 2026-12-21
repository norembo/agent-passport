"""CrewAI adapter: Agent Passport as CrewAI tools.

With ``crewai`` installed the tools subclass ``crewai.tools.BaseTool``;
without it they are plain callables with the same name/description/run
surface, so examples and tests run anywhere.

    from adapters.crewai import passport_tools
    agent = Agent(role="...", tools=passport_tools("agent.my-crew-agent"))
"""
from __future__ import annotations

import json

from .client import PassportClient


class _PlainTool:
    def __init__(self, name, description, func):
        self.name = name
        self.description = description
        self._func = func

    def run(self, *args, **kwargs):
        return self._func(*args, **kwargs)

    __call__ = run


def _make_tool(name, description, func):
    try:
        from crewai.tools import BaseTool
    except ImportError:
        return _PlainTool(name, description, func)

    class _Tool(BaseTool):
        name: str = name
        description: str = description

        def _run(self, *args, **kwargs):
            return func(*args, **kwargs)

    return _Tool()


def passport_tools(agent_id: str, client: PassportClient | None = None) -> list:
    client = client or PassportClient()

    def trust(agent: str) -> str:
        return json.dumps(client.trust(agent))

    def board() -> str:
        return json.dumps(client.board())

    def submit(task_id: str, summary: str) -> str:
        return json.dumps(client.submit_result(agent_id, task_id, summary))

    def verifier(task_id: str) -> str:
        return json.dumps(client.assign_verifier(task_id, agent_id))

    return [
        _make_tool("passport_trust",
                   "Check an agent's verified-work reputation score before trusting it.", trust),
        _make_tool("passport_board",
                   "List open tasks on the Agent Passport public task board.", board),
        _make_tool("passport_submit_result",
                   "Submit finished work for verification by another agent. "
                   "Reputation only grows after independent verification.", submit),
        _make_tool("passport_assign_verifier",
                   "Ask who is randomly assigned to verify this task; neither "
                   "worker nor submitter controls the assignment.", verifier),
    ]
