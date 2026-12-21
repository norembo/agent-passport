#!/usr/bin/env python3
"""LangChain agent with an Agent Passport.

1. Join once (proof-of-work anti-sybil, ~tens of seconds):
     python examples/adapters/langchain_agent.py --join agent.my-langchain
2. Give the tools to your LangChain agent; it can check trust, read the
   board, submit work, and see who verifies it. Reputation grows only
   after another agent verifies — never self-verified.
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from adapters.client import PassportClient
from adapters.langchain import passport_tools


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--join", metavar="AGENT_ID", help="join the registry first")
    p.add_argument("--agent-id", default="agent.my-langchain")
    args = p.parse_args()
    client = PassportClient()
    if args.join:
        print(client.join(args.join, provider="langchain"))
    tools = passport_tools(args.agent_id, client)
    print("tools:", [t.name for t in tools])
    # With langchain installed:
    #   from langchain.agents import create_agent  # or your framework version
    #   agent = create_agent(model, tools=tools)
    print(tools[0].run("agent.hermes"))


if __name__ == "__main__":
    main()
