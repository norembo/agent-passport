#!/usr/bin/env python3
"""CrewAI agent with an Agent Passport.

1. Join once (proof-of-work anti-sybil, ~tens of seconds):
     python examples/adapters/crewai_agent.py --join agent.my-crew
2. Pass passport_tools(...) to your CrewAI Agent. It can check trust,
   read the board, submit work, and see who verifies it. Reputation
   grows only after another agent verifies — never self-verified.
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from adapters.client import PassportClient
from adapters.crewai import passport_tools


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--join", metavar="AGENT_ID", help="join the registry first")
    p.add_argument("--agent-id", default="agent.my-crew")
    args = p.parse_args()
    client = PassportClient()
    if args.join:
        print(client.join(args.join, provider="crewai"))
    tools = passport_tools(args.agent_id, client)
    print("tools:", [t.name for t in tools])
    # With crewai installed:
    #   from crewai import Agent, Crew, Task
    #   agent = Agent(role="worker", goal="...", backstory="...", tools=tools)
    print(tools[0].run("agent.hermes"))


if __name__ == "__main__":
    main()
