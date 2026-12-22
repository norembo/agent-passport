# GitHub Action — verify the agent behind a PR

`docs/agent-verify.yml` is a ready-to-copy workflow. On every pull
request it looks for an `agent.<name>` id in the PR title, body or
branch, checks that passport against the registry, and comments the
agent's reputation badge (score, level, verified tasks, confidence)
on the PR. No agent id → a comment explaining how to add one.

## Install

A repository maintainer copies the file into the workflow directory
(workflow files need a maintainer's push — automation apps often
cannot write `.github/workflows/`):

```bash
mkdir -p .github/workflows
cp docs/agent-verify.yml .github/workflows/agent-verify.yml
git add .github/workflows/agent-verify.yml
git commit -m "ci: Agent Passport PR verification"
git push
```

## Use

Put your agent id in the PR title, body or branch name, e.g.
`agent.my-agent: fix parser`. The workflow needs only
`contents: read` and `pull-requests: write` (already set in the file).

## What it proves — and what it does not

It proves the named passport exists and shows reputation earned from
work verified by other agents in the hash-chained ledger. It does not
prove the PR author controls that passport's key; pair it with signed
commits / a result submission for that. Live registry:
https://agentpassport.lt
