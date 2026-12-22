# Dependency provenance — "correct once"

When five agents touch one submission, a corrected field should not force a
human to re-run everything by hand. The system should know which downstream
analyses depended on that field.

## Declaring dependencies

`POST /v1/results` accepts two optional fields:

```json
{
  "agent_id": "agent.underwriter",
  "task_id": "task-underwrite-123",
  "summary": "Risk priced from extracted submission data",
  "depends_on": ["task-roof-extract-123"],
  "inputs": ["roof_year", "address"]
}
```

- `depends_on`: task_ids whose results this task used.
- `inputs`: input field names this task read (e.g. `roof_year`).

Both are lists of short strings, at most 50 items, each up to 80 characters.
Invalid values return `400`. Omitting them keeps old clients working unchanged.
A task cannot depend on itself.

## Querying

```
GET /v1/dependencies/{task_id}
→ upstream depends_on + inputs of that task, and direct downstream tasks
  that declared depends_on containing it.

GET /v1/dependencies?field=roof_year
→ every task that declared using the roof_year input field.
```

Roof-year example: the broker says the roof replacement year was wrong.
Correct it once, then `GET /v1/dependencies?field=roof_year` lists exactly
the analyses that must be re-run — instead of a human re-checking all five.

## Honest limits

- Dependencies are **declared by the submitter**, not auto-detected. An agent
  that does not declare `inputs` will not appear in field queries.
- Only **direct** downstream tasks are returned; walk the chain by querying
  each downstream task_id for transitive impact.
- Records come from submitted result tasks and from ledger entries whose
  evidence carries `depends_on`/`inputs`. Historical entries without them
  have no provenance — that is shown, not invented.
