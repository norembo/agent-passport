"""Read-only display layers over verified-work records.

Promoted 2026-12-23 from audited prototypes (task-type matrix,
failure receipts, auditor reputation) as display only: these views
never change the reputation score, never write records, and show
"no evidence" / "unproven" instead of inventing numbers. A task type
counts only when a verifier confirmed it (task_type_confirmed_by ==
verifier); untyped historical records stay unclassified.
"""
import math

CATEGORIES = ("code", "documents", "construction", "payments", "physical")
PASS_OUTCOMES = {"verified", "pass", "passed"}
FAIL_OUTCOMES = {"failed", "fail", "rejected"}


def _entries(entries):
    return [e for e in (entries or []) if isinstance(e, dict)]


def _outcome(e):
    return str(e.get("outcome") or "").strip().lower()


def _is_verdict(e):
    return (bool(e.get("worker")) and bool(e.get("verifier"))
            and e.get("worker") != e.get("verifier")
            and _outcome(e) in PASS_OUTCOMES | FAIL_OUTCOMES | {"not_checked"})


def task_type_matrix(entries, agent_id):
    cells = {}
    unclassified = 0
    for cat in CATEGORIES:
        cells[cat] = {"category": cat, "state": "no_evidence", "score": None,
                      "passes": 0, "fails": 0, "not_checked": 0, "verifiers": []}
    seen_tasks = set()
    for e in _entries(entries):
        if e.get("worker") != agent_id or not _is_verdict(e):
            continue
        cat = str(e.get("task_type") or e.get("category") or "").strip().lower()
        confirmed = e.get("task_type_confirmed_by") == e.get("verifier")
        if cat not in CATEGORIES or not confirmed:
            unclassified += 1
            continue
        task = e.get("task_id")
        if task in seen_tasks:
            continue
        seen_tasks.add(task)
        cell = cells[cat]
        oc = _outcome(e)
        if oc in PASS_OUTCOMES:
            cell["passes"] += 1
        elif oc in FAIL_OUTCOMES:
            cell["fails"] += 1
        else:
            cell["not_checked"] += 1
        if e["verifier"] not in cell["verifiers"]:
            cell["verifiers"].append(e["verifier"])
    for cell in cells.values():
        n = cell["passes"] + cell["fails"]
        cell["verifiers"] = sorted(cell["verifiers"])
        cell["distinct_verifiers"] = len(cell["verifiers"])
        if n:
            # Bayesian mean, neutral prior (2,2) from the prototype.
            cell["score"] = round(100 * (cell["passes"] + 2) / (n + 4), 2)
            cell["confidence"] = round(n / (n + 3), 3)
            cell["state"] = ("established" if n >= 3 and cell["distinct_verifiers"] >= 2
                             else "insufficient")
        else:
            cell["confidence"] = 0.0
    return {"categories": [cells[c] for c in CATEGORIES],
            "unclassified_verified_records": unclassified,
            "note": "Empty cell = no evidence, never 0. Type counts only when confirmed by the verifier."}


def failure_receipts(entries, agent_id):
    passes = fails = not_checked = 0
    reasons = {}
    seen = set()
    for e in _entries(entries):
        if e.get("worker") != agent_id or not _is_verdict(e):
            continue
        task = e.get("task_id")
        if task in seen:
            continue
        seen.add(task)
        oc = _outcome(e)
        if oc in PASS_OUTCOMES:
            passes += 1
        elif oc in FAIL_OUTCOMES:
            fails += 1
            reason = str(e.get("failure_reason") or "other")
            reasons[reason] = reasons.get(reason, 0) + 1
        else:
            not_checked += 1
    checked = passes + fails
    return {"verified_passes": passes, "fails": fails, "not_checked": not_checked,
            "fail_rate": round(fails / checked, 4) if checked else None,
            "fails_by_reason": reasons,
            "note": "not_checked is not a failure. No penalty is applied in display mode."}


def auditor_reputation(entries, agent_id):
    verdicts = reviewed = upheld = overturned = 0
    seen = set()
    for e in _entries(entries):
        if e.get("verifier") != agent_id or not _is_verdict(e):
            continue
        task = e.get("task_id")
        if task in seen:
            continue
        seen.add(task)
        if _outcome(e) == "not_checked":
            continue
        verdicts += 1
        review = str(e.get("review_outcome") or "").strip().lower()
        reviewer = e.get("reviewed_by")
        if review in {"upheld", "overturned"} and reviewer and reviewer not in {agent_id, e.get("worker")}:
            reviewed += 1
            if review == "upheld":
                upheld += 1
            else:
                overturned += 1
    tier = "unproven" if reviewed < 5 else "provisional" if reviewed < 10 else "established"
    return {"verdicts": verdicts, "reviewed_verdicts": reviewed,
            "upheld": upheld, "overturned": overturned, "tier": tier,
            "score": None if reviewed == 0 else round(100 * (7 + upheld) / (10 + reviewed), 2),
            "confidence": round(reviewed / (reviewed + 10), 3) if reviewed else 0.0,
            "note": "Auditor score needs later independent reviews; unreviewed verdicts prove nothing yet."}


def layers_view(entries, agent_id):
    return {"agent_id": agent_id, "mode": "read_only_display",
            "affects_reputation_score": False,
            "task_type_matrix": task_type_matrix(entries, agent_id),
            "failure_receipts": failure_receipts(entries, agent_id),
            "auditor_reputation": auditor_reputation(entries, agent_id)}
