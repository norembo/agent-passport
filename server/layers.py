"""Read-only display layers over verified-work records.

Promoted 2026-12-23 from audited prototypes (task-type matrix,
failure receipts, auditor reputation, model-version reputation,
portability proof) and 2026-12-24 (physical work receipt,
reputation confidence) as
display only: these views never change the reputation score, never
write records, and show "no evidence" / "unproven" instead of
inventing numbers. A task type counts only when a verifier confirmed
it (task_type_confirmed_by == verifier); untyped historical records
stay unclassified. Likewise a model version counts only when a
verifier confirmed it (model_version_confirmed_by == verifier);
unversioned historical records stay unversioned, never guessed.
"""
import base64
import binascii
import hashlib
import json
import math
import re
import unicodedata
from datetime import datetime, timedelta, timezone

CATEGORIES = ("code", "documents", "construction", "payments", "physical")
PASS_OUTCOMES = {"verified", "pass", "passed"}
FAIL_OUTCOMES = {"failed", "fail", "rejected"}


def _entries(entries):
    return [e for e in (entries or []) if isinstance(e, dict)]


def _outcome(e):
    return str(e.get("outcome") or "").strip().lower()


def _is_verdict(e):
    # Nobody verifies their own work -- under canonical identity
    # comparison, so a lookalike verifier id (agent.f-oo / agent.f0o
    # for agent.foo, confusable glyphs included) is the worker, not
    # an independent verifier. A verdict also requires a usable
    # verifier id: a string with a canonical identity form (an int,
    # a separator/format-char-only string, or an overlong id is not
    # a verifier and can never manufacture evidence or a distinct
    # verifier). The worker id must be usable the same way.
    # _canonical_id is defined with the reputation-confidence layer
    # below; it is resolved at call time.
    worker, verifier = e.get("worker"), e.get("verifier")
    if not isinstance(worker, str) or not isinstance(verifier, str):
        return False
    worker_canon = _canonical_id(worker)
    verifier_canon = _canonical_id(verifier)
    if worker_canon is None or verifier_canon is None:
        return False
    if worker_canon == verifier_canon:
        return False
    return _outcome(e) in PASS_OUTCOMES | FAIL_OUTCOMES | {"not_checked"}


def _task_key(e):
    task = e.get("task_id")
    try:
        hash(task)
    except TypeError:
        return ("unhashable", repr(task))
    return task


def task_type_matrix(entries, agent_id):
    cells = {}
    unclassified = 0
    for cat in CATEGORIES:
        cells[cat] = {"category": cat, "state": "no_evidence", "score": None,
                      "passes": 0, "fails": 0, "not_checked": 0, "verifiers": [],
                      "_verifier_by_canon": {}}
    seen_tasks = set()
    for e in _entries(entries):
        if e.get("worker") != agent_id or not _is_verdict(e):
            continue
        cat = str(e.get("task_type") or e.get("category") or "").strip().lower()
        confirmed = e.get("task_type_confirmed_by") == e.get("verifier")
        if cat not in CATEGORIES or not confirmed:
            unclassified += 1
            continue
        task = _task_key(e)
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
        # Distinct verifiers are canonical identities: lookalike
        # verifier ids (agent.b / agent.8, separator or confusable
        # variants) are one verifier, never two.
        verifier_canon = _canonical_id(e["verifier"])
        if verifier_canon not in cell["_verifier_by_canon"]:
            cell["_verifier_by_canon"][verifier_canon] = e["verifier"]
    for cell in cells.values():
        n = cell["passes"] + cell["fails"]
        cell["verifiers"] = sorted(cell.pop("_verifier_by_canon").values(),
                                   key=str)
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
        task = _task_key(e)
        if task in seen:
            continue
        seen.add(task)
        oc = _outcome(e)
        if oc in PASS_OUTCOMES:
            passes += 1
        elif oc in FAIL_OUTCOMES:
            fails += 1
            raw_reason = e.get("failure_reason")
            # Privacy: only controlled ASCII reason codes are echoed;
            # free text is bucketed, never returned verbatim.
            reason = raw_reason if (isinstance(raw_reason, str)
                                    and re.fullmatch(
                                        r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}",
                                        raw_reason)) else "other"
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
        task = _task_key(e)
        if task in seen:
            continue
        seen.add(task)
        if _outcome(e) == "not_checked":
            continue
        verdicts += 1
        review = str(e.get("review_outcome") or "").strip().lower()
        # A review counts only from a usable reviewer id that is
        # canonically neither the auditor nor the worker: a
        # lookalike of either (separator/homoglyph/confusable
        # variant) is self-review, not an independent review.
        reviewer_canon = _canonical_id(e.get("reviewed_by"))
        if review in {"upheld", "overturned"} \
                and reviewer_canon is not None \
                and reviewer_canon != _canonical_id(agent_id) \
                and reviewer_canon != _canonical_id(e.get("worker")):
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


def _version_label(value):
    """Normalized display label, or None if not a safe version string.

    NFC + collapsed whitespace; identity is case-folded by the caller.
    Format/bidi/control characters (Unicode Cf/Cc) are rejected, as in
    the prototype, so look-alike labels cannot split one version.
    """
    if not isinstance(value, str):
        return None
    label = " ".join(unicodedata.normalize("NFC", value).split())
    if not label or len(label) > 128:
        return None
    if any(unicodedata.category(ch) in {"Cf", "Cc"} for ch in label):
        return None
    return label


def _result_score(e):
    score = e.get("result_score")
    if isinstance(score, bool) or not isinstance(score, (int, float)):
        return None
    if isinstance(score, int):
        return float(score) if 0 <= score <= 100 else None
    if not math.isfinite(score) or not 0 <= score <= 100:
        return None
    return float(score)


def model_version_reputation(entries, agent_id):
    """Version chain from verifier-confirmed model_version records.

    Display only, prototype formula: root prior 50; a child inherits
    min(50 + 0.7 * (parent_effective - 50), 75), and for a weak parent
    (effective < 50) at most parent_effective + 5. Effective blends the
    prior (weight 3) with the version's own checked result_scores.
    Without a confirmed version, or without result_scores, no number
    is invented: state is no_evidence / unscored and scores are null.
    Chain order is first confirmed record order in the ledger.
    """
    versions = {}
    order = []
    unversioned = 0
    seen = set()
    for e in _entries(entries):
        if e.get("worker") != agent_id or not _is_verdict(e):
            continue
        task = _task_key(e)
        if task in seen:
            continue
        seen.add(task)
        label = _version_label(e.get("model_version"))
        confirmed = e.get("model_version_confirmed_by") == e.get("verifier")
        if label is None or not confirmed:
            unversioned += 1
            continue
        key = label.casefold()
        if key not in versions:
            versions[key] = {"version": label, "passes": 0, "fails": 0,
                             "not_checked": 0, "verifiers": set(),
                             "_scores": [], "_unscored": 0}
            order.append(key)
        v = versions[key]
        oc = _outcome(e)
        if oc in PASS_OUTCOMES:
            v["passes"] += 1
        elif oc in FAIL_OUTCOMES:
            v["fails"] += 1
        else:
            v["not_checked"] += 1
            continue
        score = _result_score(e)
        if score is None:
            v["_unscored"] += 1
        else:
            v["_scores"].append(score)
        # Canonical identity: lookalike verifier ids are one.
        v["verifiers"].add(_canonical_id(e["verifier"]))
    out = []
    parent_effective = None
    for i, key in enumerate(order):
        v = versions[key]
        checked = v["passes"] + v["fails"]
        if i == 0:
            prior = 50.0
        elif parent_effective is None:
            prior = None
        else:
            prior = min(50 + 0.7 * (parent_effective - 50), 75.0)
            if parent_effective < 50:
                prior = min(prior, parent_effective + 5)
        if prior is not None and checked and not v["_unscored"]:
            effective = (3 * prior + sum(v["_scores"])) / (3 + checked)
            state = "established" if checked >= 5 else "earning"
        elif prior is not None and not checked:
            effective = prior
            state = "inherited_only"
        else:
            effective = None
            state = "unscored"
        out.append({
            "version": v["version"],
            "parent_version": out[-1]["version"] if out else None,
            "state": state,
            "inherited_prior": round(prior, 2) if prior is not None else None,
            "effective_score": round(effective, 2) if effective is not None else None,
            "prior_share": round(3 / (3 + checked), 3) if effective is not None else None,
            "passes": v["passes"], "fails": v["fails"],
            "not_checked": v["not_checked"],
            "distinct_verifiers": len(v["verifiers"]),
        })
        # An unearned (inherited_only) version cannot be a parent:
        # generation churn must not compound inheritance (prototype rule).
        parent_effective = effective if checked else None
    return {"state": "no_evidence" if not out else "versioned",
            "current_version": out[-1]["version"] if out else None,
            "versions": out,
            "unversioned_verified_records": unversioned,
            "note": "Version counts only when confirmed by the verifier; "
                    "unversioned records are never guessed. Display only."}


_ASCII_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")


def _is_ascii_id(value):
    return isinstance(value, str) and _ASCII_ID_RE.match(value) is not None


def _is_strict_utc(value):
    if not isinstance(value, str):
        return False
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return False
    return parsed.strftime("%Y-%m-%dT%H:%M:%SZ") == value


def portability_proof(entries, agent_id, now=None):
    """Export-readiness for a signed portable reputation package.

    Display only, promoted from the audited portability prototype
    (241 tests, PASS WITH NOTES). This view does NOT issue a signed
    package: the prototype signer is pure Python and not constant-time,
    so it must never hold a production key. Until a production signer
    (checked library / hardware signer) and a published registry public
    key exist, signed_package_available stays false.

    A checked record is exportable only when it already carries every
    field the package format requires: plain ASCII task/worker/verifier
    ids, a result_score and evidence_hash each confirmed by the
    verifier (``*_confirmed_by == verifier``), a 64-hex evidence_hash, a
    strict UTC date, and (for failures) an ASCII reason code with
    score <= 40. Missing fields are counted, never invented: historical
    records without result_score/evidence_hash stay not exportable, so
    completeness is partial and no export score is shown for them.
    The export score, when shown, is recomputed from exportable records
    only with the prototype formula (prior 50, weight 3; a failure can
    never raise the score above the verified+prior base) and is always
    labelled full / partial / insufficient-data.
    """
    total_verified = total_failures = not_checked = 0
    exportable_verified = []   # score_x100 values
    exportable_failures = []
    missing = {"task_id": 0, "verifier": 0, "result_score": 0,
               "evidence_hash": 0, "date": 0, "reason_code": 0}
    seen_tasks = set()
    duplicate_records = 0
    seen_evidence = set()
    seen_export_tasks = set()
    duplicate_evidence = 0
    agent_ok = _is_ascii_id(agent_id)
    if now is None:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    for index, e in enumerate(_entries(entries)):
        if e.get("worker") != agent_id or not _is_verdict(e):
            continue
        raw_task = e.get("task_id")
        if raw_task is None:
            task = ("missing-task", index)  # missing ids never dedup
        elif isinstance(raw_task, str):
            task = ("task", raw_task)
        else:
            task = ("task", type(raw_task).__name__, repr(raw_task))
        if task in seen_tasks:
            # A duplicate/conflicting verdict is never silently dropped
            # from the claim: it is counted and forces partial below.
            duplicate_records += 1
            continue
        seen_tasks.add(task)
        oc = _outcome(e)
        if oc in PASS_OUTCOMES:
            total_verified += 1
            failure = False
        elif oc in FAIL_OUTCOMES:
            total_failures += 1
            failure = True
        else:
            not_checked += 1
            continue
        ok = agent_ok
        if not _is_ascii_id(e.get("task_id")):
            missing["task_id"] += 1
            ok = False
        if not _is_ascii_id(e.get("verifier")):
            missing["verifier"] += 1
            ok = False
        score = _result_score(e)
        if e.get("result_score_confirmed_by") != e.get("verifier"):
            score = None  # unconfirmed score is not exportable evidence
        if score is None or (failure and score > 40):
            missing["result_score"] += 1
            ok = False
        evidence = e.get("evidence_hash")
        if e.get("evidence_hash_confirmed_by") != e.get("verifier"):
            evidence = None
        if not (isinstance(evidence, str) and _HEX64_RE.match(evidence)):
            missing["evidence_hash"] += 1
            ok = False
        date = e.get("date") or e.get("timestamp") or e.get("created_at")
        if not _is_strict_utc(date) or date > now:
            missing["date"] += 1
            ok = False
        if failure and not _is_ascii_id(e.get("failure_reason")):
            missing["reason_code"] += 1
            ok = False
        if ok and evidence in seen_evidence:
            duplicate_evidence += 1
            ok = False
        if ok and e["task_id"].casefold() in seen_export_tasks:
            ok = False
        if ok:
            seen_evidence.add(evidence)
            seen_export_tasks.add(e["task_id"].casefold())
            target = exportable_failures if failure else exportable_verified
            target.append(int(round(score * 100)))
    checked = total_verified + total_failures
    exportable = len(exportable_verified) + len(exportable_failures)
    if checked == 0 or exportable == 0:
        completeness = "partial" if checked else "full"
        score_label = "insufficient-data"
        export_score = None
        state = "no_evidence" if checked == 0 else "not_ready"
    else:
        completeness = ("full" if exportable == checked
                        and duplicate_records == 0
                        and total_verified <= 500 and total_failures <= 500
                        else "partial")
        score_label = completeness
        base = (3 * 5000 + sum(exportable_verified)) / (3 + len(exportable_verified))
        capped = sum(min(f, base) for f in exportable_failures)
        export_score = round(
            (3 * 5000 + sum(exportable_verified) + capped)
            / (3 + exportable) / 100, 2)
        if total_verified > 500 or total_failures > 500:
            export_score = None  # no single package could carry it
        state = "ready_unsigned" if completeness == "full" else "partial"
    return {
        "state": state,
        "signed_package_available": False,
        "signing": "not_configured",
        "completeness": completeness,
        "score_label": score_label,
        "export_score": export_score,
        "total_verified_records": total_verified,
        "total_failure_records": total_failures,
        "not_checked_records": not_checked,
        "exportable_verified_records": len(exportable_verified),
        "exportable_failure_records": len(exportable_failures),
        "not_exportable_records": checked - exportable,
        "duplicate_evidence_hash_records": duplicate_evidence,
        "duplicate_records": duplicate_records,
        "agent_id_valid": agent_ok,
        "missing_fields": missing,
        "max_records_per_list": 500,
        "max_validity_days": 90,
        "note": "Read-only export readiness only: no signed package is "
                "issued here and the score is unchanged. A record counts "
                "as exportable only with verifier-confirmed result_score "
                "and evidence_hash and a date already on the record; missing "
                "fields are counted, never invented. Offline verification "
                "cannot see revocations after issue, so packages expire "
                "within 90 days.",
    }


_RECEIPT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}\Z")
_RECEIPT_ROOT_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
RECEIPT_TRUST_TIERS = ("attested_hardware", "webauthn", "software_key", "none")
_RECEIPT_FIELDS = ("receipt_id", "receipt_confirmed_by",
                   "receipt_evidence_root", "receipt_not_checked_count",
                   "receipt_trust_tier")


def physical_work_receipt(entries, agent_id):
    """Physical-work receipt evidence already on verified-work records.

    Display only, promoted 2026-12-24 from the audited receipt
    prototype (180 tests, PASS WITH NOTES). A receipt is on-site
    evidence for physical work that cannot be checked from a screen;
    a receipt alone gives 0 reputation. Only an independent verifier
    verdict counts, and nobody verifies their own work.

    This view derives counts only from records already in the record
    set. A record counts as a confirmed receipt only when it carries
    every receipt field and the verifier confirmed it
    (``receipt_confirmed_by == verifier``): a plain ASCII
    ``receipt_id``, a ``receipt_evidence_root`` of the form
    ``sha256:<64 lowercase hex>``, and ``receipt_not_checked_count``
    between 1 and 100 -- declaring what was not checked is mandatory
    and can never be empty. ``receipt_trust_tier``, when present,
    must be one of the prototype tiers. Records carrying receipt
    fields that fail any check are counted as unconfirmed or
    malformed, never guessed and never echoed: no receipt id, no
    location, no address and no free-text reason leaves this view,
    only aggregate counts. The same receipt id, evidence root or
    task counts once; repeats are counted as duplicates. With no
    confirmed receipt the state is ``no_evidence`` and the score
    stays ``null`` -- no number is invented.
    """
    passes = fails = not_checked = 0
    duplicates = 0
    unconfirmed = 0
    verifiers = set()
    by_tier = {tier: 0 for tier in RECEIPT_TRUST_TIERS}
    by_tier["unspecified"] = 0
    seen_receipts = set()
    seen_roots = set()
    seen_tasks = set()
    agent_ok = _is_ascii_id(agent_id)
    for e in _entries(entries):
        if e.get("worker") != agent_id or not _is_verdict(e):
            continue
        if not any(field in e for field in _RECEIPT_FIELDS):
            continue  # historical record without receipt metadata
        receipt_id = e.get("receipt_id")
        root = e.get("receipt_evidence_root")
        declared = e.get("receipt_not_checked_count")
        tier = e.get("receipt_trust_tier")
        valid = (
            agent_ok
            and _is_ascii_id(e.get("verifier"))
            and e.get("receipt_confirmed_by") == e.get("verifier")
            and isinstance(receipt_id, str)
            and _RECEIPT_ID_RE.match(receipt_id) is not None
            and isinstance(root, str)
            and _RECEIPT_ROOT_RE.match(root) is not None
            and type(declared) is int and 1 <= declared <= 100
            and (tier is None or tier in RECEIPT_TRUST_TIERS)
        )
        if not valid:
            unconfirmed += 1
            continue
        task = e.get("task_id")
        task_key = task.casefold() if isinstance(task, str) else None
        if (receipt_id.casefold() in seen_receipts
                or root in seen_roots
                or (task_key is not None and task_key in seen_tasks)):
            duplicates += 1
            continue
        seen_receipts.add(receipt_id.casefold())
        seen_roots.add(root)
        if task_key is not None:
            seen_tasks.add(task_key)
        oc = _outcome(e)
        if oc in PASS_OUTCOMES:
            passes += 1
        elif oc in FAIL_OUTCOMES:
            fails += 1
        else:
            not_checked += 1
        # Canonical identity: lookalike verifier ids are one.
        verifiers.add(_canonical_id(e["verifier"]))
        by_tier[tier if tier is not None else "unspecified"] += 1
    confirmed = passes + fails + not_checked
    return {
        "state": "no_evidence" if confirmed == 0 else "receipts_recorded",
        "score": None,
        "receipt_alone_reputation": 0,
        "confirmed_receipts": confirmed,
        "verified_passes": passes,
        "fails": fails,
        "not_checked": not_checked,
        "distinct_verifiers": len(verifiers),
        "by_trust_tier": by_tier,
        "duplicate_receipt_records": duplicates,
        "unconfirmed_or_malformed_receipt_records": unconfirmed,
        "requirements": {
            "not_checked_mandatory": True,
            "not_checked_min_items": 1,
            "independent_verifier_required": True,
            "verifier_must_differ_from_worker": True,
            "receipt_alone_gives_reputation": False,
            "only_independent_verifier_verdict_counts": True,
        },
        "note": "A receipt alone gives 0 reputation: only an "
                "independent verifier verdict counts, and declaring "
                "what was not checked is mandatory. Display only -- "
                "counts come from records already present, missing "
                "or unconfirmed receipt fields are never invented, "
                "and no location, address or free-text detail is shown.",
    }


# --- Reputation confidence ---------------------------------------------
# Promoted 2026-12-24 from the audited reputation-confidence prototype
# (133 tests, PASS WITH NOTES). Constants are policy choices from the
# prototype, not measured laws; calibrate before any scoring use.
_CONF_PRIOR = 2.0          # neutral prior pseudo-count on each side
_CONF_VERIFIER_CAP = 4.0   # max effective records per verifier
_CONF_SAMPLE_SCALE = 6.0
_CONF_DIVERSITY_SCALE = 2.0
_CONF_TIME_BASE = 0.7
_CONF_TIME_SCALE = 3.0
_CONF_WILSON_Z = 1.959963984540054
_CONF_LABELS = ((0.65, "high"), (0.35, "medium"), (0.10, "low"))
# Lookalikes folded for identity comparison (from the prototype):
# Cyrillic/Greek/Armenian/Cherokee/Latin-exotic twins of ASCII letters.
_CONF_CONFUSABLES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
    "к": "k", "м": "m", "н": "h", "т": "t", "в": "b", "і": "i", "ј": "j",
    "ѕ": "s", "һ": "h", "ԁ": "d", "п": "n", "э": "e", "є": "e",
    "ӏ": "l", "Ӏ": "l",
    "ο": "o", "α": "a", "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "κ": "k",
    "ν": "v", "ε": "e", "μ": "u", "β": "b", "ω": "w", "η": "n", "ι": "i",
    "ϲ": "c", "Ϲ": "c", "ς": "c", "σ": "c",
    "օ": "o", "ո": "n", "ս": "u", "հ": "h", "ց": "g",
    "Ꭺ": "a", "ꭺ": "a",
    "ɑ": "a", "ɐ": "a", "ə": "e", "ɡ": "g", "ı": "i", "ł": "l", "ø": "o",
    "đ": "d", "æ": "ae", "œ": "oe", "ð": "d", "þ": "th", "ſ": "s",
    "ƒ": "f", "ɨ": "i", "ʉ": "u", "ʌ": "v",
    "ʙ": "b", "ᴄ": "c", "ᴅ": "d", "ᴇ": "e", "ꜰ": "f", "ɢ": "g", "ʜ": "h",
    "ɪ": "i", "ᴊ": "j", "ᴋ": "k", "ʟ": "l", "ᴍ": "m", "ɴ": "n", "ᴏ": "o",
    "ᴘ": "p", "ʀ": "r", "ꜱ": "s", "ᴛ": "t", "ᴜ": "u", "ᴠ": "v", "ᴡ": "w",
    "ʏ": "y", "ᴢ": "z",
}
# Digit/letter homoglyph classes folded to the digit: 1/l/I, 0/O, 5/S,
# 8/B. Conservative merging can only merge verifiers, never split one
# party into many; a registry must not issue legitimately distinct ids
# differing only by these glyphs (canonical-id note).
_CONF_HOMOGLYPH = {"l": "1", "i": "1", "o": "0", "s": "5", "b": "8"}


def _canonical_id(value):
    """Canonical identity form, or None if not a usable id string."""
    if not isinstance(value, str) or len(value) > 256:
        return None
    out = []
    for ch in unicodedata.normalize("NFKD", value):
        if unicodedata.category(ch) in ("Mn", "Me", "Cf", "Cc"):
            continue
        ch = _CONF_CONFUSABLES.get(ch, ch)
        for folded in ch.casefold():
            for c in _CONF_CONFUSABLES.get(folded, folded):
                c = _CONF_HOMOGLYPH.get(c, c)
                if c.isalnum():
                    out.append(c)
    return "".join(out) or None


def reputation_confidence(entries, agent_id, now=None):
    """Score shown with how much verified evidence stands behind it.

    Display only. Checked pass/fail verdicts by a verifier who is not
    the worker (canonical comparison, alias variants included) are
    weighted with a per-verifier cap, so one verifier -- however many
    records they file -- can never create high confidence alone
    (cap ~0.13, "low"). The display score shrinks toward neutral 50
    while evidence is thin; confidence combines effective sample
    size, verifier diversity and spread over UTC days. Empty evidence
    is neutral 50 with confidence 0 and label "insufficient", never 0.

    Honest limits: confidence measures how much diverse evidence backs
    the score, not whether verdicts were correct or distinct verifier
    ids are distinct real parties (colluding/Sybil ids are a registry
    identity problem). Dates must already be on the record as strict
    UTC and not in the future; missing/future dates are excluded and
    counted, never invented. Constants are uncalibrated policy
    choices. This view never changes the reputation score.
    """
    if now is None:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    worker = _canonical_id(agent_id)
    excluded_self = excluded_future = excluded_no_date = 0
    malformed = duplicates = not_checked = 0
    by_task = {}          # canonical task -> set of signatures
    task_records = {}     # canonical task -> record count
    not_checked_tasks = set()
    for e in _entries(entries):
        if e.get("worker") != agent_id:
            continue
        oc = _outcome(e)
        if oc == "not_checked":
            verifier = _canonical_id(e.get("verifier"))
            task = _canonical_id(e.get("task_id"))
            if (worker is not None and verifier is not None
                    and verifier != worker and task is not None):
                not_checked_tasks.add(task)
            continue
        if oc not in PASS_OUTCOMES | FAIL_OUTCOMES:
            continue
        verifier = _canonical_id(e.get("verifier"))
        task = _canonical_id(e.get("task_id"))
        if worker is None or verifier is None or task is None:
            malformed += 1
            continue
        if verifier == worker:
            excluded_self += 1
            continue
        date = e.get("date") or e.get("timestamp") or e.get("created_at")
        if not _is_strict_utc(date):
            excluded_no_date += 1
            continue
        if date > now:
            excluded_future += 1
            continue
        signature = (verifier, oc in PASS_OUTCOMES, date[:10])
        by_task.setdefault(task, set()).add(signature)
        task_records[task] = task_records.get(task, 0) + 1
    not_checked = len(not_checked_tasks)
    counted_signatures = []
    for task, signatures in by_task.items():
        outcomes = {sig[1] for sig in signatures}
        if len(outcomes) > 1:
            # Contradictory verdicts for one task: neither side is
            # silently chosen; the task is dropped from the evidence.
            duplicates += task_records[task]
            continue
        # Agreeing corroboration counts once, attributed
        # deterministically to the smallest canonical verifier (and
        # that verifier's earliest day) so the result is independent
        # of input order and a non-attributed duplicate cannot
        # manufacture time spread.
        attributed = min(sig[0] for sig in signatures)
        counted_signatures.append(
            (attributed, outcomes.pop(),
             min(sig[2] for sig in signatures if sig[0] == attributed)))
        duplicates += task_records[task] - 1
    per_verifier = {}
    buckets = set()
    pass_count = fail_count = 0
    for verifier, passed, day in counted_signatures:
        counts = per_verifier.setdefault(verifier, [0, 0])
        counts[0 if passed else 1] += 1
        if passed:
            pass_count += 1
        else:
            fail_count += 1
        buckets.add(day)
    pass_eff = fail_eff = 0.0
    eff_by_verifier = []
    for verifier in sorted(per_verifier):
        passes, fails = per_verifier[verifier]
        total = passes + fails
        eff_total = _CONF_VERIFIER_CAP * total / (total + _CONF_VERIFIER_CAP)
        eff_by_verifier.append(eff_total)
        pass_eff += eff_total * passes / total
        fail_eff += eff_total * fails / total
    n_eff = pass_eff + fail_eff
    counted = pass_count + fail_count
    base = {
        "state": "no_evidence" if counted == 0 else "evidence_recorded",
        "pass_count": pass_count, "fail_count": fail_count,
        "counted_records": counted, "not_checked_records": not_checked,
        "distinct_verifiers": len(per_verifier),
        "time_buckets": len(buckets),
        "excluded_self_verified": excluded_self,
        "excluded_future": excluded_future,
        "excluded_missing_date": excluded_no_date,
        "malformed_records": malformed,
        "duplicate_records": duplicates,
        "note": "Confidence shows how much diverse verified evidence "
                "backs the score, not whether verdicts were correct. "
                "One verifier alone stays low however many records "
                "they file; the display score shrinks toward neutral "
                "50 while evidence is thin. Distinct verifier ids "
                "are not proven to be distinct real parties, and "
                "ids differing only by lookalike glyphs are treated "
                "as one identity. Display only -- the reputation "
                "score is unchanged.",
    }
    if n_eff <= 0:
        return {**base, "raw_score": 50.0, "display_score": 50.0,
                "confidence": 0.0, "label": "insufficient",
                "interval": [0.0, 100.0], "effective_sample_size": 0.0,
                "effective_verifiers": 0.0, "unweighted_rate": 50.0}
    raw = 100.0 * pass_eff / n_eff
    display = 100.0 * (pass_eff + _CONF_PRIOR) / (n_eff + 2 * _CONF_PRIOR)
    hhi = sum((eff / n_eff) ** 2 for eff in eff_by_verifier)
    eff_verifiers = 1.0 / hhi if hhi > 0 else 0.0
    sample = n_eff / (n_eff + _CONF_SAMPLE_SCALE)
    diversity = eff_verifiers / (eff_verifiers + _CONF_DIVERSITY_SCALE)
    time_factor = _CONF_TIME_BASE + (1.0 - _CONF_TIME_BASE) * (
        len(buckets) / (len(buckets) + _CONF_TIME_SCALE))
    confidence = min(1.0, max(0.0, sample * diversity * time_factor))
    label = next((name for threshold, name in _CONF_LABELS
                  if confidence >= threshold), "insufficient")
    p = pass_eff / n_eff
    z2 = _CONF_WILSON_Z ** 2
    denom = 1.0 + z2 / n_eff
    centre = (p + z2 / (2.0 * n_eff)) / denom
    margin = _CONF_WILSON_Z * math.sqrt(
        p * (1.0 - p) / n_eff + z2 / (4.0 * n_eff * n_eff)) / denom
    low = 0.0 if pass_eff <= 0 else max(0.0, centre - margin) * 100.0
    high = 100.0 if pass_eff >= n_eff else min(1.0, centre + margin) * 100.0
    return {**base, "raw_score": round(raw, 2),
            "display_score": round(display, 2),
            "confidence": round(confidence, 4), "label": label,
            "interval": [round(low, 2), round(high, 2)],
            "effective_sample_size": round(n_eff, 4),
            "effective_verifiers": round(eff_verifiers, 4),
            "unweighted_rate": round(100.0 * pass_count / counted, 2)}



# --- Checkpoint gate for every layer ----------------------------------
# verify_chain() alone cannot detect suffix truncation: a valid prefix
# of the ledger is still a valid chain, and dropping trailing failures
# inflates the confidence display score (Hermes HIGH). The daily signed
# transparency checkpoint anchors (record_count, ledger_head_hash), so
# every layer is computed only over the checkpoint-covered prefix --
# whose hash chain is also recomputed inside the gate -- and fails
# closed (no-evidence states, neutral confidence) without a verified
# checkpoint. Entries past the checkpoint are newer than it and are
# not counted until the next checkpoint covers them.
CHECKPOINT_TYPE = "agent-passport-daily-checkpoint"
CHECKPOINT_VERSION = 1


def _canonical_json_bytes(obj):
    """Canonical JSON of a checkpoint: sorted keys, no spaces, UTF-8."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def _pem_der(public_key_pem):
    """DER bytes from a PEM public key, or None if not parseable PEM."""
    if isinstance(public_key_pem, str):
        public_key_pem = public_key_pem.encode("utf-8", "ignore")
    if not isinstance(public_key_pem, (bytes, bytearray)):
        return None
    lines = [line.strip() for line in bytes(public_key_pem).splitlines()
             if line.strip() and not line.strip().startswith(b"-----")]
    if not lines:
        return None
    try:
        return base64.b64decode(b"".join(lines), validate=True)
    except (binascii.Error, ValueError):
        return None


def _key_id_candidates(public_key_pem):
    """Plausible key_id derivations for a PEM Ed25519 public key.

    The pinned key_id is a SHA-256 hex digest; which exact bytes were
    hashed (raw 32-byte key, DER SubjectPublicKeyInfo, PEM text, or a
    base64/hex spelling of those) is a signer implementation detail.
    Computing every plausible form lets the gate recognise the pinned
    key when the derivation is one of these. If none matches, the
    envelope key_id must still equal the pinned constant (checked by
    the caller) -- that is weaker, so a future signer should publish
    the derivation; see verify_checkpoint.
    """
    der = _pem_der(public_key_pem)
    if der is None:
        return set()
    raw = der[-32:] if len(der) >= 32 else der
    pem = public_key_pem.encode("utf-8", "ignore") \
        if isinstance(public_key_pem, str) else bytes(public_key_pem)
    forms = (raw, der, pem.strip(),
             base64.b64encode(raw), base64.b64encode(der),
             raw.hex().encode("ascii"), der.hex().encode("ascii"))
    return {hashlib.sha256(form).hexdigest() for form in forms}


def _ed25519_verify(public_key_pem, payload, signature):
    """(ok, reason) via the cryptography library, imported lazily.

    Fail closed when the library is unavailable: an unverifiable
    checkpoint must never count as verified.
    """
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization
    except ImportError:
        return False, "signature_verification_unavailable"
    try:
        key = serialization.load_pem_public_key(
            public_key_pem.encode("utf-8")
            if isinstance(public_key_pem, str) else bytes(public_key_pem))
    except Exception:
        return False, "invalid_public_key"
    try:
        key.verify(signature, payload)
    except InvalidSignature:
        return False, "bad_signature"
    except Exception:
        return False, "bad_signature"
    return True, None


def _parse_now(now):
    """Aware UTC datetime from a datetime / ISO string, or None.

    None means the current UTC time. A naive value is read as UTC;
    an unparseable value returns None so callers fail closed instead
    of silently falling back to wall-clock time.
    """
    if now is None:
        return datetime.now(timezone.utc)
    if isinstance(now, str):
        text = now.strip()
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        try:
            now = datetime.fromisoformat(text)
        except ValueError:
            return None
    if not isinstance(now, datetime):
        return None
    if now.tzinfo is None:
        return now.replace(tzinfo=timezone.utc)
    return now.astimezone(timezone.utc)


def _checkpoint_freshness_reason(checkpoint, now):
    """None if the checkpoint is fresh, else a stable reason string.

    A signed checkpoint anchors a prefix, but an old one must not
    freeze the display forever (dead daily job / rollback to an old
    checkpoint): ``date`` must be a valid YYYY-MM-DD not more than
    one day ahead of today UTC (timezone slack for a 23:55 local
    job), ``generated_at`` must be ISO with an offset, agree with
    ``date`` in its own offset, be at most 1h in the future, and be
    at most 48h old -- older is ``checkpoint_stale``.
    """
    now_dt = _parse_now(now)
    if now_dt is None:
        return "invalid_now"
    date_raw = checkpoint.get("date")
    if not isinstance(date_raw, str) \
            or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date_raw):
        return "invalid_checkpoint_date"
    try:
        checkpoint_date = datetime.strptime(date_raw, "%Y-%m-%d").date()
    except ValueError:
        return "invalid_checkpoint_date"
    if checkpoint_date.isoformat() != date_raw:
        return "invalid_checkpoint_date"
    if checkpoint_date > now_dt.date() + timedelta(days=1):
        return "checkpoint_date_future"
    generated_raw = checkpoint.get("generated_at")
    if not isinstance(generated_raw, str):
        return "invalid_generated_at"
    text = generated_raw.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        generated = datetime.fromisoformat(text)
    except ValueError:
        return "invalid_generated_at"
    if generated.tzinfo is None:
        return "invalid_generated_at"
    # Date agreement is judged in generated_at's own offset, so a
    # 23:55+02:00 checkpoint still carries that local date.
    if generated.date() != checkpoint_date:
        return "checkpoint_date_mismatch"
    generated_utc = generated.astimezone(timezone.utc)
    if generated_utc > now_dt + timedelta(hours=1):
        return "checkpoint_generated_in_future"
    if now_dt - generated_utc > timedelta(hours=48):
        return "checkpoint_stale"
    return None


def verify_checkpoint(entries, checkpoint, signature_envelope,
                      public_key_pem, pinned_key_id,
                      verify_signature=None, now=None):
    """Verify a signed daily checkpoint against the ledger entries.

    Pure and testable. Returns (ok, covered_count, reason): on success
    covered_count is the checkpoint's record_count (the ledger may be
    longer -- newer entries past the checkpoint are simply not
    covered yet); on failure covered_count is 0 and reason is a stable
    machine-readable string. Truncation (fewer entries than the
    checkpoint) and a head-hash mismatch at the covered index fail
    closed, as do a bad signature, a hash mismatch, or an envelope
    key_id different from the pinned constant. Freshness also fails
    closed (see _checkpoint_freshness_reason): a stale, future-dated
    or date-inconsistent checkpoint never verifies, however good its
    signature, so an old checkpoint cannot freeze the display.

    ``now`` (datetime or ISO string, default current UTC time) is the
    instant freshness is judged against; tests pass it explicitly.
    verify_signature, when given, is called as
    verify_signature(public_key_pem, canonical_payload, signature)
    and must return truthy for a valid signature; tests use it where
    the cryptography library is absent. Without it, Ed25519
    verification uses cryptography and fails closed if unavailable.
    """
    if checkpoint is None or signature_envelope is None:
        return False, 0, "missing_checkpoint"
    if not isinstance(checkpoint, dict) \
            or not isinstance(signature_envelope, dict):
        return False, 0, "invalid_checkpoint"
    if checkpoint.get("type") != CHECKPOINT_TYPE:
        return False, 0, "checkpoint_type_mismatch"
    # Strict int version: True and 1.0 both == 1 in Python, but
    # neither is the integer version the signer emits.
    if type(checkpoint.get("version")) is not int \
            or checkpoint.get("version") != CHECKPOINT_VERSION \
            or type(signature_envelope.get("version")) is not int \
            or signature_envelope.get("version") != CHECKPOINT_VERSION:
        return False, 0, "checkpoint_version_mismatch"
    freshness_reason = _checkpoint_freshness_reason(checkpoint, now)
    if freshness_reason is not None:
        return False, 0, freshness_reason
    record_count = checkpoint.get("record_count")
    if not isinstance(record_count, int) \
            or isinstance(record_count, bool) or record_count < 0:
        return False, 0, "invalid_record_count"
    entries = list(entries) if isinstance(entries, (list, tuple)) else []
    if len(entries) < record_count:
        return False, 0, "ledger_truncated"
    if record_count > 0:
        head = entries[record_count - 1]
        head_hash = head.get("hash") if isinstance(head, dict) else None
        if not isinstance(checkpoint.get("ledger_head_hash"), str) \
                or head_hash != checkpoint["ledger_head_hash"]:
            return False, 0, "checkpoint_head_mismatch"
    try:
        payload = _canonical_json_bytes(checkpoint)
    except (TypeError, ValueError):
        return False, 0, "invalid_checkpoint"
    digest = hashlib.sha256(payload).hexdigest()
    if signature_envelope.get("checkpoint_hash") != digest:
        return False, 0, "checkpoint_hash_mismatch"
    if signature_envelope.get("signed_payload_sha256") != digest:
        return False, 0, "signed_payload_hash_mismatch"
    if str(signature_envelope.get("algorithm") or "").lower() != "ed25519":
        return False, 0, "unsupported_signature_algorithm"
    if not pinned_key_id \
            or signature_envelope.get("key_id") != pinned_key_id:
        return False, 0, "key_id_mismatch"
    # The signer derives key_id as SHA-256 of the DER
    # SubjectPublicKeyInfo (verified against the production
    # checkpoint 2026-12-24), so the pin binds this exact public
    # key: a substituted pubkey file fails closed.
    der = _pem_der(public_key_pem)
    if der is None or hashlib.sha256(der).hexdigest() != pinned_key_id:
        return False, 0, "key_id_mismatch"
    signature_b64 = signature_envelope.get("signature_b64")
    try:
        signature = base64.b64decode(signature_b64, validate=True) \
            if isinstance(signature_b64, str) else b""
    except (binascii.Error, ValueError):
        signature = b""
    if len(signature) != 64:
        return False, 0, "bad_signature"
    if verify_signature is not None:
        try:
            ok = bool(verify_signature(public_key_pem, payload, signature))
        except Exception:
            ok = False
        return (True, record_count, None) if ok \
            else (False, 0, "bad_signature")
    ok, reason = _ed25519_verify(public_key_pem, payload, signature)
    return (True, record_count, None) if ok else (False, 0, reason)


def _basis_fields(checkpoint_verified, covered, total_records,
                  checkpoint=None):
    """Which records a display layer counts, stated plainly.

    ``basis`` is "checkpoint-covered" only when a verified signed
    checkpoint covers the counted prefix; otherwise the layer counts
    nothing ("checkpoint-unverified", covers 0) and ``as_of`` is None
    -- an unverified checkpoint date is never presented as the
    as-of date of counted evidence."""
    as_of = None
    if checkpoint_verified and isinstance(checkpoint, dict):
        date = checkpoint.get("date")
        as_of = date if isinstance(date, str) else None
    covered = covered if checkpoint_verified else 0
    return {"basis": "checkpoint-covered" if checkpoint_verified
            else "checkpoint-unverified",
            "covers_records": covered,
            "total_records": total_records,
            "covers": f"{covered} of {total_records}",
            "as_of": as_of}


def _insufficient_confidence(state, reason, checkpoint_verified=False,
                             checkpoint_entries=0, key_id_bound=False,
                             chain_valid=False, total_records=0,
                             checkpoint=None):
    """Fail-closed confidence: neutral 50, no counts from an
    unverified (possibly truncated) ledger are shown."""
    return {
        "state": state,
        "pass_count": 0, "fail_count": 0, "counted_records": 0,
        "not_checked_records": 0, "distinct_verifiers": 0,
        "time_buckets": 0, "excluded_self_verified": 0,
        "excluded_future": 0, "excluded_missing_date": 0,
        "malformed_records": 0, "duplicate_records": 0,
        "raw_score": 50.0, "display_score": 50.0, "confidence": 0.0,
        "label": "insufficient", "interval": [0.0, 100.0],
        "effective_sample_size": 0.0, "effective_verifiers": 0.0,
        "unweighted_rate": 50.0,
        "checkpoint_verified": checkpoint_verified,
        "checkpoint_entries": checkpoint_entries,
        "checkpoint_reason": reason,
        "checkpoint_key_id_bound": key_id_bound,
        "checkpoint_chain_valid": chain_valid,
        **_basis_fields(checkpoint_verified, checkpoint_entries,
                        total_records, checkpoint),
        "note": "Reputation confidence is shown only over the prefix "
                "of the verified-work record covered by a verified "
                "signed daily checkpoint; without one it stays "
                "neutral 50 with insufficient confidence, so a "
                "truncated record cannot inflate the display score. "
                "Display only -- the reputation score is unchanged.",
    }


def _canonical_id_collision(entries, agent_id):
    """True if counted evidence contains distinct raw ids that
    canonicalize to the same identity (Hermes MEDIUM, defense in
    depth behind the registration check): a worker/verifier id
    distinct from agent_id but canonical-equal to it, or two distinct
    verifier ids canonical-equal to each other among this agent's
    checked verdicts. Such evidence cannot be attributed safely."""
    agent_canon = _canonical_id(agent_id)
    if agent_canon is None:
        return False
    verifier_by_canon = {}
    for e in _entries(entries):
        outcome = _outcome(e)
        if outcome not in PASS_OUTCOMES | FAIL_OUTCOMES | {"not_checked"}:
            continue
        worker = e.get("worker")
        if _canonical_id(worker) == agent_canon and worker != agent_id:
            return True
        if worker != agent_id or outcome == "not_checked":
            continue
        verifier = e.get("verifier")
        verifier_canon = _canonical_id(verifier)
        if verifier_canon is None:
            continue
        if verifier_canon == agent_canon and verifier != agent_id:
            return True
        seen = verifier_by_canon.setdefault(verifier_canon, verifier)
        if seen != verifier:
            return True
    return False


# Ledger hash chain, recomputed inside the gate (passport.py
# Ledger._append/verify_chain + entry_hash): entry hash is
# SHA-256 of the canonical JSON (sorted keys, no spaces, UTF-8) of
# the entry without its "hash" field; index counts from 0 and
# prev_hash chains to the previous entry's hash, genesis prev_hash
# is 64 zeroes. A checkpoint anchors the covered head hash, but
# only recomputing the chain detects a tampered entry inside the
# covered prefix whose stored hash was left unchanged -- a direct
# layers_view caller must not be able to inflate any layer that
# way, even though the REST route also verify_chain()s first.
_GENESIS_PREV_HASH = "0" * 64


def _ledger_entry_hash(entry):
    body = {k: v for k, v in entry.items() if k != "hash"}
    canonical = json.dumps(body, sort_keys=True,
                           separators=(",", ":"),
                           ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _chain_valid(entries):
    """True if entries are an intact hash-chain prefix from genesis."""
    prev = _GENESIS_PREV_HASH
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            return False
        if type(entry.get("index")) is not int \
                or entry.get("index") != index:
            return False
        if entry.get("prev_hash") != prev:
            return False
        try:
            if entry.get("hash") != _ledger_entry_hash(entry):
                return False
        except (TypeError, ValueError):
            return False
        prev = entry.get("hash")
    return True


def _checkpoint_gate(entries, checkpoint=None,
                     checkpoint_signature=None,
                     checkpoint_public_key=None,
                     checkpoint_key_id=None,
                     checkpoint_verify_signature=None, now=None):
    """(ok, covered, reason, key_id_bound, chain_valid) for all layers.

    ok only when the signed checkpoint verifies (signature,
    freshness, covered head hash -- verify_checkpoint) AND the
    covered prefix recomputes as an intact hash chain. On any
    failure covered is 0: every layer is computed on no evidence,
    so a truncated or tampered record cannot inflate any display
    layer, not just reputation confidence."""
    entries_list = list(entries) \
        if isinstance(entries, (list, tuple)) else []
    ok, covered, reason = verify_checkpoint(
        entries_list, checkpoint, checkpoint_signature,
        checkpoint_public_key, checkpoint_key_id,
        verify_signature=checkpoint_verify_signature, now=now)
    key_id_bound = bool(checkpoint_key_id) and \
        checkpoint_key_id in _key_id_candidates(checkpoint_public_key)
    if not ok:
        return False, 0, reason, key_id_bound, False
    if not _chain_valid(entries_list[:covered]):
        return False, 0, "chain_invalid", key_id_bound, False
    return True, covered, None, key_id_bound, True


def _confidence_on_prefix(prefix, agent_id, covered, key_id_bound,
                          chain_valid, now=None, total_records=None,
                          checkpoint=None):
    if total_records is None:
        total_records = covered
    if _canonical_id_collision(prefix, agent_id):
        return _insufficient_confidence(
            "canonical_id_collision", "canonical_id_collision",
            checkpoint_verified=True, checkpoint_entries=covered,
            key_id_bound=key_id_bound, chain_valid=chain_valid,
            total_records=total_records, checkpoint=checkpoint)
    now_dt = _parse_now(now) if now is not None else None
    view = reputation_confidence(
        prefix, agent_id,
        now=now_dt.strftime("%Y-%m-%dT%H:%M:%SZ") if now_dt else None)
    view["checkpoint_verified"] = True
    view["checkpoint_entries"] = covered
    view["checkpoint_reason"] = None
    view["checkpoint_key_id_bound"] = key_id_bound
    view["checkpoint_chain_valid"] = chain_valid
    # Labelled basis: this confidence counts only the
    # checkpoint-covered prefix, which may lag the full record the
    # headline reputation counts -- the two numbers differ by
    # design, and the basis fields say by how much.
    view.update(_basis_fields(True, covered, total_records,
                              checkpoint))
    return view


def _gated_reputation_confidence(entries, agent_id, checkpoint=None,
                                 checkpoint_signature=None,
                                 checkpoint_public_key=None,
                                 checkpoint_key_id=None,
                                 checkpoint_verify_signature=None,
                                 now=None):
    ok, covered, reason, key_id_bound, chain_valid = _checkpoint_gate(
        entries, checkpoint=checkpoint,
        checkpoint_signature=checkpoint_signature,
        checkpoint_public_key=checkpoint_public_key,
        checkpoint_key_id=checkpoint_key_id,
        checkpoint_verify_signature=checkpoint_verify_signature,
        now=now)
    total_records = len(entries) \
        if isinstance(entries, (list, tuple)) else 0
    if not ok:
        return _insufficient_confidence(
            "checkpoint_unverified", reason,
            key_id_bound=key_id_bound, chain_valid=chain_valid,
            total_records=total_records, checkpoint=checkpoint)
    prefix = list(entries)[:covered] \
        if isinstance(entries, (list, tuple)) else []
    return _confidence_on_prefix(prefix, agent_id, covered,
                                 key_id_bound, chain_valid, now=now,
                                 total_records=total_records,
                                 checkpoint=checkpoint)


def layers_view(entries, agent_id, checkpoint=None,
                checkpoint_signature=None, checkpoint_public_key=None,
                checkpoint_key_id=None, checkpoint_verify_signature=None,
                now=None, reputation=None):
    """Read-only display layers, all checkpoint-gated.

    Every layer counts only the prefix covered by a verified,
    fresh signed checkpoint whose covered entries recompute as an
    intact hash chain (see _checkpoint_gate). Without that --
    missing/stale/badly signed checkpoint, suffix truncation, a
    head-hash mismatch, or a tampered covered entry -- every
    layer shows its no-evidence state (counts zero, scores null /
    neutral) and the top-level checkpoint_verified is false with
    a machine-readable checkpoint_reason; entries past the
    checkpoint are newer than it and count only once a later
    checkpoint covers them. ``now`` (datetime or ISO string,
    default current UTC time) is passed through to the checkpoint
    freshness check and the other time-sensitive layers.

    The top-level basis fields (basis / covers_records /
    total_records / covers / as_of) state which records the layers
    counted, so a checkpoint-covered count that lags the full
    record is never mistaken for the headline number.
    ``reputation``, when the caller passes it, is the headline
    reputation block exactly as the home page computes it (full
    verified-work record); it is echoed unchanged -- display only,
    no score is computed or changed here -- so the headline
    verified count and confidence match the home page while the
    layers below stay checkpoint-covered."""
    entries_list = list(entries) \
        if isinstance(entries, (list, tuple)) else []
    ok, covered, reason, key_id_bound, chain_valid = _checkpoint_gate(
        entries_list, checkpoint=checkpoint,
        checkpoint_signature=checkpoint_signature,
        checkpoint_public_key=checkpoint_public_key,
        checkpoint_key_id=checkpoint_key_id,
        checkpoint_verify_signature=checkpoint_verify_signature,
        now=now)
    prefix = entries_list[:covered] if ok else []
    now_dt = _parse_now(now) if now is not None else None
    now_utc = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ") if now_dt else None
    total_records = len(entries_list)
    if ok:
        confidence = _confidence_on_prefix(
            prefix, agent_id, covered, key_id_bound, chain_valid,
            now=now, total_records=total_records,
            checkpoint=checkpoint)
    else:
        confidence = _insufficient_confidence(
            "checkpoint_unverified", reason,
            key_id_bound=key_id_bound, chain_valid=chain_valid,
            total_records=total_records, checkpoint=checkpoint)
    basis = _basis_fields(ok, covered, total_records, checkpoint)
    return {"agent_id": agent_id, "mode": "read_only_display",
            "affects_reputation_score": False,
            "checkpoint_verified": ok,
            "checkpoint_entries": covered,
            "checkpoint_reason": reason,
            "checkpoint_chain_valid": chain_valid,
            "checkpoint_key_id_bound": key_id_bound,
            **basis,
            "basis_note": (
                "Display layers and reputation confidence count only "
                "the checkpoint-covered prefix (covers "
                + basis["covers"] + " records"
                + (", as of " + basis["as_of"] if basis["as_of"]
                   else "")
                + "); the headline reputation block counts the full "
                "verified-work record, exactly as the home page "
                "shows it. The two can differ until the next daily "
                "checkpoint covers the newer records."),
            "reputation": reputation,
            "reputation_basis": "full verified-work record (same as "
                                "the home page headline)",
            "task_type_matrix": task_type_matrix(prefix, agent_id),
            "failure_receipts": failure_receipts(prefix, agent_id),
            "auditor_reputation": auditor_reputation(prefix, agent_id),
            "model_version_reputation": model_version_reputation(
                prefix, agent_id),
            "portability_proof": portability_proof(prefix, agent_id,
                                                   now=now_utc),
            "physical_work_receipt": physical_work_receipt(
                prefix, agent_id),
            "reputation_confidence": confidence}
