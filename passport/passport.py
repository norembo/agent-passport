#!/usr/bin/env python3
"""VELORA Agent Passport + reputacija. Be išorinių priklausomybių.

Pasas = agento tapatybė. Ledger = append-only, hash-chain žurnalas
patikrintų užduočių rezultatų. Reputacija skaičiuojama tik iš ledger
įrašų — pažadai ir savęs vertinimas balų neduoda.
"""
import hashlib, json, math, re, uuid
from datetime import datetime, timezone

PASSPORT_VERSION = "1.0"
TRUST_LEVELS = ("unverified", "verified", "trusted")
# Kiek sveria tikrintojo balsas pagal jo trust level (anti-gaming:
# naujas/nepatikrintas agentas beveik negali „prikelti" kito reputacijos).
VERIFIER_WEIGHT = {"unverified": 0.25, "verified": 0.6, "trusted": 1.0}
OUTCOMES = ("verified", "failed", "verification_rejected")
HALF_LIFE_DAYS = 180.0
GENESIS_PREV_HASH = "0" * 64
AGENT_ID_RE = re.compile(r"agent\.[a-z0-9_-]+")


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical(obj):
    """Kanoninis JSON hash'ui: raktai surikiuoti, be tarpų, UTF-8."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


def entry_hash(entry):
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()


# ---------------------------------------------------------------- pasas
def create_passport(agent_id, name, provider, capabilities,
                    protocol_versions=("1.0",), framework=None, model=None,
                    public_key=None, key_algorithm="none",
                    trust_level="unverified", status="active",
                    created_at=None, endpoints=None):
    passport = {
        "passport_version": PASSPORT_VERSION,
        "agent_id": agent_id,
        "name": name,
        "provider": provider,
        # Modelis/framework — informaciniai laukai; protokolas nuo jų
        # nepriklauso, agentas gali juos keisti neprarasdamas reputacijos.
        "implementation": {"framework": framework, "model": model},
        "capabilities": list(capabilities),
        "protocol_versions": list(protocol_versions),
        "public_key": {"algorithm": key_algorithm, "key": public_key},
        "created_at": created_at or _now(),
        "trust_level": trust_level,
        "status": status,
        "endpoints": endpoints or [],
    }
    errors = validate_passport(passport)
    if errors:
        raise ValueError("; ".join(errors))
    return passport


def validate_passport(p):
    errors = []
    if not isinstance(p, dict):
        return ["pasas turi būti JSON objektas"]
    if p.get("passport_version") != PASSPORT_VERSION:
        errors.append("passport_version turi būti 1.0")
    if not p.get("agent_id") or not AGENT_ID_RE.fullmatch(str(p["agent_id"])):
        errors.append("agent_id formatas: agent.<vardas>")
    for f in ("name", "provider", "created_at"):
        if not p.get(f):
            errors.append(f"trūksta {f}")
    if not isinstance(p.get("capabilities"), list):
        errors.append("capabilities turi būti sąrašas")
    pv = p.get("protocol_versions")
    if not isinstance(pv, list) or not pv:
        errors.append("protocol_versions turi būti netuščias sąrašas")
    pk = p.get("public_key") or {}
    if pk.get("algorithm") not in ("none", "hmac-sha256", "ed25519"):
        errors.append("public_key.algorithm: none|hmac-sha256|ed25519")
    if pk.get("algorithm") not in (None, "none") and not pk.get("key"):
        errors.append("public_key.key privalomas, kai algorithm != none")
    if p.get("trust_level") not in TRUST_LEVELS:
        errors.append(f"trust_level turi būti vienas iš {TRUST_LEVELS}")
    if p.get("status") not in ("active", "pending", "suspended"):
        errors.append("status: active|pending|suspended")
    history = p.get("key_history", [])
    if not isinstance(history, list):
        errors.append("key_history turi būti sąrašas")
    else:
        active = [k for k in history if isinstance(k, dict) and k.get("status") == "active"]
        for key in history:
            if not isinstance(key, dict) or not key.get("key_id") or not key.get("key"):
                errors.append("key_history įrašas turi turėti key_id ir key")
            elif key.get("status") not in ("active", "rotated", "revoked"):
                errors.append("key_history status: active|rotated|revoked")
        if pk.get("algorithm") != "none" and history and len(active) != 1:
            errors.append("key_history turi turėti tik vieną active raktą")
        if active and active[0].get("key") != pk.get("key"):
            errors.append("public_key turi sutapti su active key_history raktu")
    return errors


def promoted_trust_level(entries, agent_id, passports=None, now=None):
    """Calculate trust promotion from verified work, never from self-claims.

    Verified: 3 verified tasks, score >= 65, confidence >= .4, two verifiers.
    Trusted: 10 verified tasks, score >= 80, confidence >= .7, three verifiers.
    """
    passports = passports or {}
    rep = reputation(entries, agent_id, passports, now=now)
    verified = [e for e in entries if e.get("type") == "task_outcome"
                and e.get("worker") == agent_id and e.get("outcome") == "verified"]
    verifiers = {e.get("verifier") for e in verified if e.get("verifier")}
    if len(verified) >= 10 and len(verifiers) >= 3 and rep["score"] >= 80 and rep["confidence"] >= .7:
        return "trusted"
    if len(verified) >= 3 and len(verifiers) >= 2 and rep["score"] >= 65 and rep["confidence"] >= .4:
        return "verified"
    return "unverified"


def rotate_passport_key(passport, key_id, public_key, created_at=None):
    """Rotate the passport key while retaining old keys for audit verification."""
    if not key_id or not public_key:
        raise ValueError("key_id and public_key are required")
    history = list(passport.get("key_history", []))
    current = passport.get("public_key") or {}
    if current.get("key") and not any(k.get("key") == current.get("key") for k in history):
        history.append({"key_id": "legacy", "algorithm": current.get("algorithm", "ed25519"),
                        "key": current["key"], "status": "rotated", "created_at": passport.get("created_at", _now())})
    for key in history:
        if key.get("status") == "active":
            key["status"] = "rotated"
    history.append({"key_id": key_id, "algorithm": "ed25519", "key": public_key,
                    "status": "active", "created_at": created_at or _now()})
    passport["key_history"] = history
    passport["public_key"] = {"algorithm": "ed25519", "key": public_key}
    errors = validate_passport(passport)
    if errors:
        raise ValueError("; ".join(errors))
    return passport


def revoke_passport_key(passport, key_id, revoked_at=None):
    history = passport.get("key_history", [])
    found = False
    for key in history:
        if key.get("key_id") == key_id:
            key["status"] = "revoked"
            key["revoked_at"] = revoked_at or _now()
            found = True
    if not found:
        raise ValueError("key_id not found")
    active = [k for k in history if k.get("status") == "active"]
    if not active:
        passport["public_key"] = {"algorithm": "none", "key": None}
    return passport


def passport_key(passport, key_id=None, historical=False):
    """Return an active key, or a historical key only when explicitly asked."""
    history = passport.get("key_history", [])
    if key_id:
        for key in history:
            if key.get("key_id") == key_id and (historical or key.get("status") == "active"):
                return key.get("key")
        return None
    return (passport.get("public_key") or {}).get("key")


# ---------------------------------------------------------------- ledger
class Ledger:
    """Append-only hash-chain žurnalas. Įrašo pakeitimas atgaline data
    sulaužo grandinę ir aptinkamas verify_chain()."""

    def __init__(self, entries=None):
        self.entries = list(entries or [])

    @classmethod
    def genesis(cls, timestamp=None):
        ledger = cls()
        ledger._append({
            "type": "genesis", "task_id": None, "worker": None,
            "verifier": None, "action": None, "outcome": None,
            "complexity": None, "on_time": None, "quality": None,
            "evidence": {"note": "VELORA Agent Passport ledger genesis"},
        }, timestamp)
        return ledger

    def _append(self, fields, timestamp=None):
        entry = {
            "index": len(self.entries),
            "entry_id": f"entry-{uuid.uuid4().hex[:12]}",
            "timestamp": timestamp or _now(),
            **fields,
            "prev_hash": self.entries[-1]["hash"] if self.entries
                         else GENESIS_PREV_HASH,
        }
        entry["hash"] = entry_hash(entry)
        self.entries.append(entry)
        return entry

    def append_outcome(self, task_id, worker, verifier, action, outcome,
                       complexity=1, on_time=None, quality=None,
                       evidence=None, timestamp=None):
        """Vienintelis būdas įrašyti rezultatą. Anti-gaming taisyklės čia."""
        if outcome not in OUTCOMES:
            raise ValueError(f"outcome turi būti vienas iš {OUTCOMES}")
        if not AGENT_ID_RE.fullmatch(worker or ""):
            raise ValueError("worker formatas: agent.<vardas>")
        if not AGENT_ID_RE.fullmatch(verifier or ""):
            raise ValueError("verifier formatas: agent.<vardas>")
        if worker == verifier:
            raise ValueError("anti-gaming: agentas negali tikrinti savo darbo")
        if not (1 <= complexity <= 5):
            raise ValueError("complexity turi būti 1-5")
        if quality is not None and not (0 <= quality <= 1):
            raise ValueError("quality turi būti 0-1")
        # Ta pati užduotis negali duoti balų du kartus.
        for e in self.entries:
            if e.get("task_id") == task_id and e.get("worker") == worker \
                    and e.get("type") == "task_outcome":
                raise ValueError(f"užduotis {task_id} jau įrašyta šiam agentui")
        return self._append({
            "type": "task_outcome", "task_id": task_id, "worker": worker,
            "verifier": verifier, "action": action, "outcome": outcome,
            "complexity": complexity, "on_time": on_time,
            "quality": quality, "evidence": evidence or {},
        }, timestamp)

    def append_from_vap_verify(self, msg, complexity=1, on_time=None,
                               quality=None, timestamp=None):
        """VAP result.verify žinutė -> ledger įrašas.
        msg.from = tikrintojas, msg.to = vykdytojas."""
        if msg.get("protocol") != "VAP" or msg.get("type") != "result.verify":
            raise ValueError("reikia VAP result.verify žinutės")
        task = msg.get("task") or {}
        if not task.get("id"):
            raise ValueError("result.verify reikia task.id")
        outcome = "verified" if msg.get("verified") is True \
            else "verification_rejected"
        return self.append_outcome(
            task_id=task["id"], worker=msg.get("to"),
            verifier=msg.get("from"), action=task.get("action"),
            outcome=outcome, complexity=complexity, on_time=on_time,
            quality=quality,
            evidence={"vap_message_id": msg.get("message_id"),
                      "reply_to": msg.get("reply_to")},
            timestamp=timestamp)

    def verify_chain(self):
        """Grąžina klaidų sąrašą; tuščias = grandinė sveika."""
        errors = []
        prev = GENESIS_PREV_HASH
        for i, e in enumerate(self.entries):
            if e.get("index") != i:
                errors.append(f"įrašas {i}: blogas index {e.get('index')}")
            if e.get("prev_hash") != prev:
                errors.append(f"įrašas {i}: prev_hash neatitinka grandinės")
            if e.get("hash") != entry_hash(e):
                errors.append(f"įrašas {i}: hash neatitinka turinio (tamper)")
            prev = e.get("hash")
        return errors

    def to_jsonl(self):
        return "".join(canonical(e) + "\n" for e in self.entries)

    @classmethod
    def from_jsonl(cls, text):
        return cls([json.loads(line) for line in text.splitlines()
                    if line.strip()])


# ------------------------------------------------------------- reputacija
def _event_value(entry):
    """Vieno įrašo bazinė vertė prieš tikrintojo svorį ir decay."""
    c = entry.get("complexity") or 1
    if entry["outcome"] == "verified":
        value = c * (entry.get("quality") if entry.get("quality") is not None
                     else 1.0)
        if entry.get("on_time") is False:
            value *= 0.6          # vėlavimas mažina, bet nepanaikina
        return value
    if entry["outcome"] == "failed":
        return -2.0 * c
    return -1.5 * c               # verification_rejected



def analyze_collusion(entries, min_each=3, share_threshold=0.60,
                     max_cycle_length=5):
    """Detect reciprocal pairs and closed verification rings in the ledger.

    A directed edge worker -> verifier is eligible when that verifier supplied
    at least min_each verified outcomes and at least share_threshold of the
    worker's verified outcomes. Directed cycles of 3..max_cycle_length agents
    are flagged as coordinated verification rings.
    """
    from collections import Counter
    by_worker, directed, agents = Counter(), Counter(), set()
    for e in entries:
        if e.get("type") != "task_outcome" or e.get("outcome") != "verified":
            continue
        worker, verifier = e.get("worker"), e.get("verifier")
        if not worker or not verifier or worker == verifier:
            continue
        by_worker[worker] += 1
        directed[(worker, verifier)] += 1
        agents.update((worker, verifier))

    flagged_pairs = []
    ordered = sorted(agents)
    for i, a in enumerate(ordered):
        for b in ordered[i + 1:]:
            a_by_b, b_by_a = directed[(a, b)], directed[(b, a)]
            if a_by_b < min_each or b_by_a < min_each:
                continue
            a_share, b_share = a_by_b / by_worker[a], b_by_a / by_worker[b]
            if a_share >= share_threshold and b_share >= share_threshold:
                flagged_pairs.append({"agent_a": a, "agent_b": b,
                    "a_verified_by_b": a_by_b, "b_verified_by_a": b_by_a,
                    "a_share": round(a_share, 4), "b_share": round(b_share, 4)})

    # Build only statistically dominant edges, then find simple directed cycles.
    eligible = {}
    for (worker, verifier), count in directed.items():
        share = count / by_worker[worker]
        if count >= min_each and share >= share_threshold:
            eligible.setdefault(worker, set()).add(verifier)

    flagged_cycles = []
    seen_cycles = set()

    def walk(start, current, path):
        for nxt in sorted(eligible.get(current, ())):
            if nxt == start and len(path) >= 3:
                cycle = tuple(path)
                if cycle not in seen_cycles:
                    seen_cycles.add(cycle)
                    edges = []
                    for worker, verifier in zip(cycle, cycle[1:] + cycle[:1]):
                        count = directed[(worker, verifier)]
                        edges.append({"worker": worker, "verifier": verifier,
                                      "verified_count": count,
                                      "share": round(count / by_worker[worker], 4)})
                    flagged_cycles.append({"agents": list(cycle), "edges": edges})
            elif nxt > start and nxt not in path and len(path) < max_cycle_length:
                walk(start, nxt, path + [nxt])

    for start in sorted(eligible):
        walk(start, start, [start])

    flagged_agents = {x for pair in flagged_pairs
                      for x in (pair["agent_a"], pair["agent_b"])}
    flagged_agents.update(x for cycle in flagged_cycles for x in cycle["agents"])
    return {"flagged_pairs": flagged_pairs, "flagged_cycles": flagged_cycles,
            "agents": sorted(flagged_agents)}


def _is_collusive_pair(a, b, analysis):
    pair = tuple(sorted((a or "", b or "")))
    if any((p["agent_a"], p["agent_b"]) == pair
           for p in analysis["flagged_pairs"]):
        return True
    return any(any(edge["worker"] == a and edge["verifier"] == b
                   for edge in cycle["edges"])
               for cycle in analysis.get("flagged_cycles", []))

def reputation(entries, agent_id, passports=None, now=None):
    """Reputacija tik iš ledger įrašų, kuriuose agentas buvo vykdytojas.

    raw   = Σ vertė(įrašas) × tikrintojo_svoris × 0.5^(amžius_dienomis/180)
    score = 50 + 50 × tanh(raw / 10)        (0-100, naujokas = 50)
    confidence = 1 − exp(−svertinių_įvykių / 5)  (kiek score galima tikėti)
    """
    passports = passports or {}
    now_dt = _parse_ts(now) if now else datetime.now(timezone.utc)
    raw, weighted_events = 0.0, 0.0
    counts = {"verified": 0, "failed": 0, "verification_rejected": 0}
    collusion = analyze_collusion(entries)
    collusion_adjusted_events = 0
    for e in entries:
        if e.get("type") != "task_outcome" or e.get("worker") != agent_id:
            continue
        counts[e["outcome"]] += 1
        verifier_passport = passports.get(e.get("verifier")) or {}
        weight = VERIFIER_WEIGHT.get(
            verifier_passport.get("trust_level"), 0.25)
        if e.get("outcome") == "verified" and _is_collusive_pair(agent_id, e.get("verifier"), collusion):
            weight *= 0.1
            collusion_adjusted_events += 1
        age_days = max(0.0, (now_dt - _parse_ts(e["timestamp"])
                             ).total_seconds() / 86400)
        decay = 0.5 ** (age_days / HALF_LIFE_DAYS)
        raw += _event_value(e) * weight * decay
        weighted_events += weight * decay
    score = 50 + 50 * math.tanh(raw / 10)
    confidence = 1 - math.exp(-weighted_events / 5)
    if counts["verified"] < 3:
        level = "newcomer"
    elif score >= 80 and confidence >= 0.7:
        level = "trusted"
    elif score >= 65:
        level = "established"
    elif score < 35:
        level = "at_risk"
    else:
        level = "building"
    return {"agent_id": agent_id, "score": round(score, 2),
            "raw": round(raw, 4), "confidence": round(confidence, 4),
            "level": level, "counts": counts,
            "collusion_flags": [pair for pair in collusion["flagged_pairs"]
                                if agent_id in (pair["agent_a"], pair["agent_b"])],
            "collusion_cycles": [cycle for cycle in collusion["flagged_cycles"]
                                 if agent_id in cycle["agents"]],
            "collusion_adjusted_events": collusion_adjusted_events}


def _parse_ts(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=timezone.utc)
