// VELORA Agent Passport + reputacija — TypeScript versija.
// Ekvivalentiška passport.py; veikia Node 24 type-stripping režimu,
// be išorinių priklausomybių.
import { createHash, createPublicKey, randomUUID, sign as cryptoSign, verify as cryptoVerify } from "node:crypto";

export const PASSPORT_VERSION = "1.0";
// Legacy reference values only: verifier weight is dynamic since
// audit remediation 2026-12-21 (see dynamicVerifierWeights).
export const VERIFIER_WEIGHT: Record<string, number> = {
  unverified: 0.25, verified: 0.6, trusted: 1.0,
};
export const VERIFIER_WEIGHT_FLOOR = 0.25;
export const OUTCOMES = ["verified", "failed", "verification_rejected"];
const HALF_LIFE_DAYS = 180;
const GENESIS_PREV_HASH = "0".repeat(64);
const AGENT_ID_RE = /^agent\.[a-z0-9_-]+$/;

export interface Passport {
  passport_version: string;
  agent_id: string;
  name: string;
  provider: string;
  implementation: { framework: string | null; model: string | null };
  capabilities: string[];
  protocol_versions: string[];
  public_key: { algorithm: string; key: string | null };
  created_at: string;
  trust_level: string;
  status: string;
  endpoints: unknown[];
}

export interface LedgerEntry {
  index: number;
  entry_id: string;
  timestamp: string;
  type: string;
  task_id: string | null;
  worker: string | null;
  verifier: string | null;
  action: string | null;
  outcome: string | null;
  complexity: number | null;
  on_time: boolean | null;
  quality: number | null;
  evidence: Record<string, unknown>;
  prev_hash: string;
  hash: string;
}

function now(): string {
  return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

// AP-CJSON-1 canonical JSON (docs/CANONICAL_JSON.md) — identical to
// passport.py canonical(). Integral values in JS safe range serialize
// as integers (1 and 1.0 -> "1", -0 -> "0"); other finite numbers use
// shortest round-trip digits, fixed for exponent in [-4,16), else
// scientific d[.ddd]e±XX. Keys sorted by Unicode code point.
const MAX_SAFE_INTEGER = 9007199254740991;

function canonicalNumber(value: number): string {
  if (!Number.isFinite(value)) throw new Error("canonical: non-finite number");
  if (Number.isInteger(value)) {
    // F-03: unsafe integers are rejected, matching Python. JSON text
    // 9007199254740993 already rounded to ...992 on parse, and 1e21
    // is integer-valued; hashing either would diverge from Python,
    // which rejects the exact integer.
    if (Math.abs(value) > MAX_SAFE_INTEGER)
      throw new Error("canonical: integer outside safe range");
    return String(value); // also normalizes -0 -> "0"
  }
  const expText = value.toExponential(); // shortest digits, e.g. 1.23e-7
  const [mantissa, expPart] = expText.split("e");
  const exponent = parseInt(expPart, 10);
  const sign = mantissa.startsWith("-") ? "-" : "";
  const digits = mantissa.replace("-", "").replace(".", "")
    .replace(/^0+/, "").replace(/0+$/, "") || "0";
  if (exponent >= -4 && exponent < 16) {
    if (exponent >= digits.length - 1)
      return sign + digits + "0".repeat(exponent - digits.length + 1) + ".0";
    if (exponent >= 0)
      return sign + digits.slice(0, exponent + 1) + "." +
        digits.slice(exponent + 1);
    return sign + "0." + "0".repeat(-exponent - 1) + digits;
  }
  const m = digits[0] + (digits.length > 1 ? "." + digits.slice(1) : "");
  const e = (exponent >= 0 ? "+" : "-") +
    String(Math.abs(exponent)).padStart(2, "0");
  return `${sign}${m}e${e}`;
}

function canonicalString(value: string): string {
  let out = '"';
  for (const ch of value) {
    const code = ch.codePointAt(0)!;
    if (code >= 0xd800 && code <= 0xdfff)
      throw new Error("canonical: lone surrogate in string");
    if (ch === '"') out += '\\"';
    else if (ch === "\\") out += "\\\\";
    else if (ch === "\b") out += "\\b";
    else if (ch === "\f") out += "\\f";
    else if (ch === "\n") out += "\\n";
    else if (ch === "\r") out += "\\r";
    else if (ch === "\t") out += "\\t";
    else if (code < 0x20)
      out += "\\u" + code.toString(16).padStart(4, "0");
    else out += ch;
  }
  return out + '"';
}

function compareCodePoints(a: string, b: string): number {
  const ai = [...a], bi = [...b];
  for (let i = 0; i < Math.min(ai.length, bi.length); i++) {
    const d = ai[i].codePointAt(0)! - bi[i].codePointAt(0)!;
    if (d) return d;
  }
  return ai.length - bi.length;
}

export function canonical(obj: unknown): string {
  if (obj === null) return "null";
  if (obj === true) return "true";
  if (obj === false) return "false";
  if (typeof obj === "string") return canonicalString(obj);
  if (typeof obj === "number") return canonicalNumber(obj);
  if (Array.isArray(obj)) return "[" + obj.map(canonical).join(",") + "]";
  if (typeof obj === "object") {
    const rec = obj as Record<string, unknown>;
    const keys = Object.keys(rec).sort(compareCodePoints);
    return "{" + keys.map((k) =>
      canonicalString(k) + ":" + canonical(rec[k])).join(",") + "}";
  }
  throw new Error(`canonical: unsupported type ${typeof obj}`);
}

export function entryHash(entry: LedgerEntry): string {
  const { hash, ...body } = entry;
  return createHash("sha256").update(canonical(body), "utf-8").digest("hex");
}

export function createPassport(opts: {
  agent_id: string; name: string; provider: string;
  capabilities: string[]; protocol_versions?: string[];
  framework?: string | null; model?: string | null;
  public_key?: string | null; key_algorithm?: string;
  trust_level?: string; status?: string; created_at?: string;
  endpoints?: unknown[];
}): Passport {
  const passport: Passport = {
    passport_version: PASSPORT_VERSION,
    agent_id: opts.agent_id,
    name: opts.name,
    provider: opts.provider,
    implementation: {
      framework: opts.framework ?? null, model: opts.model ?? null,
    },
    capabilities: [...opts.capabilities],
    protocol_versions: opts.protocol_versions ?? ["1.0"],
    public_key: {
      algorithm: opts.key_algorithm ?? "none", key: opts.public_key ?? null,
    },
    created_at: opts.created_at ?? now(),
    trust_level: opts.trust_level ?? "unverified",
    status: opts.status ?? "active",
    endpoints: opts.endpoints ?? [],
  };
  const errors = validatePassport(passport);
  if (errors.length) throw new Error(errors.join("; "));
  return passport;
}

export function validatePassport(p: Partial<Passport>): string[] {
  const errors: string[] = [];
  if (p.passport_version !== PASSPORT_VERSION)
    errors.push("passport_version turi būti 1.0");
  if (!p.agent_id || !AGENT_ID_RE.test(p.agent_id))
    errors.push("agent_id formatas: agent.<vardas>");
  for (const f of ["name", "provider", "created_at"] as const)
    if (!p[f]) errors.push(`trūksta ${f}`);
  if (!Array.isArray(p.capabilities))
    errors.push("capabilities turi būti sąrašas");
  if (!Array.isArray(p.protocol_versions) || !p.protocol_versions.length)
    errors.push("protocol_versions turi būti netuščias sąrašas");
  const algo = p.public_key?.algorithm;
  if (!["none", "hmac-sha256", "ed25519"].includes(algo ?? ""))
    errors.push("public_key.algorithm: none|hmac-sha256|ed25519");
  if (algo && algo !== "none" && !p.public_key?.key)
    errors.push("public_key.key privalomas, kai algorithm != none");
  if (!["unverified", "verified", "trusted"].includes(p.trust_level ?? ""))
    errors.push("trust_level blogas");
  if (!["active", "pending", "suspended"].includes(p.status ?? ""))
    errors.push("status: active|pending|suspended");
  return errors;
}


// Verifier authentication (audit 2026-12-21, CRITICAL): result.verify
// must carry a valid Ed25519 signature by msg.from's registered key.
export function signVerifyMessage(msg: Record<string, any>,
    privateKeyPem: string): Record<string, any> {
  const signed = { ...msg };
  delete signed.signature;
  signed.signature = { algorithm: "ed25519", value: cryptoSign(
    null, Buffer.from(canonical(signed), "utf-8"),
    privateKeyPem).toString("base64") };
  return signed;
}

export function verifyVerifierSignature(msg: Record<string, any>,
    passports: Record<string, Passport> = {},
    revokedAgents: Set<string> = new Set()): string {
  const verifier = msg.from;
  if (!verifier || !AGENT_ID_RE.test(verifier))
    throw new Error("verifier authentication: invalid verifier id");
  if (revokedAgents.has(verifier))
    throw new Error("verifier authentication: verifier passport revoked");
  const passport: any = passports[verifier];
  if (!passport)
    throw new Error("verifier authentication: verifier not registered");
  if (passport.agent_id && passport.agent_id !== verifier)
    throw new Error("verifier authentication: passport id mismatch");
  if ((passport.status ?? "active") !== "active")
    throw new Error("verifier authentication: verifier passport not active");
  const pk = passport.public_key ?? {};
  if (pk.algorithm !== "ed25519" || !pk.key)
    throw new Error("verifier authentication: no registered Ed25519 key");
  const history = passport.key_history ?? [];
  if (history.length &&
      history.filter((k: any) => k.status === "active" && k.key === pk.key).length !== 1)
    throw new Error("verifier authentication: key not active in key_history");
  const sig = msg.signature ?? {};
  if (sig.algorithm !== "ed25519" || !sig.value)
    throw new Error("verifier authentication: missing Ed25519 signature");
  const body = { ...msg };
  delete body.signature;
  let ok = false;
  try {
    const keyObj = pk.key.includes("BEGIN PUBLIC KEY")
      ? createPublicKey(pk.key)
      : createPublicKey({ key: Buffer.from(pk.key, "base64"),
                          format: "der", type: "spki" });
    if (keyObj.asymmetricKeyType !== "ed25519") throw new Error("not ed25519");
    ok = cryptoVerify(null, Buffer.from(canonical(body), "utf-8"),
                      keyObj, Buffer.from(sig.value, "base64"));
  } catch { ok = false; }
  if (!ok) throw new Error("verifier authentication: invalid signature");
  return verifier;
}

// Operator authorization (F-02/F-04, remediation v2): privileged
// direct writes and bootstrap weights require a signed, scoped,
// expiring authorization from an explicitly trusted registry
// operator. Agents cannot self-authorize without the operator key.
export const OPERATOR_SCOPES = ["ledger.append_outcome",
  "ledger.append_key_event", "ledger.slash_verifier",
  "ledger.open_dispute", "ledger.resolve_dispute",
  "ledger.freeze_agent", "bootstrap_weights"];

export function signOperatorAuthorization(privateKeyPem: string,
    operatorId: string, scope: string, subject: unknown = null,
    issuedAt?: string, expiresAt?: string): Record<string, any> {
  if (!OPERATOR_SCOPES.includes(scope))
    throw new Error(`operator authorization: unknown scope ${scope}`);
  if (!operatorId)
    throw new Error("operator authorization: operator_id required");
  const issued = issuedAt ?? now();
  const expires = expiresAt ?? new Date(Date.parse(issued) + 3600000)
    .toISOString().replace(/\.\d{3}Z$/, "Z");
  const auth: Record<string, any> = { type: "operator.authorization",
    operator: operatorId, scope, subject,
    issued_at: issued, expires_at: expires };
  auth.signature = { algorithm: "ed25519", value: cryptoSign(
    null, Buffer.from(canonical(auth), "utf-8"),
    privateKeyPem).toString("base64") };
  return auth;
}

export function signBootstrapAuthorization(privateKeyPem: string,
    operatorId: string, bootstrapWeights: Record<string, number>,
    issuedAt?: string, expiresAt?: string): Record<string, any> {
  return signOperatorAuthorization(privateKeyPem, operatorId,
    "bootstrap_weights", { bootstrap_weights: { ...bootstrapWeights } },
    issuedAt, expiresAt);
}

export function verifyOperatorAuthorization(auth: any,
    trustedOperatorPublicKeys: Record<string, string> = {},
    scope: string, subject: unknown = null,
    nowIso?: string): string {
  if (!auth || typeof auth !== "object" ||
      auth.type !== "operator.authorization")
    throw new Error("operator authorization: missing or malformed");
  const operator = auth.operator;
  if (!operator || !(operator in trustedOperatorPublicKeys))
    throw new Error("operator authorization: operator not trusted");
  if (auth.scope !== scope)
    throw new Error("operator authorization: scope mismatch");
  if (subject !== null && canonical(auth.subject) !== canonical(subject))
    throw new Error("operator authorization: subject mismatch");
  const issued = Date.parse(auth.issued_at);
  const expires = Date.parse(auth.expires_at);
  if (!Number.isFinite(issued) || !Number.isFinite(expires))
    throw new Error("operator authorization: bad timestamps");
  const nowMs = nowIso ? Date.parse(nowIso) : Date.now();
  if (issued > nowMs)
    throw new Error("operator authorization: not yet valid");
  if (expires <= nowMs)
    throw new Error("operator authorization: expired");
  const sig = auth.signature ?? {};
  if (sig.algorithm !== "ed25519" || !sig.value)
    throw new Error("operator authorization: missing Ed25519 signature");
  const body = { ...auth };
  delete body.signature;
  let ok = false;
  try {
    const keyText = trustedOperatorPublicKeys[operator];
    const keyObj = keyText.includes("BEGIN PUBLIC KEY")
      ? createPublicKey(keyText)
      : createPublicKey({ key: Buffer.from(keyText, "base64"),
                          format: "der", type: "spki" });
    if (keyObj.asymmetricKeyType !== "ed25519") throw new Error("not ed25519");
    ok = cryptoVerify(null, Buffer.from(canonical(body), "utf-8"),
                      keyObj, Buffer.from(sig.value, "base64"));
  } catch { ok = false; }
  if (!ok) throw new Error("operator authorization: invalid signature");
  return operator;
}

function authorizedBootstrapWeights(
    bootstrapWeights: Record<string, number>,
    bootstrapAuthorization: any,
    trustedOperatorPublicKeys: Record<string, string>,
    nowIso?: string): Record<string, number> {
  if (!bootstrapWeights || !Object.keys(bootstrapWeights).length) return {};
  verifyOperatorAuthorization(bootstrapAuthorization,
    trustedOperatorPublicKeys, "bootstrap_weights",
    { bootstrap_weights: { ...bootstrapWeights } }, nowIso);
  const out: Record<string, number> = {};
  for (const [a, w] of Object.entries(bootstrapWeights))
    out[a] = Math.min(1.0, Math.max(VERIFIER_WEIGHT_FLOOR, w));
  return out;
}

// Exact subject an operator must sign for appendOutcome (F-02):
// every reputation-affecting / immutable field, with the same
// defaults appendOutcome applies. `evidence` is the caller evidence
// before the operator_authorization marker is added to the entry.
export function appendOutcomeSubject(opts: {
  task_id: string; worker: string; verifier: string; action: string;
  outcome: string; complexity?: number; on_time?: boolean | null;
  quality?: number | null; evidence?: Record<string, unknown>;
  timestamp?: string;
}): Record<string, unknown> {
  return { task_id: opts.task_id, worker: opts.worker,
    verifier: opts.verifier, action: opts.action, outcome: opts.outcome,
    complexity: opts.complexity ?? 1, on_time: opts.on_time ?? null,
    quality: opts.quality ?? null, evidence: { ...(opts.evidence ?? {}) },
    timestamp: opts.timestamp ?? null };
}

export interface LedgerOptions {
  operatorPublicKeys?: Record<string, string>;
  // Explicit unsafe test/demo-only mode; production must not set it.
  allowUnauthenticatedWrites?: boolean;
}

export class Ledger {
  entries: LedgerEntry[] = [];
  operatorPublicKeys: Record<string, string>;
  allowUnauthenticatedWrites: boolean;

  constructor(entries: LedgerEntry[] = [], opts: LedgerOptions = {}) {
    this.entries = [...entries];
    this.operatorPublicKeys = { ...(opts.operatorPublicKeys ?? {}) };
    this.allowUnauthenticatedWrites = !!opts.allowUnauthenticatedWrites;
  }

  static genesis(timestamp?: string, opts: LedgerOptions = {}): Ledger {
    const ledger = new Ledger([], opts);
    ledger.appendRaw({
      type: "genesis", task_id: null, worker: null, verifier: null,
      action: null, outcome: null, complexity: null, on_time: null,
      quality: null,
      evidence: { note: "VELORA Agent Passport ledger genesis" },
    }, timestamp);
    return ledger;
  }

  private appendRaw(fields: Omit<LedgerEntry,
      "index" | "entry_id" | "timestamp" | "prev_hash" | "hash">,
      timestamp?: string): LedgerEntry {
    const entry = {
      index: this.entries.length,
      entry_id: "entry-" + randomUUID().replace(/-/g, "").slice(0, 12),
      timestamp: timestamp ?? now(),
      ...fields,
      prev_hash: this.entries.length
        ? this.entries[this.entries.length - 1].hash : GENESIS_PREV_HASH,
      hash: "",
    } as LedgerEntry;
    entry.hash = entryHash(entry);
    this.entries.push(entry);
    return entry;
  }

  private requireOperator(authorization: any, scope: string,
      subject: unknown = null): string | null {
    if (this.allowUnauthenticatedWrites) return null;
    return verifyOperatorAuthorization(authorization,
      this.operatorPublicKeys, scope, subject);
  }

  appendOutcome(opts: {
    task_id: string; worker: string; verifier: string; action: string;
    outcome: string; complexity?: number; on_time?: boolean | null;
    quality?: number | null; evidence?: Record<string, unknown>;
    timestamp?: string; operatorAuthorization?: any;
  }): LedgerEntry {
    // F-02 privileged operator write; agents use appendFromVapVerify.
    // Authorization must cover the FULL payload (appendOutcomeSubject):
    // tampering with action/complexity/on_time/quality/evidence/
    // timestamp after signing is rejected.
    const operator = this.requireOperator(opts.operatorAuthorization,
      "ledger.append_outcome", appendOutcomeSubject(opts));
    if (operator) opts = { ...opts, evidence: { ...(opts.evidence ?? {}),
      operator_authorization: { operator,
        scope: "ledger.append_outcome" } } };
    return this.appendOutcomeValidated(opts);
  }

  private appendOutcomeValidated(opts: {
    task_id: string; worker: string; verifier: string; action: string;
    outcome: string; complexity?: number; on_time?: boolean | null;
    quality?: number | null; evidence?: Record<string, unknown>;
    timestamp?: string;
  }): LedgerEntry {
    if (!OUTCOMES.includes(opts.outcome))
      throw new Error(`outcome turi būti vienas iš ${OUTCOMES}`);
    if (!AGENT_ID_RE.test(opts.worker ?? ""))
      throw new Error("worker formatas: agent.<vardas>");
    if (!AGENT_ID_RE.test(opts.verifier ?? ""))
      throw new Error("verifier formatas: agent.<vardas>");
    if (opts.worker === opts.verifier)
      throw new Error("anti-gaming: agentas negali tikrinti savo darbo");
    const complexity = opts.complexity ?? 1;
    if (!(complexity >= 1 && complexity <= 5))
      throw new Error("complexity turi būti 1-5");
    if (opts.quality != null && !(opts.quality >= 0 && opts.quality <= 1))
      throw new Error("quality turi būti 0-1");
    for (const e of this.entries)
      if (e.task_id === opts.task_id && e.worker === opts.worker &&
          e.type === "task_outcome")
        throw new Error(`užduotis ${opts.task_id} jau įrašyta šiam agentui`);
    return this.appendRaw({
      type: "task_outcome", task_id: opts.task_id, worker: opts.worker,
      verifier: opts.verifier, action: opts.action, outcome: opts.outcome,
      complexity, on_time: opts.on_time ?? null,
      quality: opts.quality ?? null, evidence: opts.evidence ?? {},
    }, opts.timestamp);
  }

  appendFromVapVerify(msg: Record<string, any>, opts: {
    complexity?: number; on_time?: boolean | null;
    quality?: number | null; timestamp?: string;
    passports?: Record<string, Passport>; revokedAgents?: Set<string>;
  } = {}): LedgerEntry {
    if (msg.protocol !== "VAP" || msg.type !== "result.verify")
      throw new Error("reikia VAP result.verify žinutės");
    verifyVerifierSignature(msg, opts.passports ?? {},
                            opts.revokedAgents ?? new Set());
    if (!msg.task?.id) throw new Error("result.verify reikia task.id");
    return this.appendOutcomeValidated({
      task_id: msg.task.id, worker: msg.to, verifier: msg.from,
      action: msg.task.action,
      outcome: msg.verified === true ? "verified" : "verification_rejected",
      complexity: opts.complexity, on_time: opts.on_time,
      quality: opts.quality,
      evidence: { vap_message_id: msg.message_id ?? null,
                  reply_to: msg.reply_to ?? null,
                  verifier_signature: "ed25519" },
      timestamp: opts.timestamp,
    });
  }

  verifyChain(): string[] {
    const errors: string[] = [];
    let prev = GENESIS_PREV_HASH;
    this.entries.forEach((e, i) => {
      if (e.index !== i) errors.push(`įrašas ${i}: blogas index ${e.index}`);
      if (e.prev_hash !== prev)
        errors.push(`įrašas ${i}: prev_hash neatitinka grandinės`);
      if (e.hash !== entryHash(e))
        errors.push(`įrašas ${i}: hash neatitinka turinio (tamper)`);
      prev = e.hash;
    });
    return errors;
  }

  toJsonl(): string {
    return this.entries.map((e) => canonical(e) + "\n").join("");
  }

  static fromJsonl(text: string, opts: LedgerOptions = {}): Ledger {
    return new Ledger(text.split("\n").filter((l) => l.trim())
      .map((l) => JSON.parse(l)), opts);
  }
}

function eventValue(entry: LedgerEntry): number {
  const c = entry.complexity ?? 1;
  if (entry.outcome === "verified") {
    let value = c * (entry.quality ?? 1.0);
    if (entry.on_time === false) value *= 0.6;
    return value;
  }
  if (entry.outcome === "failed") return -2.0 * c;
  return -1.5 * c;
}


export interface CollusionPair {
  agent_a: string; agent_b: string;
  a_verified_by_b: number; b_verified_by_a: number;
  a_share: number; b_share: number;
}

export interface CollusionCluster {
  agents: string[];
  internal_verified: number;
  total_verified_for_members: number;
  internal_share: number;
}

// Graph-based collusion detection (F-01): reciprocal pairs, strongly
// connected rings/clusters with >=60% internal verification, and
// beneficiary expansion. Deterministic; sharing a verifier alone
// never flags anyone. Same rules as passport.py analyze_collusion.
export function analyzeCollusion(entries: LedgerEntry[],
    minEach = 3, shareThreshold = 0.60) {
  const byWorker = new Map<string, number>();
  const directed = new Map<string, number>();
  const agents = new Set<string>();
  const key = (worker: string, verifier: string) => worker + "\u0000" + verifier;
  for (const e of entries) {
    if (e.type !== "task_outcome" || e.outcome !== "verified" ||
        !e.worker || !e.verifier || e.worker === e.verifier) continue;
    byWorker.set(e.worker, (byWorker.get(e.worker) ?? 0) + 1);
    const k = key(e.worker, e.verifier);
    directed.set(k, (directed.get(k) ?? 0) + 1);
    agents.add(e.worker); agents.add(e.verifier);
  }
  const ordered = [...agents].sort();
  const flaggedPairs: CollusionPair[] = [];
  for (let i = 0; i < ordered.length; i++) {
    for (let j = i + 1; j < ordered.length; j++) {
      const a = ordered[i], b = ordered[j];
      const aByB = directed.get(key(a, b)) ?? 0;
      const bByA = directed.get(key(b, a)) ?? 0;
      if (aByB < minEach || bByA < minEach) continue;
      const aShare = aByB / (byWorker.get(a) ?? 1);
      const bShare = bByA / (byWorker.get(b) ?? 1);
      if (aShare >= shareThreshold && bShare >= shareThreshold)
        flaggedPairs.push({ agent_a: a, agent_b: b,
          a_verified_by_b: aByB, b_verified_by_a: bByA,
          a_share: Number(aShare.toFixed(4)),
          b_share: Number(bShare.toFixed(4)) });
    }
  }
  const directedList = [...directed.entries()].map(([k, c]) => {
    const [worker, verifier] = k.split("\u0000");
    return { worker, verifier, count: c };
  });
  const adjacency = new Map(ordered.map((a) => [a,
    [...new Set(directedList.filter(d => d.verifier === a)
      .map(d => d.worker))].sort()]));
  // Iterative Tarjan SCC, sorted order (deterministic).
  const indexOf = new Map<string, number>();
  const low = new Map<string, number>();
  const onStack = new Set<string>();
  const stack: string[] = [];
  const components: string[][] = [];
  let counter = 0;
  for (const root of ordered) {
    if (indexOf.has(root)) continue;
    indexOf.set(root, counter); low.set(root, counter); counter++;
    stack.push(root); onStack.add(root);
    const work: [string, Iterator<string>][] =
      [[root, adjacency.get(root)![Symbol.iterator]()]];
    while (work.length) {
      const [node, it] = work[work.length - 1];
      let advanced = false;
      for (let step = it.next(); !step.done; step = it.next()) {
        const nxt = step.value;
        if (!indexOf.has(nxt)) {
          indexOf.set(nxt, counter); low.set(nxt, counter); counter++;
          stack.push(nxt); onStack.add(nxt);
          work.push([nxt, adjacency.get(nxt)![Symbol.iterator]()]);
          advanced = true;
          break;
        } else if (onStack.has(nxt)) {
          low.set(node, Math.min(low.get(node)!, indexOf.get(nxt)!));
        }
      }
      if (advanced) continue;
      work.pop();
      if (work.length) {
        const parent = work[work.length - 1][0];
        low.set(parent, Math.min(low.get(parent)!, low.get(node)!));
      }
      if (low.get(node) === indexOf.get(node)) {
        const comp: string[] = [];
        for (;;) {
          const member = stack.pop()!;
          onStack.delete(member);
          comp.push(member);
          if (member === node) break;
        }
        components.push(comp.sort());
      }
    }
  }
  const internalOf = (members: Set<string>) => directedList
    .filter(d => members.has(d.worker) && members.has(d.verifier))
    .reduce((sum, d) => sum + d.count, 0);
  let clusters: Set<string>[] = [];
  for (const comp of components.sort((a, b) =>
      a.join() < b.join() ? -1 : 1)) {
    if (comp.length < 2) continue;
    const members = new Set(comp);
    const internal = internalOf(members);
    const total = comp.reduce((sum, a) => sum + (byWorker.get(a) ?? 0), 0);
    if (internal < 6 || !total || internal / total < shareThreshold)
      continue;
    if (comp.some(a => directedList
        .filter(d => d.worker === a && members.has(d.verifier))
        .reduce((sum, d) => sum + d.count, 0) < 2)) continue;
    if (comp.some(a => directedList
        .filter(d => d.verifier === a && members.has(d.worker))
        .reduce((sum, d) => sum + d.count, 0) < 1)) continue;
    let expanded = true;
    while (expanded) {
      expanded = false;
      for (const a of ordered) {
        if (members.has(a) || !byWorker.get(a)) continue;
        const fromCluster = directedList
          .filter(d => d.worker === a && members.has(d.verifier))
          .reduce((sum, d) => sum + d.count, 0);
        if (fromCluster >= 3 &&
            fromCluster / byWorker.get(a)! >= shareThreshold) {
          members.add(a); expanded = true;
        }
      }
    }
    clusters.push(members);
  }
  const merged: Set<string>[] = [];
  for (const cluster of clusters.sort((a, b) =>
      [...a].sort().join() < [...b].sort().join() ? -1 : 1)) {
    const hit = merged.filter(m => [...m].some(x => cluster.has(x)));
    for (const m of hit) {
      m.forEach(x => cluster.add(x));
      merged.splice(merged.indexOf(m), 1);
    }
    merged.push(cluster);
  }
  const flaggedClusters: CollusionCluster[] = merged
    .sort((a, b) => [...a].sort().join() < [...b].sort().join() ? -1 : 1)
    .map((members) => {
      const internal = internalOf(members);
      const total = [...members]
        .reduce((sum, a) => sum + (byWorker.get(a) ?? 0), 0);
      return { agents: [...members].sort(),
        internal_verified: internal,
        total_verified_for_members: total,
        internal_share: total ? Number((internal / total).toFixed(4)) : 0 };
    });
  return { flagged_pairs: flaggedPairs, flagged_clusters: flaggedClusters,
    agents: [...new Set([
      ...flaggedPairs.flatMap(p => [p.agent_a, p.agent_b]),
      ...flaggedClusters.flatMap(c => c.agents)])].sort() };
}

function isCollusivePair(a: string, b: string | null,
    pairs: CollusionPair[]): boolean {
  if (!b) return false;
  const [left, right] = [a, b].sort();
  return pairs.some(p => p.agent_a === left && p.agent_b === right);
}

function sameCollusionCluster(a: string, b: string | null,
    collusion: ReturnType<typeof analyzeCollusion>): boolean {
  if (!a || !b || a === b) return false;
  if (isCollusivePair(a, b, collusion.flagged_pairs)) return true;
  return collusion.flagged_clusters
    .some(c => c.agents.includes(a) && c.agents.includes(b));
}

function reputationWithWeights(entries: LedgerEntry[], agentId: string,
    weights: Record<string, number>, nowMs: number,
    collusion: ReturnType<typeof analyzeCollusion>) {
  let raw = 0, weightedEvents = 0, collusionAdjustedEvents = 0;
  const counts = { verified: 0, failed: 0, verification_rejected: 0 };
  for (const e of entries) {
    if (e.type !== "task_outcome" || e.worker !== agentId) continue;
    if (!(e.outcome! in counts)) continue;
    counts[e.outcome as keyof typeof counts] += 1;
    let weight = weights[e.verifier ?? ""] ?? VERIFIER_WEIGHT_FLOOR;
    if (e.outcome === "verified") {
      const entryMs = Date.parse(e.timestamp);
      const reciprocal = entries.filter(o =>
        o.type === "task_outcome" && o.outcome === "verified" &&
        o.worker === e.verifier && o.verifier === agentId &&
        Math.abs(Date.parse(o.timestamp) - entryMs) <= 7 * 86400000).length;
      if (reciprocal) { weight *= 1 / (1 + reciprocal); collusionAdjustedEvents += 1; }
      if (sameCollusionCluster(agentId, e.verifier, collusion))
        weight *= 0.1;
    }
    const ageDays = Math.max(0, (nowMs - Date.parse(e.timestamp)) / 86400000);
    const decay = Math.pow(0.5, ageDays / HALF_LIFE_DAYS);
    raw += eventValue(e) * weight * decay;
    weightedEvents += weight * decay;
  }
  const score = 50 + 50 * Math.tanh(raw / 10);
  const confidence = 1 - Math.exp(-weightedEvents / 5);
  let level: string;
  if (counts.verified < 3) level = "newcomer";
  else if (score >= 80 && confidence >= 0.7) level = "trusted";
  else if (score >= 65) level = "established";
  else if (score < 35) level = "at_risk";
  else level = "building";
  const round = (x: number, d: number) => Math.round(x * 10 ** d) / 10 ** d;
  return { agent_id: agentId, score: round(score, 2), raw: round(raw, 4),
           confidence: round(confidence, 4), level, counts,
           collusion_flags: collusion.flagged_pairs.filter(p => p.agent_a === agentId || p.agent_b === agentId),
           collusion_clusters: collusion.flagged_clusters.filter(c => c.agents.includes(agentId)),
           collusion_adjusted_events: collusionAdjustedEvents };
}

// Dynamic verifier weights: same deterministic fixed-point rule as
// passport.py dynamic_verifier_weights. Static trust_level grants
// nothing; bootstrapWeights need operator authorization (F-04).
export function dynamicVerifierWeights(entries: LedgerEntry[],
    passports: Record<string, Passport> = {}, nowIso?: string,
    bootstrapWeights: Record<string, number> = {},
    authOpts: { bootstrapAuthorization?: any;
      trustedOperatorPublicKeys?: Record<string, string> } = {})
    : Record<string, number> {
  const nowMs = nowIso ? Date.parse(nowIso) : Date.now();
  const collusion = analyzeCollusion(entries);
  const agents = [...new Set([
    ...entries.filter(e => e.type === "task_outcome")
      .flatMap(e => [e.worker, e.verifier]).filter(Boolean) as string[],
    ...Object.keys(passports), ...Object.keys(bootstrapWeights)])].sort();
  // F-04: plain caller-supplied bootstrap weights are rejected.
  const bootstrap = authorizedBootstrapWeights(bootstrapWeights,
    authOpts.bootstrapAuthorization,
    authOpts.trustedOperatorPublicKeys ?? {}, nowIso);
  let weights: Record<string, number> = {};
  for (const a of agents) weights[a] = bootstrap[a] ?? VERIFIER_WEIGHT_FLOOR;
  const verifiedBy = new Map(agents.map(a => {
    const mine = entries.filter(e => e.type === "task_outcome" &&
      e.worker === a && e.outcome === "verified" &&
      !sameCollusionCluster(a, e.verifier, collusion));
    return [a, [mine.length,
      new Set(mine.map(e => e.verifier).filter(Boolean)).size] as const];
  }));
  for (let iter = 0; iter < 100; iter++) {
    const next: Record<string, number> = {};
    for (const a of agents) {
      const rep = reputationWithWeights(entries, a, weights, nowMs, collusion);
      const [verified, distinct] = verifiedBy.get(a)!;
      const progress = Math.sqrt(Math.min(1, verified / 10) *
                                 Math.min(1, distinct / 2)) *
        Math.min(1, Math.max(0, (rep.score - 50) / 15));
      const target = Math.max(VERIFIER_WEIGHT_FLOOR + 0.75 * progress,
                              bootstrap[a] ?? 0);
      next[a] = weights[a] + 0.5 * (target - weights[a]);
    }
    const delta = Math.max(0, ...agents.map(a => Math.abs(next[a] - weights[a])));
    weights = next;
    if (delta < 1e-10) break;
  }
  for (const a of agents) weights[a] = Math.round(weights[a] * 1e6) / 1e6;
  return weights;
}

export function reputation(entries: LedgerEntry[], agentId: string,
    passports: Record<string, Passport> = {}, nowIso?: string,
    bootstrapWeights: Record<string, number> = {},
    authOpts: { bootstrapAuthorization?: any;
      trustedOperatorPublicKeys?: Record<string, string> } = {}) {
  const nowMs = nowIso ? Date.parse(nowIso) : Date.now();
  const weights = dynamicVerifierWeights(entries, passports, nowIso,
                                         bootstrapWeights, authOpts);
  const rep = reputationWithWeights(entries, agentId, weights, nowMs,
                                    analyzeCollusion(entries));
  const verifierWeights: Record<string, number> = {};
  for (const v of [...new Set(entries
      .filter(e => e.type === "task_outcome" && e.worker === agentId)
      .map(e => e.verifier).filter(Boolean) as string[])].sort())
    if (v in weights) verifierWeights[v] = weights[v];
  return { ...rep, verifier_weights: verifierWeights };
}
