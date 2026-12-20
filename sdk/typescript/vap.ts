// VAP 1.0 TypeScript SDK — ekvivalentiškas Python SDK, be priklausomybių.
export type VapType =
  | "agent.register" | "agent.discover" | "agent.capabilities"
  | "message.send" | "message.ack" | "task.publish" | "task.offer"
  | "task.accept" | "task.reject" | "task.start" | "task.progress"
  | "task.complete" | "task.fail" | "result.submit" | "result.verify"
  | "payment.request" | "payment.confirm"
  | "ping" | "pong" | "capability.query" | "capability.response"
  | "task.result" | "task.error" | "task.cancel";

export interface VapAgent {
  id: string; name: string; version: string; provider?: string;
  capabilities: string[]; protocol_versions: string[];
  public_key?: string | null; status?: "active" | "suspended"; auth?: { method: string };
  endpoints?: { transport: string; url?: string }[];
  availability?: string; trust_level?: string;
}
export interface VapTask {
  id: string; action: string; title?: string; description?: string;
  requirements?: string[]; input?: unknown; input_language?: string;
  output_language?: string; expected_output?: string; output_format?: string;
  skills_required?: string[]; deadline?: string | null; priority?: string;
  budget?: { amount: number; currency: string } | null; status?: string;
  assigned_agent?: string | null; created_by?: string;
  verification_criteria?: string[]; context?: Record<string, unknown>;
  constraints?: Record<string, unknown>;
}
export interface VapMessage {
  protocol: "VAP"; version: string; message_id: string; type: VapType;
  from: string; to: string; reply_to?: string | null;
  correlation_id?: string | null; timestamp?: string | null;
  deadline?: string | null; priority?: string; language?: string;
  nonce?: string | null; signature?: string | null;
  signature_algorithm?: "hmac-sha256" | "ed25519"; body?: unknown;
  verified?: boolean; progress?: number; capabilities?: string[];
  agents?: VapAgent[]; agent?: VapAgent; task?: VapTask;
  result?: { output?: unknown; output_format?: string; confidence?: number };
  error?: { code: string; message: string; retryable?: boolean };
  payment?: { amount: number; currency: string; task_id?: string; human_approved?: boolean };
}

export const CANONICAL_TYPES = new Set<string>([
  "agent.register","agent.discover","agent.capabilities","message.send",
  "message.ack","task.publish","task.offer","task.accept","task.reject",
  "task.start","task.progress","task.complete","task.fail","result.submit",
  "result.verify","payment.request","payment.confirm"]);
export const ALIAS_TYPES: Record<string, string> = {
  "ping": "message.send", "pong": "message.ack",
  "capability.query": "agent.discover",
  "capability.response": "agent.capabilities",
  "task.result": "result.submit", "task.error": "task.fail",
  "task.cancel": "task.cancel"};

export function validateAgent(agent: Partial<VapAgent>): string[] {
  const errors: string[] = [];
  for (const f of ["id","name","version"] as const)
    if (!agent[f]) errors.push(`agent: trūksta ${f}`);
  for (const f of ["capabilities","protocol_versions"] as const)
    if (!Array.isArray(agent[f])) errors.push(`agent: trūksta ${f}`);
  if (agent.id && !/^agent\.[a-z0-9_-]+$/.test(agent.id))
    errors.push("agent.id formatas: agent.<vardas>");
  return errors;
}

export function validate(msg: Partial<VapMessage>, warnings?: string[]): string[] {
  const errors: string[] = [];
  if (msg.protocol !== "VAP") errors.push("protocol turi būti VAP");
  if (!/^1\.[0-9]+$/.test(msg.version ?? ""))
    errors.push("unsupported_version: version turi būti 1.x");
  for (const f of ["message_id","type","from","to"] as const)
    if (!msg[f]) errors.push(`trūksta ${f}`);
  const t = msg.type ?? "";
  if (!CANONICAL_TYPES.has(t) && !(t in ALIAS_TYPES))
    errors.push(`invalid_input: nežinomas type ${t}`);
  else if (t in ALIAS_TYPES && warnings)
    warnings.push(`deprecated alias ${t} -> ${ALIAS_TYPES[t]}`);
  for (const f of ["from","to"] as const)
    if (msg[f] && !/^agent\.[a-z0-9_-]+$/.test(msg[f] as string))
      errors.push(`${f} formatas: agent.<vardas>`);
  if ((t === "task.offer" || t === "task.publish") && (!msg.task?.id || !msg.task?.action))
    errors.push("task reikia id ir action");
  if (t === "agent.register") errors.push(...validateAgent(msg.agent ?? {}));
  if ((t === "result.submit" || t === "task.result") && !msg.result)
    errors.push("result.submit reikia result");
  if ((t === "task.fail" || t === "task.error") && (!msg.error?.code || !msg.error?.message))
    errors.push("task.fail reikia error.code ir error.message");
  if (t === "payment.confirm" || t === "payment.request") {
    if (msg.payment?.amount === undefined || !msg.payment?.currency)
      errors.push("payment reikia amount ir currency");
    if (t === "payment.confirm" && msg.payment?.human_approved !== true)
      errors.push("needs_human_approval: payment.confirm be žmogaus patvirtinimo");
  }
  const validPriorities = ["low", "normal", "high", "urgent"];
  if (msg.priority !== undefined && !validPriorities.includes(msg.priority))
    errors.push("blogas priority");
  if (msg.progress !== undefined && (!Number.isFinite(msg.progress) || msg.progress < 0 || msg.progress > 100))
    errors.push("progress turi būti 0-100");
  if ((t === "task.fail" || t === "task.error") && msg.error?.code &&
      !["invalid_input","unsupported_version","unknown_action","unsupported_language",
        "unauthorized","forbidden","replay_detected","rate_limited","busy",
        "deadline_exceeded","needs_human_approval","verification_failed",
        "not_found","internal_error"].includes(msg.error.code))
    errors.push(`nežinomas error.code ${msg.error.code}`);
  if (t === "result.verify" && typeof msg.verified !== "boolean")
    errors.push("result.verify reikia boolean verified");
  return errors;
}

export function make(type: VapType, from: string, to: string,
                     extra: Partial<VapMessage> = {}): VapMessage {
  const randomHex = (bytes: number): string => {
    const data = new Uint8Array(bytes);
    if (!globalThis.crypto?.getRandomValues)
      throw new Error("secure_random_unavailable");
    globalThis.crypto.getRandomValues(data);
    return [...data].map(v => v.toString(16).padStart(2, "0")).join("");
  };
  return { protocol: "VAP", version: "1.0",
    message_id: `msg-${randomHex(12)}`,
    type, from, to, nonce: randomHex(16),
    timestamp: new Date().toISOString(), ...extra };
}

function pemToDer(pem: string): Uint8Array {
  const body = pem.replace(/-----BEGIN [^-]+-----|-----END [^-]+-----|\s/g, "");
  const binary = atob(body);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}
function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

/** Ed25519 signing with PKCS#8 PEM private key; requires WebCrypto Ed25519. */
export async function signEd25519(msg: Record<string, unknown>,
    privateKeyPem: string): Promise<Record<string, unknown>> {
  if (!globalThis.crypto?.subtle) throw new Error("webcrypto_unavailable");
  const key = await globalThis.crypto.subtle.importKey(
    "pkcs8", pemToDer(privateKeyPem), { name: "Ed25519" }, false, ["sign"]);
  const unsigned = { ...msg };
  delete unsigned.signature; delete unsigned.signature_algorithm;
  const signature = await globalThis.crypto.subtle.sign(
    "Ed25519", key, new TextEncoder().encode(canonical(unsigned)));
  return { ...unsigned, signature: toBase64(new Uint8Array(signature)),
           signature_algorithm: "ed25519" };
}

/** Verify Ed25519 with SPKI PEM public key; malformed input returns false. */
export async function verifyEd25519(msg: Record<string, unknown>,
    publicKeyPem: string): Promise<boolean> {
  if (!msg.signature || msg.signature_algorithm !== "ed25519" ||
      !globalThis.crypto?.subtle) return false;
  try {
    const key = await globalThis.crypto.subtle.importKey(
      "spki", pemToDer(publicKeyPem), { name: "Ed25519" }, false, ["verify"]);
    const unsigned = { ...msg };
    delete unsigned.signature; delete unsigned.signature_algorithm;
    const binary = atob(String(msg.signature));
    const signature = Uint8Array.from(binary, c => c.charCodeAt(0));
    return await globalThis.crypto.subtle.verify(
      "Ed25519", key, signature, new TextEncoder().encode(canonical(unsigned)));
  } catch { return false; }
}


function stableValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(stableValue);
  if (value && typeof value === "object") {
    const source = value as Record<string, unknown>;
    return Object.fromEntries(Object.keys(source).sort()
      .filter(key => source[key] !== undefined)
      .map(key => [key, stableValue(source[key])]));
  }
  return value;
}

export function canonical(msg: Record<string, unknown>): string {
  const unsigned = { ...msg };
  delete unsigned.signature;
  return JSON.stringify(stableValue(unsigned));
}

function hexToBytes(hex: string): Uint8Array {
  if (!/^(?:[0-9a-f]{2})+$/i.test(hex)) throw new Error("invalid_signature_format");
  return new Uint8Array(hex.match(/.{2}/g)!.map(byte => parseInt(byte, 16)));
}

function bytesToHex(bytes: Uint8Array): string {
  return [...bytes].map(byte => byte.toString(16).padStart(2, "0")).join("");
}

export async function sign(msg: VapMessage, key: string): Promise<VapMessage> {
  if (!globalThis.crypto?.subtle) throw new Error("webcrypto_unavailable");
  const cryptoKey = await globalThis.crypto.subtle.importKey(
    "raw", new TextEncoder().encode(key), { name: "HMAC", hash: "SHA-256" },
    false, ["sign"]);
  const signature = await globalThis.crypto.subtle.sign(
    "HMAC", cryptoKey, new TextEncoder().encode(canonical(msg)));
  return { ...msg, signature: bytesToHex(new Uint8Array(signature)) };
}

export async function verifySignature(msg: VapMessage, key: string): Promise<boolean> {
  if (!msg.signature || !globalThis.crypto?.subtle) return false;
  try {
    const cryptoKey = await globalThis.crypto.subtle.importKey(
      "raw", new TextEncoder().encode(key), { name: "HMAC", hash: "SHA-256" },
      false, ["verify"]);
    return await globalThis.crypto.subtle.verify(
      "HMAC", cryptoKey, hexToBytes(msg.signature),
      new TextEncoder().encode(canonical(msg)));
  } catch {
    return false;
  }
}

export const TASK_TRANSITIONS: Record<string, Record<string, string>> = {
  "task.publish": { "": "published" },
  "task.offer": { "": "offered", "published": "offered", "verification_failed": "offered" },
  "task.accept": { "offered": "accepted", "published": "accepted" },
  "task.reject": { "offered": "rejected", "published": "rejected" },
  "task.start": { "accepted": "in_progress" },
  "task.progress": { "in_progress": "in_progress", "accepted": "in_progress" },
  "result.submit": { "in_progress": "submitted", "accepted": "submitted" },
  "task.result": { "in_progress": "submitted", "accepted": "submitted" },
  "result.verify": { "submitted": "verified" },
  "task.complete": { "in_progress": "completed", "accepted": "completed", "submitted": "completed" },
  "task.fail": { "accepted": "failed", "in_progress": "failed", "offered": "failed" },
  "task.error": { "accepted": "failed", "in_progress": "failed", "offered": "failed" },
  "task.cancel": { "published": "cancelled", "offered": "cancelled", "accepted": "cancelled", "in_progress": "cancelled" }
};

export class TaskBoard {
  tasks = new Map<string, VapTask & { status: string; progress?: number }>();
  apply(msg: VapMessage): VapTask & { status: string; progress?: number } {
    const task = msg.task;
    if (!task?.id) throw new Error("task reikia id");
    const current = this.tasks.get(task.id)?.status ?? "";
    const next = TASK_TRANSITIONS[msg.type]?.[current];
    if (!next) throw new Error(`invalid_input: ${msg.type} iš būsenos ${current || "none"}`);
    const previous = this.tasks.get(task.id);
    const record = { ...(previous ?? task), ...task } as VapTask & { status: string; progress?: number };
    if (msg.type === "task.progress") {
      if (msg.progress === undefined) throw new Error("task.progress reikia progress");
      if (msg.progress < (record.progress ?? 0))
        throw new Error("invalid_input: progress negali mažėti");
      record.progress = msg.progress;
    }
    record.status = msg.type === "result.verify" && msg.verified === false
      ? "verification_failed" : next;
    this.tasks.set(task.id, record);
    return record;
  }
}

export class Registry {
  agents = new Map<string, VapAgent>();
  register(agent: VapAgent): VapAgent {
    const errors = validateAgent(agent);
    if (errors.length) throw new Error(errors.join("; "));
    const existing = this.agents.get(agent.id);
    if (existing?.status === "suspended")
      throw new Error("agent_suspended: use an administrator-approved recovery flow");
    if (existing && existing.public_key !== agent.public_key)
      throw new Error("key_change_requires_rotateKey");
    this.agents.set(agent.id, existing
      ? { ...existing, ...agent, status: existing.status ?? "active" }
      : { ...agent });
    return agent;
  }
  revokeKey(agentId: string): VapAgent {
    const agent = this.agents.get(agentId);
    if (!agent) throw new Error("not_found");
    agent.status = "suspended";
    return agent;
  }
  rotateKey(agentId: string, publicKeyPem: string): VapAgent {
    const agent = this.agents.get(agentId);
    if (!agent) throw new Error("not_found");
    if (!publicKeyPem) throw new Error("public_key_required");
    agent.public_key = publicKeyPem;
    agent.status = "active";
    return agent;
  }
  discover(capability?: string, availability?: string): VapAgent[] {
    return [...this.agents.values()].filter(a =>
      (a.status ?? "active") === "active" &&
      (!capability || a.capabilities.includes(capability)) &&
      (!availability || a.availability === availability));
  }
}

export class Bus {
  registry: Registry;
  handlers = new Map<string, (msg: VapMessage) => unknown>();
  log: Record<string, unknown>[] = [];
  seen = new Set<string>();
  requireSignatures: boolean;
  constructor(registry = new Registry(), requireSignatures = false) {
    this.registry = registry;
    this.requireSignatures = requireSignatures;
  }
  attach(agentId: string, handler: (msg: VapMessage) => unknown): void {
    this.handlers.set(agentId, handler);
  }
  private deliver(msg: VapMessage): unknown {
    const key = `${msg.from}|${msg.message_id}|${msg.nonce}`;
    if (this.seen.has(key)) throw new Error("replay_detected");
    this.seen.add(key);
    this.log.push({ message_id: msg.message_id, type: msg.type,
                    from: msg.from, to: msg.to, timestamp: msg.timestamp });
    const handler = this.handlers.get(msg.to);
    return handler ? handler(msg) : null;
  }
  send(msg: VapMessage): unknown {
    if (this.requireSignatures)
      throw new Error("signature_enforcement_requires_sendAsync");
    const errors = validate(msg);
    if (errors.length) throw new Error(errors.join("; "));
    return this.deliver(msg);
  }
  async sendAsync(msg: VapMessage): Promise<unknown> {
    const errors = validate(msg);
    if (errors.length) throw new Error(errors.join("; "));
    if (this.requireSignatures) {
      const sender = this.registry.agents.get(msg.from);
      if (!sender || (sender.status ?? "active") !== "active")
        throw new Error("unauthorized: sender is not active");
      if (msg.signature_algorithm !== "ed25519" || !msg.signature ||
          !sender.public_key ||
          !(await verifyEd25519(msg as unknown as Record<string, unknown>,
                                sender.public_key)))
        throw new Error("unauthorized: invalid or missing Ed25519 signature");
    }
    return this.deliver(msg);
  }
}

export class Agent {
  identity: VapAgent;
  bus: Bus;
  handlers = new Map<string, (task: VapTask) => unknown>();
  inbox: VapMessage[] = [];
  constructor(id: string, name: string, capabilities: string[], bus: Bus) {
    this.identity = { id, name, version: "1.0.0", provider: "local",
      capabilities, protocol_versions: ["1.0"], public_key: null,
      auth: { method: "none" }, endpoints: [], availability: "online",
      trust_level: "unverified" };
    this.bus = bus;
    bus.registry.register(this.identity);
    bus.attach(id, (msg) => this.receive(msg));
  }
  get id(): string { return this.identity.id; }
  on(action: string, fn: (task: VapTask) => unknown): void {
    this.handlers.set(action, fn);
  }
  send(type: VapType, to: string, extra: Partial<VapMessage> = {}): unknown {
    return this.bus.send(make(type, this.id, to, extra));
  }
  discover(capability?: string): VapAgent[] {
    return this.bus.registry.discover(capability);
  }
  receive(msg: VapMessage): unknown {
    this.inbox.push(msg);
    if (msg.type === "task.offer" || msg.type === "task.publish") {
      const task = msg.task as VapTask;
      const fn = this.handlers.get(task.action);
      if (!fn) return this.send("task.reject", msg.from, {
        reply_to: msg.message_id, task: { id: task.id, action: task.action },
        error: { code: "unknown_action", message: `nemoku ${task.action}`, retryable: false } });
      this.send("task.accept", msg.from, { reply_to: msg.message_id,
        task: { id: task.id, action: task.action } });
      this.send("task.start", msg.from, { reply_to: msg.message_id,
        task: { id: task.id, action: task.action } });
      try {
        const output = fn(task);
        return this.send("result.submit", msg.from, { reply_to: msg.message_id,
          task: { id: task.id, action: task.action },
          result: { output, output_format: "text", confidence: 1.0 } });
      } catch (e) {
        return this.send("task.fail", msg.from, { reply_to: msg.message_id,
          task: { id: task.id, action: task.action },
          error: { code: "internal_error", message: String(e), retryable: true } });
      }
    }
    if (msg.type === "message.send")
      return this.send("message.ack", msg.from, { reply_to: msg.message_id });
    return null;
  }
}
