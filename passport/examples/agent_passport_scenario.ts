// Agent Passport scenarijus (TypeScript) — tas pats kaip .py versija.
// Paleidimas: node passport/examples/agent_passport_scenario.ts
import { generateKeyPairSync } from "node:crypto";
import { Ledger, createPassport, reputation, signVerifyMessage } from "../passport.ts";

// Hermes Ed25519 raktas — verifier autentifikacija privaloma.
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const priv = privateKey.export({ type: "pkcs8", format: "pem" }) as string;
const pub = publicKey.export({ type: "spki", format: "pem" }) as string;

const muse = createPassport({
  agent_id: "agent.muse", name: "Muse", provider: "Meta",
  capabilities: ["translate", "summarize", "create", "check", "search"],
  trust_level: "verified",
});
const hermes = createPassport({
  agent_id: "agent.hermes", name: "Hermes", provider: "unknown",
  capabilities: [], public_key: pub, key_algorithm: "ed25519",
});
const passports = { [muse.agent_id]: muse, [hermes.agent_id]: hermes };
console.log("1. Pasai:", Object.keys(passports).join(", "));

// Demo-only unsafe mode; production requires operator authorization.
const ledger = Ledger.genesis(undefined, { allowUnauthenticatedWrites: true });
console.log("2. Ledger pradėtas, genesis hash:",
            ledger.entries[0].hash.slice(0, 12));

const entry = ledger.appendFromVapVerify(signVerifyMessage({
  protocol: "VAP", version: "1.0", message_id: "msg-verify-1",
  type: "result.verify", from: "agent.hermes", to: "agent.muse",
  reply_to: "msg-result-1", verified: true,
  task: { id: "task-001", action: "translate" },
}, priv), { complexity: 2, on_time: true, quality: 1.0, passports });
console.log("3. Įrašyta:", entry.outcome, "užduotis", entry.task_id,
            "hash", entry.hash.slice(0, 12));

console.log("4. Grandinė sveika:", ledger.verifyChain().length === 0);
for (const agentId of Object.keys(passports))
  console.log("   ", JSON.stringify(reputation(ledger.entries, agentId,
                                                 passports)));

try {
  ledger.appendOutcome({ task_id: "task-002", worker: "agent.muse",
    verifier: "agent.muse", action: "translate", outcome: "verified" });
  console.log("5. KLAIDA: savęs tikrinimas praėjo");
} catch (e) {
  console.log("5. Anti-gaming veikia:", (e as Error).message);
}
