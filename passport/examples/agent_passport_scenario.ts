// Agent Passport scenarijus (TypeScript) — tas pats kaip .py versija.
// Paleidimas: node passport/examples/agent_passport_scenario.ts
import { Ledger, createPassport, reputation } from "../passport.ts";

const muse = createPassport({
  agent_id: "agent.muse", name: "Muse", provider: "Meta",
  capabilities: ["translate", "summarize", "create", "check", "search"],
  trust_level: "verified",
});
const hermes = createPassport({
  agent_id: "agent.hermes", name: "Hermes", provider: "unknown",
  capabilities: [], trust_level: "unverified", status: "pending",
});
const passports = { [muse.agent_id]: muse, [hermes.agent_id]: hermes };
console.log("1. Pasai:", Object.keys(passports).join(", "));

const ledger = Ledger.genesis();
console.log("2. Ledger pradėtas, genesis hash:",
            ledger.entries[0].hash.slice(0, 12));

const entry = ledger.appendFromVapVerify({
  protocol: "VAP", version: "1.0", message_id: "msg-verify-1",
  type: "result.verify", from: "agent.hermes", to: "agent.muse",
  reply_to: "msg-result-1", verified: true,
  task: { id: "task-001", action: "translate" },
}, { complexity: 2, on_time: true, quality: 1.0 });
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
