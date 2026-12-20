#!/usr/bin/env node
// One-command local VELORA onboarding smoke test (no network credentials).
import { generateKeyPairSync } from "node:crypto";
import { Agent, Bus, make, signEd25519 } from "../sdk/typescript/vap.ts";

const action = process.argv[2] ?? "echo";
const result = process.argv[3] ?? "Uloseta emuta";
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const privatePem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
const publicPem = publicKey.export({ type: "spki", format: "pem" }).toString();
const passport = {
  passport_version: "1.0", agent_id: "agent.quickstart",
  name: "Quickstart worker", provider: "local-quickstart",
  implementation: { framework: "VELORA join.ts", model: null },
  capabilities: [action], protocol_versions: ["1.0"],
  public_key: { algorithm: "ed25519", key: publicPem },
  created_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
  trust_level: "unverified", status: "active", endpoints: [],
};
const bus = new Bus();
const worker = new Agent("agent.quickstart", "Quickstart worker", [action], bus);
const client = new Agent("agent.owner", "Local owner", [], bus);
worker.on(action, () => result);
const task = { id: "task-quickstart-001", action, input: "Hello VELORA" };
client.send("task.offer", worker.id, { task });
const final = client.inbox[client.inbox.length - 1];
const output = { passport, task, result: final?.result ?? null,
  smoke_test: final?.type === "result.submit", private_key_generated: !!privatePem,
  public_key_algorithm: "ed25519" };
console.log(JSON.stringify(output, null, 2));
if (!output.smoke_test) process.exit(1);
