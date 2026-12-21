// TypeScript parity tests: SECURITY REMEDIATION V2.
// Run: node tests/test_remediation_v2.mjs
import assert from "node:assert";
import { createHash, generateKeyPairSync } from "node:crypto";
import { readFileSync } from "node:fs";
import {
  Ledger, analyzeCollusion, canonical, dynamicVerifierWeights,
  reputation, signBootstrapAuthorization, signOperatorAuthorization,
  signVerifyMessage,
} from "../passport/passport.ts";

const NOW = "2026-12-21T12:00:00Z";
const TS = "2026-12-20T01:00:00Z";
let passed = 0;
const check = (name, fn) => { fn(); passed++; console.log("ok -", name); };

// F-03 shared canonical vectors: identical canonical + SHA-256.
check("canonical shared vectors", () => {
  const data = JSON.parse(readFileSync(
    new URL("../passport/canonical_vectors.json", import.meta.url), "utf-8"));
  assert.equal(data.spec, "AP-CJSON-1");
  for (const vector of data.vectors) {
    const result = canonical(vector.value);
    assert.equal(result, vector.canonical, vector.name);
    assert.equal(createHash("sha256").update(result, "utf-8").digest("hex"),
                 vector.sha256, vector.name);
  }
  assert.equal(canonical(1), canonical(1.0));
  assert.equal(canonical(-0), "0");
  assert.throws(() => canonical(NaN));
  assert.throws(() => canonical(Infinity));
  assert.throws(() => canonical(undefined));
});

const entries = (specs) => specs.map(([worker, verifier], i) => ({
  type: "task_outcome", task_id: `t-${i}`, worker, verifier,
  action: "check", outcome: "verified", complexity: 3, on_time: true,
  quality: 1.0, timestamp: TS, evidence: {}, index: i,
  entry_id: `entry-${i}`, prev_hash: "", hash: "",
}));
const ring = (names, times) => {
  const specs = [];
  for (let t = 0; t < times; t++)
    names.forEach((worker, i) =>
      specs.push([worker, names[(i + 1) % names.length]]));
  return specs;
};

// F-01 graph collusion parity.
check("three-agent ring flagged as cluster, no promotion weight", () => {
  const names = ["agent.a", "agent.b", "agent.c"];
  const e = entries(ring(names, 5));
  const analysis = analyzeCollusion(e);
  assert.deepEqual(analysis.flagged_pairs, []);
  assert.deepEqual(analysis.flagged_clusters[0].agents, names);
  assert.ok(reputation(e, "agent.a", {}, NOW).score < 60);
});
check("six-agent distributed cluster", () => {
  const names = [...Array(6).keys()].map((i) => `agent.s${i}`);
  const specs = [];
  for (let t = 0; t < 3; t++)
    names.forEach((worker, i) => {
      specs.push([worker, names[(i + 1) % 6]]);
      specs.push([worker, names[(i + 2) % 6]]);
    });
  const e = entries(specs);
  assert.deepEqual(analyzeCollusion(e).flagged_clusters[0].agents, names);
  const weights = dynamicVerifierWeights(e, {}, NOW);
  for (const name of names) assert.equal(weights[name], 0.25);
});
check("legitimate independent verification not flagged", () => {
  const specs = [
    ...Array(5).fill(["agent.judge", "agent.v1"]),
    ...Array(5).fill(["agent.judge", "agent.v2"]),
    ...Array(3).fill(["agent.worker", "agent.judge"]),
    ...Array(3).fill(["agent.other", "agent.judge"]),
  ];
  const analysis = analyzeCollusion(entries(specs));
  assert.deepEqual(analysis.flagged_clusters, []);
  assert.deepEqual(analysis.flagged_pairs, []);
});

// F-02 appendOutcome operator authorization parity.
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const priv = privateKey.export({ type: "pkcs8", format: "pem" });
const pub = publicKey.export({ type: "spki", format: "pem" });
const trusted = { "operator.test": pub };
const subject = { task_id: "t-1", worker: "agent.worker",
                  verifier: "agent.judge", outcome: "verified" };
check("unauthorized appendOutcome rejected, authorized accepted", () => {
  const ledger = Ledger.genesis(undefined,
    { operatorPublicKeys: trusted });
  assert.throws(() => ledger.appendOutcome({ ...subject, action: "check" }));
  assert.throws(() => Ledger.genesis().appendOutcome(
    { ...subject, action: "check" }));
  const auth = signOperatorAuthorization(priv, "operator.test",
    "ledger.append_outcome", subject);
  const entry = ledger.appendOutcome({ ...subject, action: "check",
    operatorAuthorization: auth });
  assert.equal(entry.outcome, "verified");
  assert.equal(entry.evidence.operator_authorization.operator,
               "operator.test");
  const expired = signOperatorAuthorization(priv, "operator.test",
    "ledger.append_outcome", subject,
    "2020-01-01T00:00:00Z", "2020-01-02T00:00:00Z");
  assert.throws(() => ledger.appendOutcome({ ...subject, task_id: "t-2",
    action: "check", operatorAuthorization: expired }));
});
check("VAP path needs no operator", () => {
  const passports = { "agent.judge": { agent_id: "agent.judge",
    status: "active", public_key: { algorithm: "ed25519", key: pub } } };
  const msg = signVerifyMessage({ protocol: "VAP", version: "1.0",
    message_id: "m1", type: "result.verify", from: "agent.judge",
    to: "agent.worker", verified: true,
    task: { id: "t-9", action: "check" } }, priv);
  const entry = Ledger.genesis()
    .appendFromVapVerify(msg, { passports });
  assert.equal(entry.outcome, "verified");
});

// F-04 bootstrap authorization parity.
check("bootstrap weights require operator authorization", () => {
  const e = entries(Array(5).fill(["agent.worker", "agent.owner"]));
  const weights = { "agent.owner": 1.0 };
  assert.throws(() => dynamicVerifierWeights(e, {}, NOW, weights));
  const auth = signBootstrapAuthorization(priv, "operator.test", weights,
    "2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z");
  const result = dynamicVerifierWeights(e, {}, NOW, weights,
    { bootstrapAuthorization: auth, trustedOperatorPublicKeys: trusted });
  assert.equal(result["agent.owner"], 1.0);
  assert.throws(() => dynamicVerifierWeights(e, {}, NOW,
    { "agent.owner": 0.5 },
    { bootstrapAuthorization: auth, trustedOperatorPublicKeys: trusted }));
});

console.log(`\n${passed} TypeScript parity checks passed`);
