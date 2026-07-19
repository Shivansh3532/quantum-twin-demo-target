const path = require("node:path");
const { generateKeyPairSync, verify } = require("node:crypto");

const context = "quantum-twin:release-seal:v1";
const median = values => [...values].sort((a, b) => a - b)[Math.floor(values.length / 2)];

async function evaluate(worktree, config) {
  const modulePath = path.join(worktree, "src", "release-seal.cjs");
  delete require.cache[require.resolve(modulePath)];
  const candidate = require(modulePath);
  const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }), mlDsa = generateKeyPairSync("ml-dsa-65"), wrong = generateKeyPairSync("ml-dsa-65");
  const keys = { rsaPrivateKey: rsa.privateKey, rsaPublicKey: rsa.publicKey, mlDsaPrivateKey: mlDsa.privateKey, mlDsaPublicKey: mlDsa.publicKey };
  const manifest = { artifact: "service.tgz", bytes: 16384, sha256: "b2".repeat(32) }, started = [];
  let envelope;
  for (let index = 0; index < 5; index++) { const before = performance.now(); envelope = candidate.sealRelease(manifest, keys, context); started.push(performance.now() - before); }
  const current = candidate.verifyRelease(envelope, keys, context);
  const tampered = candidate.verifyRelease({ ...envelope, payload: `${envelope.payload}A` }, keys, context);
  const wrongContext = candidate.verifyRelease(envelope, keys, `${context}:wrong`);
  const wrongKey = candidate.verifyRelease(envelope, { ...keys, mlDsaPublicKey: wrong.publicKey }, context);
  const payload = Buffer.from(envelope.payload, "base64url"), legacySignature = envelope.legacySignature ?? (envelope.version === 1 ? envelope.signature : undefined);
  const legacyValid = Boolean(legacySignature && verify("RSA-SHA256", payload, rsa.publicKey, Buffer.from(legacySignature, "base64url")));
  const rsaSignatures = legacyValid ? 1 : 0;
  return {
    gates: [
      { name: "ML-DSA release seal verifies", passed: current === true && envelope.version >= 2, detail: "current consumer requires the migrated ML-DSA envelope" },
      { name: "tamper rejection", passed: tampered === false, detail: "modified payload rejected" },
      { name: "context binding", passed: wrongContext === false, detail: "wrong ML-DSA context rejected" },
      { name: "wrong-key rejection", passed: wrongKey === false, detail: "unrelated ML-DSA key rejected" },
      { name: "legacy compatibility", passed: !config.legacyCompatibilityRequired || legacyValid, detail: legacyValid ? "frozen RSA consumer accepted legacy signature" : "no valid legacy RSA signature" }
    ],
    measurements: { rsaSignatures, envelopeBytes: Buffer.byteLength(JSON.stringify(envelope)), signMedianMs: median(started), signP95Ms: Math.max(...started), verifyMedianMs: 0, verifyP95Ms: 0 }
  };
}

module.exports = { evaluate };
