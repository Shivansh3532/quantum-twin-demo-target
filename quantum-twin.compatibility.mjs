import { generateKeyPairSync, verify } from "node:crypto";
import path from "node:path";
import { pathToFileURL } from "node:url";

const median = values => [...values].sort((a, b) => a - b)[Math.floor(values.length / 2)];

export async function evaluate(worktree, legacyCompatibilityRequired, context) {
  const moduleUrl = `${pathToFileURL(path.join(worktree, "src", "release-seal.cjs")).href}?evaluation=${performance.now()}`;
  const loaded = await import(moduleUrl), candidate = loaded.default ?? loaded;
  const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }), mlDsa = generateKeyPairSync("ml-dsa-65"), wrong = generateKeyPairSync("ml-dsa-65");
  const keys = { rsaPrivateKey: rsa.privateKey, rsaPublicKey: rsa.publicKey, mlDsaPrivateKey: mlDsa.privateKey, mlDsaPublicKey: mlDsa.publicKey };
  const manifest = { artifact: "service.tgz", bytes: 16384, sha256: "b2".repeat(32) }, timings = [];
  let envelope;
  for (let index = 0; index < 5; index++) { const before = performance.now(); envelope = candidate.sealRelease(manifest, keys, context); timings.push(performance.now() - before); }
  const current = candidate.verifyRelease(envelope, keys, context);
  const tampered = candidate.verifyRelease({ ...envelope, payload: `${envelope.payload}A` }, keys, context);
  const wrongContext = candidate.verifyRelease(envelope, keys, `${context}:wrong`);
  const wrongKey = candidate.verifyRelease(envelope, { ...keys, mlDsaPublicKey: wrong.publicKey }, context);
  const payload = Buffer.from(envelope.payload, "base64url"), legacySignature = envelope.legacySignature ?? (envelope.version === 1 ? envelope.signature : undefined);
  const legacyValid = Boolean(legacySignature && verify("RSA-SHA256", payload, rsa.publicKey, Buffer.from(legacySignature, "base64url")));
  return {
    gates: [
      { name: "ML-DSA release seal verifies", passed: current === true && envelope.version >= 2, detail: "current consumer requires the migrated ML-DSA envelope" },
      { name: "tamper rejection", passed: tampered === false, detail: "modified payload rejected" },
      { name: "context binding", passed: wrongContext === false, detail: "wrong ML-DSA context rejected" },
      { name: "wrong-key rejection", passed: wrongKey === false, detail: "unrelated ML-DSA key rejected" },
      { name: "legacy compatibility", passed: !legacyCompatibilityRequired || legacyValid, detail: legacyValid ? "frozen RSA consumer accepted legacy signature" : "no valid legacy RSA signature" }
    ],
    measurements: { rsaSignatures: legacyValid ? 1 : 0, envelopeBytes: Buffer.byteLength(JSON.stringify(envelope)), signMedianMs: median(timings), signP95Ms: Math.max(...timings), verifyMedianMs: 0, verifyP95Ms: 0 }
  };
}
