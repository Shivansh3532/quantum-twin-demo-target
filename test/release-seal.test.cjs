const { test } = require("node:test");
const assert = require("node:assert/strict");
const { generateKeyPairSync } = require("node:crypto");
const { sealRelease, verifyRelease } = require("../src/release-seal.cjs");

const keys = () => {
  const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const mlDsa = generateKeyPairSync("ml-dsa-65");
  return { rsaPrivateKey: rsa.privateKey, rsaPublicKey: rsa.publicKey, mlDsaPrivateKey: mlDsa.privateKey, mlDsaPublicKey: mlDsa.publicKey };
};

test("release seal round-trips and rejects tampering", () => {
  const keySet = keys(), manifest = { artifact: "service.tgz", bytes: 8192, sha256: "a1".repeat(32) };
  const envelope = sealRelease(manifest, keySet, "quantum-twin:release-seal:v1");
  assert.equal(verifyRelease(envelope, keySet, "quantum-twin:release-seal:v1"), true);
  assert.equal(verifyRelease({ ...envelope, payload: `${envelope.payload}A` }, keySet, "quantum-twin:release-seal:v1"), false);
});
