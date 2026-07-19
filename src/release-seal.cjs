const { sign, verify } = require("node:crypto");

const canonical = manifest => Buffer.from(JSON.stringify({ artifact: manifest.artifact, bytes: manifest.bytes, sha256: manifest.sha256 }));

function sealRelease(manifest, keys) {
  const payload = canonical(manifest);
  return {
    version: 1,
    payload: payload.toString("base64url"),
    signature: sign("RSA-SHA256", payload, keys.rsaPrivateKey).toString("base64url")
  };
}

function verifyRelease(envelope, keys) {
  const payload = Buffer.from(envelope.payload, "base64url");
  return verify("RSA-SHA256", payload, keys.rsaPublicKey, Buffer.from(envelope.signature, "base64url"));
}

module.exports = { sealRelease, verifyRelease };
