#!/usr/bin/env node
const { generateKeyPairSync } = require("node:crypto");
const { sealRelease, verifyRelease } = require("./src/release-seal.cjs");

const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
const manifest = { artifact: "release.tgz", bytes: 4096, sha256: "4f".repeat(32) };
const envelope = sealRelease(manifest, { rsaPrivateKey: rsa.privateKey, rsaPublicKey: rsa.publicKey });
if (!verifyRelease(envelope, { rsaPrivateKey: rsa.privateKey, rsaPublicKey: rsa.publicKey })) throw new Error("release seal verification failed");
process.stdout.write(`${JSON.stringify(envelope)}\n`);
