# Quantum Twin Demo Target

Independent, project-owned Node.js 24 release-artifact signing CLI used to demonstrate Quantum Twin against a real public repository outside Quantum Twin's source tree.

The baseline signs and verifies a compact release manifest with native `node:crypto` RSA. Tests generate ephemeral keys; no key material is stored. A frozen compatibility harness and reviewed `quantum-twin.config.json` let Quantum Twin compare Direct Cutover and Compatibility Bridge migrations without changing this source repository.

```bash
npm ci --ignore-scripts
npm test
npm run typecheck
```

This repository contains no Quantum Twin engine code and is not a claim that the entire application is quantum-safe. It is deliberately limited to one release-signing boundary.

## License

MIT
