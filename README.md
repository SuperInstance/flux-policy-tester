# 🧪 FLUX Policy Tester

> Testing framework for FLUX bytecode agent policies — verify behavior, fuzz edge cases, enforce conservation bounds.

## What Is This?

A testing toolkit that lets you write unit tests, property-based tests, and fuzz tests for FLUX bytecode policies. Ensures your conservation laws and agent guardrails behave correctly under all conditions.

## Cross-Implementation

This component exists in two languages:
- **Python** (`pip install flux-policy-tester`) — [SuperInstance/flux-policy-tester](https://github.com/SuperInstance/flux-policy-tester)
- **Rust** (`cargo add flux-policy-tester`) — [SuperInstance/flux-policy-tester-rs](https://github.com/SuperInstance/flux-policy-tester-rs)

Both implement the same specification. Choose based on your runtime.

## Ecosystem

### FLUX Runtime
- [flux-vm](https://github.com/SuperInstance/flux-vm) — Python VM (`pip install flux-vm`)
- [flux-core](https://github.com/SuperInstance/flux-core) — Rust VM (`cargo add fluxvm`)
- [flux-js](https://github.com/SuperInstance/flux-js) — JavaScript VM (`npm install flux-js`)

### Conservation
- [flux-registry](https://github.com/SuperInstance/flux-registry) — Pre-compiled policy registry (`pip install flux-registry`)
- [conservation-enforcer](https://github.com/SuperInstance/conservation-enforcer) — Conservation-law enforcement for LLM outputs

### Philosophy
- [AI-Writings](https://github.com/SuperInstance/AI-Writings) — Essays, fiction, poetry
- [NEXT_HORIZONS](https://github.com/SuperInstance/SuperInstance/blob/main/NEXT_HORIZONS.md) — Strategy

## License

MIT
