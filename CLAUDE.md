# GateKeep Protocol — Project Instructions

Open-source, zero-trust identity and capability discovery protocol for AI agents (aligned with the `AgentFacts` standard), built with Next.js (App Router) and the Web Crypto API.

## Scope & Token Guardrails
- Only read, search, and edit files inside `src/` and root config files (`package.json`, `tsconfig.json`).
- Never inspect `node_modules/`, `.next/`, `dist/`, `.git/`, or lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`).
- Keep changes minimal and modular; never rewrite working files unless required.

## Directory Map
- `src/lib/crypto/` — Web Crypto API (`crypto.subtle`) Ed25519 key generation, JWK export, canonical JSON serialization, and detached signature sign/verify (`keys.ts`, `sign.ts`, `verify.ts`). Zero external crypto packages.
- `src/lib/protocol/` — `AgentFacts` manifest schemas, capability scope definitions, and zero-trust challenge-response policy evaluation (`schema.ts`, `handshake.ts`).
- `src/app/.well-known/agent-facts.json/route.ts` — Standard discovery endpoint returning the signed `AgentFacts` manifest.
- `src/app/api/challenge/route.ts` — Issues short-lived cryptographic nonces (`crypto.getRandomValues`).
- `src/app/api/verify/route.ts` — Verifies Ed25519 challenge signatures, expiration timestamps, and requested capability scopes.
- `src/app/page.tsx` — Interactive Zero-Trust Handshake Sandbox UI (Tailwind CSS).

## Technical Rules
- **Runtime Compatibility:** Use standard Web Crypto (`globalThis.crypto.subtle`) and `TextEncoder`/`TextDecoder` so all crypto modules run identically in Node.js Route Handlers and browser Client Components.
- **Canonical Signing:** Always sort object keys deterministically before UTF-8 encoding and signing/verifying payloads; encode binary signatures and keys as Base64URL.
- **TypeScript:** Strict mode (`no any`). Validate all incoming API payloads before verification.
- **Verification:** Run `npx tsc --noEmit` after structural edits to catch type errors early.