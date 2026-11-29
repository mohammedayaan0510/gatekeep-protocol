# GateKeep Protocol (`v1.0`)

**Zero-Trust Machine-to-Machine (M2M) Cryptographic Identity & Least-Privilege Handshake Protocol for Autonomous AI Agents.**

Built with **Next.js App Router**, **TypeScript**, **JSON-LD (`AgentFacts`)**, and the **Web Crypto API (`Ed25519`)**.

---

## Overview

As autonomous AI agents discover services, delegate workflows, and invoke external APIs across organizational boundaries, static bearer tokens and shared API keys create severe security gaps:
- **No Cryptographic Proof of Identity:** Any process holding a leaked API key can impersonate an agent.
- **Over-Privileged Access:** Static tokens rarely bind identity to fine-grained, verifiable capability scopes.
- **Replay & Tamper Vulnerability:** Unsigned capability metadata can be altered in transit.

**GateKeep** solves this by establishing a stateless, self-sovereign Zero-Trust handshake built entirely on standard Web Crypto primitives (`Ed25519` / `OKP` JWKs) and canonical JSON-LD **`AgentFacts`** manifests.

---

## Architecture & 3-Phase Handshake

```text
+-------------------+                              +-------------------+
|  Autonomous Agent |                              |  GateKeep Verifier|
|   (did:web:...)   |                              |   (/api/verify)   |
+---------+---------+                              +---------+---------+
          |                                                  |
          |  1. GET /api/agent-facts                         |
          |     (or /.well-known/agent-facts.json)           |
          |  --------------------------------------------->  |
          |  <-- Self-signed JSON-LD AgentFacts + Ed25519 JWK|
          |                                                  |
          |  2. POST /api/challenge                          |
          |     { agentId, requestedScope }                  |
          |  --------------------------------------------->  |
          |  <-- { nonce (192-bit, 60s TTL), expiresAt }     |
          |                                                  |
          |  [Browser/Agent signs canonical payload          |
          |   { agentId, nonce, requestedScope } w/ Ed25519] |
          |                                                  |
          |  3. POST /api/verify                             |
          |     { manifest, nonce, signature }               |
          |  --------------------------------------------->  |
          |                                                  |
          |     [6-Gate Zero-Trust Audit Pipeline]           |
          |      1. JSON-LD Schema Validation                |
          |      2. Freshness & Clock-Skew Check (±30s)      |
          |      3. Manifest Ed25519 Integrity Proof         |
          |      4. Single-Use Nonce Consumption             |
          |      5. Challenge Signature Proof                |
          |      6. Least-Privilege Scope Policy Enforcement |
          |                                                  |
          |  <-- HTTP 200 ACCESS GRANTED (or 401/403 + Audit)|
          +                                                  +