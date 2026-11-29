/**
 * GateKeep Zero-Trust Handshake Engine
 * Handles single-use TTL nonces, clock-skew checks, and scope policy evaluation
 */

import { AgentScope, isValidScope, SignedAgentFacts } from './schema';

export interface ChallengeRecord {
  nonce: string;
  agentId: string;
  requestedScope: AgentScope;
  issuedAt: number;
  expiresAt: number;
  used: boolean;
}

export interface AuditStep {
  step: string;
  passed: boolean;
  detail: string;
}

const NONCE_TTL_MS = 60_000; // 60 seconds
const MAX_CLOCK_SKEW_MS = 30_000; // 30 seconds

// Persist across Next.js hot reloads in development
const globalStore = globalThis as unknown as {
  __gatekeepNonceStore?: Map<string, ChallengeRecord>;
};

const nonceStore: Map<string, ChallengeRecord> =
  globalStore.__gatekeepNonceStore ?? new Map<string, ChallengeRecord>();
globalStore.__gatekeepNonceStore = nonceStore;

function sweepExpiredNonces(now: number): void {
  for (const [nonce, record] of nonceStore.entries()) {
    if (now > record.expiresAt + MAX_CLOCK_SKEW_MS) {
      nonceStore.delete(nonce);
    }
  }
}

export function issueChallenge(
  agentId: string,
  requestedScope: string
): { ok: true; challenge: Omit<ChallengeRecord, 'used'> } | { ok: false; error: string } {
  if (!agentId || typeof agentId !== 'string') {
    return { ok: false, error: 'agentId is required' };
  }
  if (!isValidScope(requestedScope)) {
    return { ok: false, error: `Unsupported scope: ${String(requestedScope)}` };
  }

  const now = Date.now();
  sweepExpiredNonces(now);

  const bytes = new Uint8Array(24);
  globalThis.crypto.getRandomValues(bytes);
  const nonce = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');

  const record: ChallengeRecord = {
    nonce,
    agentId,
    requestedScope,
    issuedAt: now,
    expiresAt: now + NONCE_TTL_MS,
    used: false,
  };

  nonceStore.set(nonce, record);

  return {
    ok: true,
    challenge: {
      nonce: record.nonce,
      agentId: record.agentId,
      requestedScope: record.requestedScope,
      issuedAt: record.issuedAt,
      expiresAt: record.expiresAt,
    },
  };
}

export function consumeChallenge(
  nonce: string,
  agentId: string,
  now: number = Date.now()
): { ok: true; record: ChallengeRecord } | { ok: false; reason: string } {
  const record = nonceStore.get(nonce);
  if (!record) {
    return { ok: false, reason: 'Unknown or already evicted nonce' };
  }
  if (record.used) {
    return { ok: false, reason: 'Replay detected: nonce already consumed' };
  }
  if (record.agentId !== agentId) {
    return { ok: false, reason: 'Nonce was issued to a different agentId' };
  }
  if (now > record.expiresAt + MAX_CLOCK_SKEW_MS) {
    nonceStore.delete(nonce);
    return { ok: false, reason: 'Challenge nonce expired' };
  }

  record.used = true;
  return { ok: true, record };
}

export function checkManifestFreshness(
  manifest: SignedAgentFacts,
  now: number = Date.now()
): { ok: true } | { ok: false; reason: string } {
  const issuedMs = Date.parse(manifest.issuedAt);
  const expiresMs = Date.parse(manifest.expiresAt);

  if (issuedMs - MAX_CLOCK_SKEW_MS > now) {
    return { ok: false, reason: 'Manifest issuedAt is in the future beyond clock skew tolerance' };
  }
  if (now > expiresMs + MAX_CLOCK_SKEW_MS) {
    return { ok: false, reason: 'AgentFacts manifest has expired' };
  }
  return { ok: true };
}

export function evaluateScopePolicy(
  manifest: SignedAgentFacts,
  requestedScope: AgentScope
): { allowed: boolean; reason: string } {
  if (!manifest.allowedScopes.includes(requestedScope)) {
    return {
      allowed: false,
      reason: `Scope "${requestedScope}" is not declared in manifest allowedScopes`,
    };
  }

  const matchingCap = manifest.capabilities.find((cap) =>
    cap.scopes.includes(requestedScope)
  );
  if (!matchingCap) {
    return {
      allowed: false,
      reason: `No declared capability binds scope "${requestedScope}"`,
    };
  }

  return {
    allowed: true,
    reason: `Authorized via capability "${matchingCap.id}"`,
  };
}