/**
 * JSON-LD AgentFacts manifest types and runtime validators
 */

export type AgentScope =
  | 'read:public'
  | 'read:metrics'
  | 'invoke:inference'
  | 'write:ledger'
  | 'admin:keys';

export interface AgentCapability {
  id: string;
  description: string;
  scopes: AgentScope[];
  endpoint?: string;
}

export interface AgentPublicKeyJWK {
  kty: 'OKP';
  crv: 'Ed25519';
  x: string;
  alg?: 'EdDSA';
  kid: string;
}

export interface AgentFactsPayload {
  '@context': string[];
  '@type': 'AgentFacts';
  id: string;
  name: string;
  version: string;
  operator: {
    name: string;
    domain: string;
    contact?: string;
  };
  publicKey: AgentPublicKeyJWK;
  capabilities: AgentCapability[];
  allowedScopes: AgentScope[];
  issuedAt: string;
  expiresAt: string;
}

export interface SignedAgentFacts extends AgentFactsPayload {
  proof: {
    type: 'Ed25519Signature2020';
    verificationMethod: string;
    created: string;
    signatureValue: string;
  };
}

const VALID_SCOPES: ReadonlySet<string> = new Set<AgentScope>([
  'read:public',
  'read:metrics',
  'invoke:inference',
  'write:ledger',
  'admin:keys',
]);

export function isValidScope(scope: unknown): scope is AgentScope {
  return typeof scope === 'string' && VALID_SCOPES.has(scope);
}

export function validateAgentFacts(
  input: unknown
): { valid: true; manifest: SignedAgentFacts } | { valid: false; errors: string[] } {
  const errors: string[] = [];

  if (!input || typeof input !== 'object') {
    return { valid: false, errors: ['Manifest must be a JSON object'] };
  }

  const doc = input as Record<string, unknown>;

  if (!Array.isArray(doc['@context']) || doc['@context'].length === 0) {
    errors.push('Missing or invalid @context array');
  }
  if (doc['@type'] !== 'AgentFacts') {
    errors.push('@type must equal "AgentFacts"');
  }
  if (typeof doc.id !== 'string' || !doc.id.startsWith('did:') && !doc.id.startsWith('https://')) {
    errors.push('id must be a valid DID or HTTPS URI');
  }
  if (typeof doc.name !== 'string' || doc.name.trim().length === 0) {
    errors.push('Missing agent name');
  }
  if (typeof doc.version !== 'string' || doc.version.trim().length === 0) {
    errors.push('Missing manifest version');
  }

  const pk = doc.publicKey as Record<string, unknown> | undefined;
  if (!pk || pk.kty !== 'OKP' || pk.crv !== 'Ed25519' || typeof pk.x !== 'string' || typeof pk.kid !== 'string') {
    errors.push('publicKey must be an OKP Ed25519 JWK with x and kid');
  }

  if (!Array.isArray(doc.allowedScopes) || doc.allowedScopes.length === 0 || !doc.allowedScopes.every(isValidScope)) {
    errors.push('allowedScopes must contain at least one valid AgentScope');
  }

  if (!Array.isArray(doc.capabilities)) {
    errors.push('capabilities must be an array');
  }

  if (typeof doc.issuedAt !== 'string' || Number.isNaN(Date.parse(doc.issuedAt))) {
    errors.push('issuedAt must be a valid ISO-8601 timestamp');
  }
  if (typeof doc.expiresAt !== 'string' || Number.isNaN(Date.parse(doc.expiresAt))) {
    errors.push('expiresAt must be a valid ISO-8601 timestamp');
  }

  const proof = doc.proof as Record<string, unknown> | undefined;
  if (
    !proof ||
    proof.type !== 'Ed25519Signature2020' ||
    typeof proof.verificationMethod !== 'string' ||
    typeof proof.created !== 'string' ||
    typeof proof.signatureValue !== 'string' ||
    proof.signatureValue.length === 0
  ) {
    errors.push('Missing or malformed Ed25519Signature2020 proof block');
  }

  if (errors.length > 0) {
    return { valid: false, errors };
  }

  return { valid: true, manifest: doc as unknown as SignedAgentFacts };
}