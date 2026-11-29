import {
  exportEd25519KeypairToJWK,
  generateEd25519Key,
  importEd25519PrivateKey,
} from '@/lib/crypto/keys';
import { signDetached } from '@/lib/crypto/sign';
import {
  AgentFactsPayload,
  AgentScope,
  SignedAgentFacts,
} from '@/lib/protocol/schema';

export interface GateKeepAuditStep {
  step: string;
  passed: boolean;
  detail: string;
}

export interface GateKeepVerificationResult {
  verified: boolean;
  httpStatus: number;
  agentId?: string;
  grantedScope?: AgentScope;
  audit: GateKeepAuditStep[];
  error?: string;
}

export interface GateKeepIdentityOptions {
  name: string;
  domain: string;
  slug: string;
  allowedScopes: AgentScope[];
  ttlHours?: number;
}

/**
 * GateKeepClient
 *
 * Universal Web Crypto SDK for autonomous AI agents to:
 * 1. Mint self-signed JSON-LD AgentFacts identities (Ed25519).
 * 2. Discover remote verifier/agent AgentFacts manifests.
 * 3. Request bound nonces and authenticate via detached Ed25519 proofs.
 */
export class GateKeepClient {
  private baseUrl: string;
  private manifest: SignedAgentFacts | null = null;
  private privateKey: CryptoKey | null = null;
  private fetchImpl: typeof fetch;

  constructor(
    baseUrl: string,
    options?: {
      manifest?: SignedAgentFacts;
      privateKey?: CryptoKey;
      fetchImpl?: typeof fetch;
    }
  ) {
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    this.manifest = options?.manifest ?? null;
    this.privateKey = options?.privateKey ?? null;
    this.fetchImpl = options?.fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  /**
   * Mints a fresh Ed25519 keypair and self-signed AgentFacts manifest in memory.
   */
  static async createSelfSignedAgent(
    baseUrl: string,
    options: GateKeepIdentityOptions
  ): Promise<{
    client: GateKeepClient;
    manifest: SignedAgentFacts;
    privateJwk: JsonWebKey;
  }> {
    const cleanDomain = options.domain.trim().replace(/^https?:\/\//, '');
    const cleanSlug = options.slug
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9-]/g, '-');
    const agentId = `did:web:${cleanDomain}:agents:${cleanSlug}`;
    const kid = `${agentId}#key-1`;

    const keypair = await generateEd25519Key();
    const { publicKey, privateKey } = await exportEd25519KeypairToJWK(
      keypair,
      `https://${cleanDomain}`,
      agentId
    );

    const now = new Date();
    const ttlMs = (options.ttlHours ?? 24) * 60 * 60 * 1000;
    const expires = new Date(now.getTime() + ttlMs);

    const payload: AgentFactsPayload = {
      '@context': [
        'https://www.w3.org/ns/did/v1',
        'https://gatekeep.dev/ns/agent-facts/v1',
      ],
      '@type': 'AgentFacts',
      id: agentId,
      name: options.name,
      version: '1.0.0',
      operator: {
        name: `${cleanDomain} Operator`,
        domain: cleanDomain,
        contact: `security@${cleanDomain}`,
      },
      publicKey: {
        kty: 'OKP',
        crv: 'Ed25519',
        x: publicKey.x as string,
        alg: 'EdDSA',
        kid,
      },
      capabilities: options.allowedScopes.map((scope) => ({
        id: `cap-${scope.replace(':', '-')}`,
        description: `Authorized capability binding for ${scope}`,
        scopes: [scope],
      })),
      allowedScopes: options.allowedScopes,
      issuedAt: now.toISOString(),
      expiresAt: expires.toISOString(),
    };

    const signatureValue = await signDetached(payload, keypair.privateKey);
    const manifest: SignedAgentFacts = {
      ...payload,
      proof: {
        type: 'Ed25519Signature2020',
        verificationMethod: kid,
        created: now.toISOString(),
        signatureValue,
      },
    };

    const client = new GateKeepClient(baseUrl, {
      manifest,
      privateKey: keypair.privateKey,
    });

    return { client, manifest, privateJwk: privateKey };
  }

  /**
   * Loads an existing AgentFacts manifest and JWK private key into the client.
   */
  async loadIdentity(
    manifest: SignedAgentFacts,
    privateJwk: JsonWebKey
  ): Promise<void> {
    this.manifest = manifest;
    this.privateKey = await importEd25519PrivateKey(
      privateJwk,
      manifest.operator.domain,
      manifest.id
    );
  }

  /**
   * Fetches a remote agent's public AgentFacts manifest via standard discovery endpoints.
   */
  async discover(targetBaseUrl?: string): Promise<SignedAgentFacts> {
    const origin = (targetBaseUrl ?? this.baseUrl).replace(/\/+$/, '');
    let res = await this.fetchImpl(`${origin}/.well-known/agent-facts.json`, {
      cache: 'no-store',
    });

    if (res.status === 404) {
      res = await this.fetchImpl(`${origin}/api/agent-facts`, {
        cache: 'no-store',
      });
    }

    if (!res.ok) {
      throw new Error(`GateKeep discovery failed with HTTP ${res.status}`);
    }

    return (await res.json()) as SignedAgentFacts;
  }

  /**
   * Executes the full 3-phase Zero-Trust Handshake for a requested capability scope:
   * 1. Requests a single-use bound nonce from POST /api/challenge
   * 2. Signs { agentId, nonce, requestedScope } canonically with Ed25519
   * 3. Submits { manifest, nonce, signature } to POST /api/verify
   */
  async authenticate(
    requestedScope: AgentScope
  ): Promise<GateKeepVerificationResult> {
    if (!this.manifest || !this.privateKey) {
      throw new Error(
        'Agent identity not loaded. Call createSelfSignedAgent() or loadIdentity() first.'
      );
    }

    // Phase 1: Request bound challenge nonce
    const challengeRes = await this.fetchImpl(`${this.baseUrl}/api/challenge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        agentId: this.manifest.id,
        requestedScope,
      }),
    });

    const challengeData = await challengeRes.json();
    if (!challengeRes.ok || !challengeData.challenge?.nonce) {
      return {
        verified: false,
        httpStatus: challengeRes.status,
        audit: [],
        error: challengeData.error ?? 'Failed to obtain challenge nonce',
      };
    }

    const nonce: string = challengeData.challenge.nonce;

    // Phase 2: Sign canonical challenge proof
    const signature = await signDetached(
      {
        agentId: this.manifest.id,
        nonce,
        requestedScope,
      },
      this.privateKey
    );

    // Phase 3: Submit verification bundle
    const verifyRes = await this.fetchImpl(`${this.baseUrl}/api/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        manifest: this.manifest,
        nonce,
        signature,
      }),
    });

    const verifyData = await verifyRes.json();
    return {
      verified: Boolean(verifyData.verified),
      httpStatus: verifyRes.status,
      agentId: verifyData.agentId,
      grantedScope: verifyData.grantedScope,
      audit: verifyData.audit ?? [],
      error: verifyData.error,
    };
  }
}