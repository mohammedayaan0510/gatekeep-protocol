import { NextResponse } from 'next/server';
import {
  exportEd25519KeypairToJWK,
  generateEd25519Key,
} from '@/lib/crypto/keys';
import { signDetached } from '@/lib/crypto/sign';
import { AgentFactsPayload, SignedAgentFacts } from '@/lib/protocol/schema';

interface CachedDemoIdentity {
  manifest: SignedAgentFacts;
  privateJwk: JsonWebKey;
}

const globalIdentity = globalThis as unknown as {
  __gatekeepDemoIdentity?: CachedDemoIdentity;
};

async function getDemoAgentIdentity(): Promise<CachedDemoIdentity> {
  if (globalIdentity.__gatekeepDemoIdentity) {
    return globalIdentity.__gatekeepDemoIdentity;
  }

  const agentId = 'did:web:gatekeep.local:agents:sentinel-01';
  const kid = `${agentId}#key-1`;
  const keypair = await generateEd25519Key();
  const { publicKey, privateKey } = await exportEd25519KeypairToJWK(
    keypair,
    'https://gatekeep.local',
    agentId
  );

  const now = new Date();
  const expires = new Date(now.getTime() + 24 * 60 * 60 * 1000); // 24h

  const payload: AgentFactsPayload = {
    '@context': [
      'https://www.w3.org/ns/did/v1',
      'https://gatekeep.dev/ns/agent-facts/v1',
    ],
    '@type': 'AgentFacts',
    id: agentId,
    name: 'Sentinel Autonomous Research Agent',
    version: '1.0.0',
    operator: {
      name: 'GateKeep Protocol Reference Node',
      domain: 'gatekeep.local',
      contact: 'security@gatekeep.local',
    },
    publicKey: {
      kty: 'OKP',
      crv: 'Ed25519',
      x: publicKey.x as string,
      alg: 'EdDSA',
      kid,
    },
    capabilities: [
      {
        id: 'cap-public-discovery',
        description: 'Read public metadata and agent discovery manifests',
        scopes: ['read:public'],
      },
      {
        id: 'cap-telemetry-read',
        description: 'Query signed operational telemetry and health metrics',
        scopes: ['read:metrics'],
        endpoint: '/api/telemetry',
      },
      {
        id: 'cap-model-inference',
        description: 'Execute sandboxed inference tasks',
        scopes: ['invoke:inference'],
        endpoint: '/api/inference',
      },
    ],
    allowedScopes: ['read:public', 'read:metrics', 'invoke:inference'],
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

  globalIdentity.__gatekeepDemoIdentity = {
    manifest,
    privateJwk: privateKey,
  };

  return globalIdentity.__gatekeepDemoIdentity;
}

export async function GET(request: Request) {
  const { manifest, privateJwk } = await getDemoAgentIdentity();
  const url = new URL(request.url);
  const includeSandboxKey = url.searchParams.get('sandbox') === '1';

  return NextResponse.json(
    includeSandboxKey ? { manifest, sandboxPrivateJwk: privateJwk } : manifest,
    {
      status: 200,
      headers: {
        'Cache-Control': 'no-store',
        'X-GateKeep-Protocol': '1.0',
      },
    }
  );
}