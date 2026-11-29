import { NextResponse } from 'next/server';
import { importEd25519PublicKey } from '@/lib/crypto/keys';
import { verifyDetached } from '@/lib/crypto/verify';
import {
  AuditStep,
  checkManifestFreshness,
  consumeChallenge,
  evaluateScopePolicy,
} from '@/lib/protocol/handshake';
import { validateAgentFacts } from '@/lib/protocol/schema';

export async function POST(request: Request) {
  const audit: AuditStep[] = [];

  try {
    const body = await request.json();
    const { manifest: rawManifest, nonce, signature } = body ?? {};

    const schemaCheck = validateAgentFacts(rawManifest);
    if (!schemaCheck.valid) {
      audit.push({
        step: '1. Schema Validation',
        passed: false,
        detail: schemaCheck.errors.join('; '),
      });
      return NextResponse.json({ verified: false, audit }, { status: 400 });
    }
    const manifest = schemaCheck.manifest;
    audit.push({
      step: '1. Schema Validation',
      passed: true,
      detail: `Valid AgentFacts JSON-LD for ${manifest.id}`,
    });

    const freshness = checkManifestFreshness(manifest);
    if (!freshness.ok) {
      audit.push({
        step: '2. Manifest Freshness',
        passed: false,
        detail: freshness.reason,
      });
      return NextResponse.json({ verified: false, audit }, { status: 401 });
    }
    audit.push({
      step: '2. Manifest Freshness',
      passed: true,
      detail: `Active until ${manifest.expiresAt}`,
    });

    const publicKey = await importEd25519PublicKey(
      manifest.publicKey,
      manifest.operator.domain,
      manifest.id
    );
    const { proof, ...unsignedPayload } = manifest;
    const manifestSigValid = await verifyDetached(
      unsignedPayload,
      proof.signatureValue,
      publicKey
    );
    if (!manifestSigValid) {
      audit.push({
        step: '3. Manifest Signature (Ed25519)',
        passed: false,
        detail: 'Detached Ed25519 signature over canonical AgentFacts failed',
      });
      return NextResponse.json({ verified: false, audit }, { status: 401 });
    }
    audit.push({
      step: '3. Manifest Signature (Ed25519)',
      passed: true,
      detail: `Verified against key ${manifest.publicKey.kid}`,
    });

    if (typeof nonce !== 'string' || typeof signature !== 'string') {
      audit.push({
        step: '4. Nonce & Replay Protection',
        passed: false,
        detail: 'Missing nonce or challenge signature',
      });
      return NextResponse.json({ verified: false, audit }, { status: 400 });
    }

    const nonceCheck = consumeChallenge(nonce, manifest.id);
    if (!nonceCheck.ok) {
      audit.push({
        step: '4. Nonce & Replay Protection',
        passed: false,
        detail: nonceCheck.reason,
      });
      return NextResponse.json({ verified: false, audit }, { status: 401 });
    }
    audit.push({
      step: '4. Nonce & Replay Protection',
      passed: true,
      detail: `Single-use nonce consumed for scope "${nonceCheck.record.requestedScope}"`,
    });

    const challengePayload = {
      agentId: manifest.id,
      nonce,
      requestedScope: nonceCheck.record.requestedScope,
    };
    const challengeSigValid = await verifyDetached(
      challengePayload,
      signature,
      publicKey
    );
    if (!challengeSigValid) {
      audit.push({
        step: '5. Challenge Proof Verification',
        passed: false,
        detail: 'Agent signature over { agentId, nonce, requestedScope } is invalid',
      });
      return NextResponse.json({ verified: false, audit }, { status: 401 });
    }
    audit.push({
      step: '5. Challenge Proof Verification',
      passed: true,
      detail: 'Cryptographic proof of private key possession confirmed',
    });

    const policy = evaluateScopePolicy(
      manifest,
      nonceCheck.record.requestedScope
    );
    audit.push({
      step: '6. Scope & Capability Policy',
      passed: policy.allowed,
      detail: policy.reason,
    });

    if (!policy.allowed) {
      return NextResponse.json({ verified: false, audit }, { status: 403 });
    }

    return NextResponse.json(
      {
        verified: true,
        agentId: manifest.id,
        grantedScope: nonceCheck.record.requestedScope,
        audit,
      },
      { status: 200 }
    );
  } catch (err) {
    audit.push({
      step: 'Verification Error',
      passed: false,
      detail: err instanceof Error ? err.message : 'Unexpected verification failure',
    });
    return NextResponse.json({ verified: false, audit }, { status: 400 });
  }
}
