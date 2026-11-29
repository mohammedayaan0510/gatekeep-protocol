'use client';

import React, { useCallback, useEffect, useState } from 'react';
import {
  generateEd25519Key,
  importEd25519PrivateKey,
} from '@/lib/crypto/keys';
import { signDetached } from '@/lib/crypto/sign';
import { AgentScope, SignedAgentFacts } from '@/lib/protocol/schema';

interface AuditStep {
  step: string;
  passed: boolean;
  detail: string;
}

interface VerifyResponse {
  verified: boolean;
  agentId?: string;
  grantedScope?: AgentScope;
  audit?: AuditStep[];
  error?: string;
}

type AttackMode =
  | 'valid'
  | 'tamper-manifest'
  | 'replay-nonce'
  | 'forged-signature'
  | 'privilege-escalation';

const SCOPES: { value: AgentScope; label: string; allowedByDemo: boolean }[] = [
  { value: 'read:public', label: 'read:public (Allowed)', allowedByDemo: true },
  { value: 'read:metrics', label: 'read:metrics (Allowed)', allowedByDemo: true },
  {
    value: 'invoke:inference',
    label: 'invoke:inference (Allowed)',
    allowedByDemo: true,
  },
  {
    value: 'write:ledger',
    label: 'write:ledger (Unauthorized)',
    allowedByDemo: false,
  },
  {
    value: 'admin:keys',
    label: 'admin:keys (Unauthorized)',
    allowedByDemo: false,
  },
];

export default function GateKeepPlayground() {
  const [manifest, setManifest] = useState<SignedAgentFacts | null>(null);
  const [sandboxPrivateJwk, setSandboxPrivateJwk] = useState<JsonWebKey | null>(
    null
  );
  const [discoveryEndpointUsed, setDiscoveryEndpointUsed] = useState<string>(
    '/.well-known/agent-facts.json'
  );
  const [selectedScope, setSelectedScope] =
    useState<AgentScope>('invoke:inference');
  const [activeMode, setActiveMode] = useState<AttackMode>('valid');
  const [loading, setLoading] = useState<boolean>(false);
  const [httpStatus, setHttpStatus] = useState<number | null>(null);
  const [result, setResult] = useState<VerifyResponse | null>(null);
  const [lastValidBundle, setLastValidBundle] = useState<{
    manifest: SignedAgentFacts;
    nonce: string;
    signature: string;
  } | null>(null);
  const [discoveryError, setDiscoveryError] = useState<string | null>(null);

  const loadDiscoveryManifest = useCallback(async () => {
    setDiscoveryError(null);
    try {
      let usedEndpoint = '/.well-known/agent-facts.json';
      let res = await fetch('/.well-known/agent-facts.json?sandbox=1', {
        cache: 'no-store',
      });

      if (res.status === 404) {
        usedEndpoint = '/api/agent-facts';
        res = await fetch('/api/agent-facts?sandbox=1', {
          cache: 'no-store',
        });
      }

      if (!res.ok) {
        throw new Error(`Discovery failed with HTTP ${res.status}`);
      }

      const data = await res.json();
      setDiscoveryEndpointUsed(usedEndpoint);
      setManifest(data.manifest);
      setSandboxPrivateJwk(data.sandboxPrivateJwk);
    } catch (err) {
      setDiscoveryError(
        err instanceof Error ? err.message : 'Failed to load AgentFacts manifest'
      );
    }
  }, []);

  useEffect(() => {
    loadDiscoveryManifest();
  }, [loadDiscoveryManifest]);

  const runHandshake = async (mode: AttackMode) => {
    if (!manifest || !sandboxPrivateJwk) return;

    setLoading(true);
    setActiveMode(mode);
    setResult(null);
    setHttpStatus(null);

    try {
      // Attack 2: Replay exact previous valid bundle without requesting a fresh nonce
      if (mode === 'replay-nonce') {
        if (!lastValidBundle) {
          setHttpStatus(400);
          setResult({
            verified: false,
            audit: [
              {
                step: 'Pre-flight Check',
                passed: false,
                detail:
                  'Run a Valid Handshake first to capture a single-use nonce bundle to replay.',
              },
            ],
          });
          setLoading(false);
          return;
        }

        const replayRes = await fetch('/api/verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(lastValidBundle),
        });
        setHttpStatus(replayRes.status);
        setResult(await replayRes.json());
        setLoading(false);
        return;
      }

      // Determine scope for challenge
      const targetScope: AgentScope =
        mode === 'privilege-escalation' ? 'admin:keys' : selectedScope;

      // Step A: Request challenge nonce from /api/challenge
      const challengeRes = await fetch('/api/challenge', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          agentId: manifest.id,
          requestedScope: targetScope,
        }),
      });

      const challengeData = await challengeRes.json();
      if (!challengeRes.ok || !challengeData.challenge) {
        setHttpStatus(challengeRes.status);
        setResult({
          verified: false,
          audit: [
            {
              step: 'Challenge Issuance',
              passed: false,
              detail: challengeData.error ?? 'Failed to obtain challenge nonce',
            },
          ],
        });
        setLoading(false);
        return;
      }

      const nonce: string = challengeData.challenge.nonce;

      // Step B: Sign canonical challenge payload in browser using Web Crypto Ed25519
      const challengePayload = {
        agentId: manifest.id,
        nonce,
        requestedScope: targetScope,
      };

      let signingKey: CryptoKey;
      if (mode === 'forged-signature') {
        // Attack 3: Sign with an attacker-generated rogue Ed25519 keypair
        const rogueKeypair = await generateEd25519Key();
        signingKey = rogueKeypair.privateKey;
      } else {
        signingKey = await importEd25519PrivateKey(
          sandboxPrivateJwk,
          manifest.operator.domain,
          manifest.id
        );
      }

      const signature = await signDetached(challengePayload, signingKey);

      // Attack 1: Mutate manifest allowedScopes after signing
      const outgoingManifest: SignedAgentFacts =
        mode === 'tamper-manifest'
          ? {
              ...manifest,
              allowedScopes: [...manifest.allowedScopes, 'admin:keys'],
            }
          : manifest;

      // Step C: Submit verification bundle to /api/verify
      const verifyRes = await fetch('/api/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          manifest: outgoingManifest,
          nonce,
          signature,
        }),
      });

      const verifyData: VerifyResponse = await verifyRes.json();
      setHttpStatus(verifyRes.status);
      setResult(verifyData);

      if (verifyData.verified && mode === 'valid') {
        setLastValidBundle({
          manifest: outgoingManifest,
          nonce,
          signature,
        });
      }
    } catch (err) {
      setHttpStatus(500);
      setResult({
        verified: false,
        audit: [
          {
            step: 'Network / Crypto Error',
            passed: false,
            detail:
              err instanceof Error ? err.message : 'Unexpected client error',
          },
        ],
      });
    } finally {
      setLoading(false);
    }
  };

  return (
    <main className="min-h-screen bg-slate-950 text-slate-100 px-6 py-10">
      <div className="max-w-6xl mx-auto space-y-8">
        {/* Header */}
        <header className="flex flex-col md:flex-row md:items-center md:justify-between gap-4 border-b border-slate-800 pb-6">
          <div>
            <div className="flex items-center gap-3">
              <span className="px-2.5 py-0.5 text-xs font-mono font-semibold uppercase tracking-wider rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/30">
                GateKeep Protocol v1.0
              </span>
              <span className="text-xs font-mono text-slate-400">
                Ed25519 • JSON-LD AgentFacts • Zero-Trust Handshake
              </span>
            </div>
            <h1 className="text-2xl md:text-3xl font-bold tracking-tight mt-2">
              Zero-Trust Agent Identity &amp; Handshake Simulator
            </h1>
            <p className="text-sm text-slate-400 mt-1">
              Cryptographically verify autonomous AI agent capabilities via{' '}
              <code className="text-slate-200">{discoveryEndpointUsed}</code>{' '}
              and challenge-response Ed25519 proofs.
            </p>
          </div>
          <button
            onClick={loadDiscoveryManifest}
            className="self-start md:self-auto px-3.5 py-2 text-xs font-medium rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 transition cursor-pointer"
          >
            Reload Manifest
          </button>
        </header>

        {discoveryError && (
          <div className="p-4 rounded-lg bg-rose-950/60 border border-rose-500/40 text-rose-200 text-sm">
            {discoveryError}
          </div>
        )}

        {/* Main Grid */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          {/* Left Column: Discovery Manifest & Controls */}
          <section className="lg:col-span-5 space-y-6">
            {/* Control Panel */}
            <div className="p-5 rounded-xl bg-slate-900/80 border border-slate-800 space-y-4">
              <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-300">
                1. Handshake &amp; Attack Controls
              </h2>

              <div>
                <label className="block text-xs font-medium text-slate-400 mb-1.5">
                  Requested Capability Scope
                </label>
                <select
                  value={selectedScope}
                  onChange={(e) => setSelectedScope(e.target.value as AgentScope)}
                  className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-sm text-slate-100 focus:outline-none focus:border-emerald-500"
                >
                  {SCOPES.map((s) => (
                    <option key={s.value} value={s.value}>
                      {s.label}
                    </option>
                  ))}
                </select>
              </div>

              <button
                disabled={loading || !manifest}
                onClick={() => runHandshake('valid')}
                className="w-full py-2.5 px-4 rounded-lg font-medium text-sm bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white transition cursor-pointer"
              >
                {loading && activeMode === 'valid'
                  ? 'Executing Handshake...'
                  : 'Run Valid Ed25519 Handshake'}
              </button>

              <div className="pt-2 border-t border-slate-800 space-y-2">
                <p className="text-xs font-medium text-slate-400">
                  Adversarial Attack Simulations
                </p>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  <button
                    disabled={loading || !manifest}
                    onClick={() => runHandshake('tamper-manifest')}
                    className="py-2 px-3 rounded-lg text-xs font-medium bg-rose-950/50 hover:bg-rose-900/60 border border-rose-500/30 text-rose-200 transition text-left cursor-pointer"
                  >
                    1. Tamper Manifest JSON
                  </button>
                  <button
                    disabled={loading || !manifest}
                    onClick={() => runHandshake('replay-nonce')}
                    className="py-2 px-3 rounded-lg text-xs font-medium bg-amber-950/50 hover:bg-amber-900/60 border border-amber-500/30 text-amber-200 transition text-left cursor-pointer"
                  >
                    2. Replay Used Nonce
                  </button>
                  <button
                    disabled={loading || !manifest}
                    onClick={() => runHandshake('forged-signature')}
                    className="py-2 px-3 rounded-lg text-xs font-medium bg-rose-950/50 hover:bg-rose-900/60 border border-rose-500/30 text-rose-200 transition text-left cursor-pointer"
                  >
                    3. Spoofed Key Signature
                  </button>
                  <button
                    disabled={loading || !manifest}
                    onClick={() => runHandshake('privilege-escalation')}
                    className="py-2 px-3 rounded-lg text-xs font-medium bg-amber-950/50 hover:bg-amber-900/60 border border-amber-500/30 text-amber-200 transition text-left cursor-pointer"
                  >
                    4. Escalate to admin:keys
                  </button>
                </div>
              </div>
            </div>

            {/* Discovered AgentFacts Manifest */}
            <div className="p-5 rounded-xl bg-slate-900/80 border border-slate-800 space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-300">
                  2. Discovered AgentFacts Manifest
                </h2>
                <span className="text-[11px] font-mono text-emerald-400">
                  GET {discoveryEndpointUsed}
                </span>
              </div>
              <pre className="text-xs font-mono bg-slate-950 border border-slate-800 rounded-lg p-3.5 overflow-x-auto max-h-80 text-slate-300">
                {manifest
                  ? JSON.stringify(manifest, null, 2)
                  : 'Loading signed AgentFacts manifest...'}
              </pre>
            </div>
          </section>

          {/* Right Column: Live 6-Step Verification Audit Trace */}
          <section className="lg:col-span-7">
            <div className="p-6 rounded-xl bg-slate-900/80 border border-slate-800 h-full flex flex-col justify-between space-y-6">
              <div className="space-y-4">
                <div className="flex items-center justify-between border-b border-slate-800 pb-4">
                  <div>
                    <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-300">
                      3. Zero-Trust Verification Audit Trace
                    </h2>
                    <p className="text-xs text-slate-400 mt-0.5">
                      Server-side evaluation log from{' '}
                      <code className="text-slate-200">POST /api/verify</code>
                    </p>
                  </div>

                  {result && (
                    <div className="flex items-center gap-2">
                      {httpStatus && (
                        <span className="px-2 py-1 text-xs font-mono rounded bg-slate-950 border border-slate-700 text-slate-300">
                          HTTP {httpStatus}
                        </span>
                      )}
                      <span
                        className={`px-3 py-1 text-xs font-mono font-semibold rounded-full border ${
                          result.verified
                            ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                            : 'bg-rose-500/15 text-rose-300 border-rose-500/40'
                        }`}
                      >
                        {result.verified ? 'ACCESS GRANTED' : 'ACCESS DENIED'}
                      </span>
                    </div>
                  )}
                </div>

                {!result ? (
                  <div className="py-16 text-center space-y-2 border border-dashed border-slate-800 rounded-xl">
                    <p className="text-sm text-slate-300 font-medium">
                      No handshake executed yet
                    </p>
                    <p className="text-xs text-slate-500 max-w-md mx-auto">
                      Click{' '}
                      <span className="text-emerald-400">
                        Run Valid Ed25519 Handshake
                      </span>{' '}
                      to test a legitimate cryptographic session, or trigger an
                      adversarial attack to watch GateKeep reject it.
                    </p>
                  </div>
                ) : (
                  <div className="space-y-3">
                    {result.audit?.map((item, idx) => (
                      <div
                        key={idx}
                        className={`p-3.5 rounded-lg border flex items-start gap-3 ${
                          item.passed
                            ? 'bg-emerald-950/20 border-emerald-500/30'
                            : 'bg-rose-950/30 border-rose-500/40'
                        }`}
                      >
                        <span
                          className={`mt-0.5 px-2 py-0.5 text-[11px] font-mono font-bold rounded ${
                            item.passed
                              ? 'bg-emerald-500/20 text-emerald-300'
                              : 'bg-rose-500/20 text-rose-300'
                          }`}
                        >
                          {item.passed ? 'PASS' : 'FAIL'}
                        </span>
                        <div className="space-y-0.5">
                          <p className="text-sm font-medium text-slate-100">
                            {item.step}
                          </p>
                          <p className="text-xs font-mono text-slate-400">
                            {item.detail}
                          </p>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Protocol Flow Summary Footer */}
              <div className="pt-4 border-t border-slate-800 grid grid-cols-3 gap-3 text-xs font-mono text-slate-400">
                <div className="p-2.5 rounded bg-slate-950 border border-slate-800/80">
                  <span className="text-slate-200 block font-sans font-medium mb-0.5">
                    Step 1: Discovery
                  </span>
                  Fetch signed JWK &amp; capabilities
                </div>
                <div className="p-2.5 rounded bg-slate-950 border border-slate-800/80">
                  <span className="text-slate-200 block font-sans font-medium mb-0.5">
                    Step 2: Challenge
                  </span>
                  60s single-use bound nonce
                </div>
                <div className="p-2.5 rounded bg-slate-950 border border-slate-800/80">
                  <span className="text-slate-200 block font-sans font-medium mb-0.5">
                    Step 3: Proof &amp; Policy
                  </span>
                  Ed25519 verify + scope check
                </div>
              </div>
            </div>
          </section>
        </div>
      </div>
    </main>
  );
}