'use client';

import React, { useCallback, useEffect, useState } from 'react';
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

type WorkspaceTab = 'simulator' | 'studio';

const ALL_SCOPES: { value: AgentScope; label: string; description: string }[] = [
  {
    value: 'read:public',
    label: 'read:public',
    description: 'Discover public agent metadata',
  },
  {
    value: 'read:metrics',
    label: 'read:metrics',
    description: 'Query operational telemetry',
  },
  {
    value: 'invoke:inference',
    label: 'invoke:inference',
    description: 'Execute sandboxed model tasks',
  },
  {
    value: 'write:ledger',
    label: 'write:ledger',
    description: 'Append verifiable audit events',
  },
  {
    value: 'admin:keys',
    label: 'admin:keys',
    description: 'Rotate or revoke agent keys',
  },
];

export default function GateKeepLandingAndWorkbench() {
  // Active workspace tab
  const [activeTab, setActiveTab] = useState<WorkspaceTab>('simulator');

  // Shared active identity state (defaults to server discovery identity, can be overridden by Studio)
  const [manifest, setManifest] = useState<SignedAgentFacts | null>(null);
  const [activePrivateJwk, setActivePrivateJwk] = useState<JsonWebKey | null>(
    null
  );
  const [identitySource, setIdentitySource] = useState<
    'Reference Node' | 'Custom Minted Agent'
  >('Reference Node');
  const [discoveryEndpointUsed, setDiscoveryEndpointUsed] = useState<string>(
    '/api/agent-facts'
  );
  const [discoveryError, setDiscoveryError] = useState<string | null>(null);

  // Handshake Simulator state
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

  // Agent Identity Studio state
  const [customName, setCustomName] = useState<string>(
    'Atlas Financial Risk Agent'
  );
  const [customDomain, setCustomDomain] = useState<string>('atlas-ai.org');
  const [customSlug, setCustomSlug] = useState<string>('atlas-risk-01');
  const [customScopes, setCustomScopes] = useState<AgentScope[]>([
    'read:public',
    'write:ledger',
  ]);
  const [minting, setMinting] = useState<boolean>(false);
  const [mintSuccessBanner, setMintSuccessBanner] = useState<string | null>(
    null
  );

  const loadDiscoveryManifest = useCallback(async () => {
    setDiscoveryError(null);
    setMintSuccessBanner(null);
    try {
      let usedEndpoint = '/api/agent-facts';
      let res = await fetch('/api/agent-facts?sandbox=1', {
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
      setActivePrivateJwk(data.sandboxPrivateJwk);
      setIdentitySource('Reference Node');
      setLastValidBundle(null);
      setResult(null);
    } catch (err) {
      setDiscoveryError(
        err instanceof Error
          ? err.message
          : 'Failed to load AgentFacts manifest'
      );
    }
  }, []);

  useEffect(() => {
    loadDiscoveryManifest();
  }, [loadDiscoveryManifest]);

  const toggleCustomScope = (scope: AgentScope) => {
    setCustomScopes((prev) =>
      prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope]
    );
  };

  const handleMintCustomAgent = async (e: React.FormEvent) => {
    e.preventDefault();
    if (customScopes.length === 0) return;

    setMinting(true);
    setMintSuccessBanner(null);

    try {
      const cleanDomain =
        customDomain.trim().replace(/^https?:\/\//, '') || 'custom-agent.local';
      const cleanSlug =
        customSlug
          .trim()
          .toLowerCase()
          .replace(/[^a-z0-9-]/g, '-') || 'agent-01';
      const agentId = `did:web:${cleanDomain}:agents:${cleanSlug}`;
      const kid = `${agentId}#key-1`;

      // Generate fresh browser-side Ed25519 keypair
      const keypair = await generateEd25519Key();
      const { publicKey, privateKey } = await exportEd25519KeypairToJWK(
        keypair,
        `https://${cleanDomain}`,
        agentId
      );

      const now = new Date();
      const expires = new Date(now.getTime() + 24 * 60 * 60 * 1000);

      const payload: AgentFactsPayload = {
        '@context': [
          'https://www.w3.org/ns/did/v1',
          'https://gatekeep.dev/ns/agent-facts/v1',
        ],
        '@type': 'AgentFacts',
        id: agentId,
        name: customName.trim() || 'Custom Autonomous Agent',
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
        capabilities: customScopes.map((scope) => ({
          id: `cap-${scope.replace(':', '-')}`,
          description: `Authorized capability binding for ${scope}`,
          scopes: [scope],
        })),
        allowedScopes: customScopes,
        issuedAt: now.toISOString(),
        expiresAt: expires.toISOString(),
      };

      const signatureValue = await signDetached(payload, keypair.privateKey);

      const signedManifest: SignedAgentFacts = {
        ...payload,
        proof: {
          type: 'Ed25519Signature2020',
          verificationMethod: kid,
          created: now.toISOString(),
          signatureValue,
        },
      };

      setManifest(signedManifest);
      setActivePrivateJwk(privateKey);
      setIdentitySource('Custom Minted Agent');
      setSelectedScope(customScopes[0]);
      setLastValidBundle(null);
      setResult(null);
      setMintSuccessBanner(
        `Minted fresh Ed25519 identity "${agentId}" and loaded it into the Handshake Simulator.`
      );
      setActiveTab('simulator');
    } finally {
      setMinting(false);
    }
  };

  const runHandshake = async (mode: AttackMode) => {
    if (!manifest || !activePrivateJwk) return;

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

      // Determine target scope
      const unauthorizedEscalationScope: AgentScope =
        !manifest.allowedScopes.includes('admin:keys')
          ? 'admin:keys'
          : 'write:ledger';
      const targetScope: AgentScope =
        mode === 'privilege-escalation'
          ? unauthorizedEscalationScope
          : selectedScope;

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
        const rogueKeypair = await generateEd25519Key();
        signingKey = rogueKeypair.privateKey;
      } else {
        signingKey = await importEd25519PrivateKey(
          activePrivateJwk,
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
    <div className="min-h-screen bg-slate-950 text-slate-100 selection:bg-emerald-500/30">
      {/* Top Navbar */}
      <nav className="sticky top-0 z-20 backdrop-blur-md bg-slate-950/85 border-b border-slate-800/80">
        <div className="max-w-6xl mx-auto px-6 h-14 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="h-2.5 w-2.5 rounded-full bg-emerald-400 shadow-[0_0_10px_#34d399]" />
            <span className="font-mono font-bold tracking-tight text-sm text-white">
              GATEKEEP
            </span>
            <span className="hidden sm:inline-block text-xs font-mono text-slate-500">
              / v1.0-draft
            </span>
          </div>
          <div className="flex items-center gap-5 text-xs font-medium text-slate-400">
            <a href="#architecture" className="hover:text-white transition">
              Architecture
            </a>
            <a href="#workbench" className="hover:text-white transition">
              Live Workbench
            </a>
            <a
              href="/api/agent-facts"
              target="_blank"
              rel="noreferrer"
              className="px-2.5 py-1 rounded bg-slate-900 border border-slate-700 font-mono text-emerald-400 hover:border-emerald-500/50 transition"
            >
              /api/agent-facts
            </a>
          </div>
        </div>
      </nav>

      {/* Hero Section */}
      <section className="relative overflow-hidden border-b border-slate-800/80">
        <div className="max-w-6xl mx-auto px-6 py-16 md:py-20">
          <div className="max-w-3xl space-y-6">
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 text-xs font-mono">
              <span>Zero-Trust Identity for the Open Agentic Web</span>
            </div>

            <h1 className="text-4xl md:text-5xl font-bold tracking-tight text-white leading-[1.12]">
              Cryptographic identity and least-privilege handshakes for{' '}
              <span className="text-emerald-400">autonomous AI agents.</span>
            </h1>

            <p className="text-base md:text-lg text-slate-400 leading-relaxed">
              Static API keys fail when autonomous agents delegate tasks across
              untrusted boundaries. GateKeep pairs self-signed JSON-LD{' '}
              <code className="text-slate-200 bg-slate-900 px-1.5 py-0.5 rounded text-sm">
                AgentFacts
              </code>{' '}
              manifests with ephemeral{' '}
              <strong className="text-slate-200 font-medium">Ed25519</strong>{' '}
              challenge-response proofsâ€”verifying identity, freshness, and
              exact capability scopes in milliseconds.
            </p>

            <div className="flex flex-wrap items-center gap-3 pt-2">
              <a
                href="#workbench"
                onClick={() => setActiveTab('simulator')}
                className="px-5 py-2.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-medium text-sm transition shadow-lg shadow-emerald-950/50"
              >
                Launch Handshake Simulator
              </a>
              <a
                href="#workbench"
                onClick={() => setActiveTab('studio')}
                className="px-5 py-2.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 font-medium text-sm transition"
              >
                Mint Custom Agent Identity
              </a>
            </div>
          </div>

          {/* 3-Step Visual Architecture Flow */}
          <div
            id="architecture"
            className="mt-14 pt-10 border-t border-slate-800/80"
          >
            <p className="text-xs font-mono uppercase tracking-wider text-slate-400 mb-5">
              Zero-Trust 3-Phase Handshake Flow
            </p>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div className="p-5 rounded-xl bg-slate-900/60 border border-slate-800 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-mono font-bold text-emerald-400">
                    01 / DISCOVERY
                  </span>
                  <span className="text-[11px] font-mono text-slate-500">
                    GET /api/agent-facts
                  </span>
                </div>
                <h3 className="text-base font-semibold text-white">
                  Self-Signed JSON-LD Manifest
                </h3>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Verifier fetches the agent&apos;s canonical JSON-LD document
                  containing its OKP Ed25519 JWK, expiry window, and declared{' '}
                  <code className="text-slate-300">allowedScopes</code>.
                </p>
              </div>

              <div className="p-5 rounded-xl bg-slate-900/60 border border-slate-800 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-mono font-bold text-emerald-400">
                    02 / CHALLENGE
                  </span>
                  <span className="text-[11px] font-mono text-slate-500">
                    POST /api/challenge
                  </span>
                </div>
                <h3 className="text-base font-semibold text-white">
                  Single-Use Bound Nonce
                </h3>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Server mints a 192-bit cryptographic nonce with a 60-second
                  TTL strictly bound to the requesting{' '}
                  <code className="text-slate-300">agentId</code> and target
                  capability scope.
                </p>
              </div>

              <div className="p-5 rounded-xl bg-slate-900/60 border border-slate-800 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-mono font-bold text-emerald-400">
                    03 / VERIFY &amp; ENFORCE
                  </span>
                  <span className="text-[11px] font-mono text-slate-500">
                    POST /api/verify
                  </span>
                </div>
                <h3 className="text-base font-semibold text-white">
                  6-Gate Cryptographic Audit
                </h3>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Agent signs the canonical challenge with Web Crypto Ed25519.
                  Server validates schema, freshness, detached proofs, replay
                  state, and least-privilege policy.
                </p>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Interactive Workbench Section */}
      <main id="workbench" className="max-w-6xl mx-auto px-6 py-12 space-y-6">
        {/* Workbench Header & Tab Switcher */}
        <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4 border-b border-slate-800 pb-5">
          <div>
            <div className="flex items-center gap-2.5">
              <h2 className="text-xl font-bold text-white">
                Interactive Protocol Workbench
              </h2>
              <span
                className={`px-2.5 py-0.5 text-[11px] font-mono rounded-full border ${
                  identitySource === 'Reference Node'
                    ? 'bg-slate-900 border-slate-700 text-slate-300'
                    : 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                }`}
              >
                Active Identity: {identitySource}
              </span>
            </div>
            <p className="text-xs text-slate-400 mt-1">
              Test live cryptographic handshakes, simulate adversarial attacks,
              or mint your own Ed25519 agent identity in the browser.
            </p>
          </div>

          <div className="flex items-center gap-2">
            <div className="inline-flex rounded-lg bg-slate-900 p-1 border border-slate-800">
              <button
                onClick={() => setActiveTab('simulator')}
                className={`px-3.5 py-1.5 rounded-md text-xs font-medium transition cursor-pointer ${
                  activeTab === 'simulator'
                    ? 'bg-emerald-600 text-white'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                Handshake &amp; Attack Simulator
              </button>
              <button
                onClick={() => setActiveTab('studio')}
                className={`px-3.5 py-1.5 rounded-md text-xs font-medium transition cursor-pointer ${
                  activeTab === 'studio'
                    ? 'bg-emerald-600 text-white'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                Agent Identity Studio
              </button>
            </div>

            {identitySource === 'Custom Minted Agent' && (
              <button
                onClick={loadDiscoveryManifest}
                className="px-3 py-2 text-xs font-medium rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 transition cursor-pointer"
              >
                Reset to Default Node
              </button>
            )}
          </div>
        </div>

        {discoveryError && (
          <div className="p-4 rounded-lg bg-rose-950/60 border border-rose-500/40 text-rose-200 text-sm">
            {discoveryError}
          </div>
        )}

        {mintSuccessBanner && (
          <div className="p-3.5 rounded-lg bg-emerald-950/50 border border-emerald-500/40 text-emerald-200 text-xs font-mono flex items-center justify-between">
            <span>{mintSuccessBanner}</span>
            <button
              onClick={() => setMintSuccessBanner(null)}
              className="text-emerald-400 hover:text-white ml-4 cursor-pointer"
            >
              Dismiss
            </button>
          </div>
        )}

        {/* TAB 1: HANDSHAKE & ATTACK SIMULATOR */}
        {activeTab === 'simulator' && (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            {/* Left Column: Controls & Active Manifest */}
            <section className="lg:col-span-5 space-y-6">
              <div className="p-5 rounded-xl bg-slate-900/80 border border-slate-800 space-y-4">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                  1. Handshake &amp; Attack Controls
                </h3>

                <div>
                  <label className="block text-xs font-medium text-slate-400 mb-1.5">
                    Requested Capability Scope
                  </label>
                  <select
                    value={selectedScope}
                    onChange={(e) =>
                      setSelectedScope(e.target.value as AgentScope)
                    }
                    className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-sm text-slate-100 focus:outline-none focus:border-emerald-500"
                  >
                    {ALL_SCOPES.map((s) => {
                      const isAllowed = manifest?.allowedScopes.includes(
                        s.value
                      );
                      return (
                        <option key={s.value} value={s.value}>
                          {s.label} ({isAllowed ? 'Declared' : 'Not in Manifest'}
                          )
                        </option>
                      );
                    })}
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
                      4. Escalate Unauthorized Scope
                    </button>
                  </div>
                </div>
              </div>

              {/* Active AgentFacts JSON */}
              <div className="p-5 rounded-xl bg-slate-900/80 border border-slate-800 space-y-3">
                <div className="flex items-center justify-between">
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                    2. Active AgentFacts Manifest
                  </h3>
                  <span className="text-[11px] font-mono text-emerald-400">
                    {identitySource === 'Reference Node'
                      ? `GET ${discoveryEndpointUsed}`
                      : 'Web Crypto Ed25519'}
                  </span>
                </div>
                <pre className="text-xs font-mono bg-slate-950 border border-slate-800 rounded-lg p-3.5 overflow-x-auto max-h-80 text-slate-300">
                  {manifest
                    ? JSON.stringify(manifest, null, 2)
                    : 'Loading signed AgentFacts manifest...'}
                </pre>
              </div>
            </section>

            {/* Right Column: 6-Step Verification Audit Trace */}
            <section className="lg:col-span-7">
              <div className="p-6 rounded-xl bg-slate-900/80 border border-slate-800 h-full flex flex-col justify-between space-y-6">
                <div className="space-y-4">
                  <div className="flex items-center justify-between border-b border-slate-800 pb-4">
                    <div>
                      <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                        3. Zero-Trust Verification Audit Trace
                      </h3>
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
                        to test a legitimate cryptographic session, or trigger
                        an adversarial attack to watch GateKeep reject it.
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

                <div className="pt-4 border-t border-slate-800 flex items-center justify-between text-xs font-mono text-slate-500">
                  <span>Algorithm: Ed25519 (OKP)</span>
                  <span>Nonce TTL: 60s Single-Use</span>
                  <span>Clock Skew: Â±30s</span>
                </div>
              </div>
            </section>
          </div>
        )}

        {/* TAB 2: AGENT IDENTITY STUDIO */}
        {activeTab === 'studio' && (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <form
              onSubmit={handleMintCustomAgent}
              className="lg:col-span-6 p-6 rounded-xl bg-slate-900/80 border border-slate-800 space-y-5"
            >
              <div>
                <h3 className="text-sm font-semibold uppercase tracking-wider text-white">
                  Mint New Ed25519 Agent Identity
                </h3>
                <p className="text-xs text-slate-400 mt-1">
                  Generates an ephemeral Ed25519 keypair locally via{' '}
                  <code className="text-slate-300">
                    globalThis.crypto.subtle
                  </code>{' '}
                  and signs a custom JSON-LD AgentFacts manifest. Private keys
                  never leave your browser.
                </p>
              </div>

              <div className="space-y-4">
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">
                    Agent Display Name
                  </label>
                  <input
                    type="text"
                    required
                    value={customName}
                    onChange={(e) => setCustomName(e.target.value)}
                    placeholder="Atlas Financial Risk Agent"
                    className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-sm text-white focus:outline-none focus:border-emerald-500"
                  />
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label className="block text-xs font-medium text-slate-300 mb-1">
                      Operator Domain
                    </label>
                    <input
                      type="text"
                      required
                      value={customDomain}
                      onChange={(e) => setCustomDomain(e.target.value)}
                      placeholder="atlas-ai.org"
                      className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-sm font-mono text-white focus:outline-none focus:border-emerald-500"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-300 mb-1">
                      Agent Identifier Slug
                    </label>
                    <input
                      type="text"
                      required
                      value={customSlug}
                      onChange={(e) => setCustomSlug(e.target.value)}
                      placeholder="atlas-risk-01"
                      className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-sm font-mono text-white focus:outline-none focus:border-emerald-500"
                    />
                  </div>
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-2">
                    Declared Least-Privilege Scopes (Select at least 1)
                  </label>
                  <div className="space-y-2">
                    {ALL_SCOPES.map((scope) => {
                      const checked = customScopes.includes(scope.value);
                      return (
                        <label
                          key={scope.value}
                          className={`flex items-center justify-between p-2.5 rounded-lg border cursor-pointer transition ${
                            checked
                              ? 'bg-emerald-950/30 border-emerald-500/40 text-white'
                              : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-700'
                          }`}
                        >
                          <div className="flex items-center gap-2.5">
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() => toggleCustomScope(scope.value)}
                              className="accent-emerald-500"
                            />
                            <span className="text-xs font-mono font-medium">
                              {scope.label}
                            </span>
                          </div>
                          <span className="text-[11px] text-slate-400">
                            {scope.description}
                          </span>
                        </label>
                      );
                    })}
                  </div>
                </div>
              </div>

              <button
                type="submit"
                disabled={minting || customScopes.length === 0}
                className="w-full py-2.5 px-4 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white font-medium text-sm transition cursor-pointer"
              >
                {minting
                  ? 'Generating Keypair & Signing Manifest...'
                  : 'Generate Keypair & Mint Signed AgentFacts'}
              </button>
            </form>

            {/* Studio Explanation / Preview */}
            <div className="lg:col-span-6 p-6 rounded-xl bg-slate-900/80 border border-slate-800 flex flex-col justify-between space-y-5">
              <div className="space-y-4">
                <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-300">
                  How Self-Sovereign Agent Minting Works
                </h3>
                <p className="text-xs text-slate-400 leading-relaxed">
                  GateKeep requires zero centralized user accounts or static
                  API key databases. Any autonomous agent can bootstrap trust
                  by:
                </p>
                <ol className="space-y-3 text-xs text-slate-300 list-decimal list-inside">
                  <li>
                    Generating an <strong className="text-white">Ed25519</strong>{' '}
                    keypair in hardware or Web Crypto memory.
                  </li>
                  <li>
                    Embedding the public JWK (<code className="text-emerald-400">kty: &quot;OKP&quot;</code>) and explicit capability scopes inside a canonical JSON-LD{' '}
                    <code className="text-emerald-400">AgentFacts</code> manifest.
                  </li>
                  <li>
                    Detached-signing the canonical payload so any verifier
                    can authenticate the agent solely from its manifest and a
                    live challenge nonce.
                  </li>
                </ol>

                <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
                  <p className="text-[11px] font-mono text-slate-400">
                    Preview DID URI:
                  </p>
                  <p className="text-xs font-mono text-emerald-400 break-all">
                    did:web:
                    {customDomain.trim().replace(/^https?:\/\//, '') ||
                      'atlas-ai.org'}
                    :agents:
                    {customSlug
                      .trim()
                      .toLowerCase()
                      .replace(/[^a-z0-9-]/g, '-') || 'atlas-risk-01'}
                  </p>
                </div>
              </div>

              <div className="p-4 rounded-lg bg-emerald-950/20 border border-emerald-500/20 text-xs text-slate-300">
                Tip: Mint a custom agent with only{' '}
                <code className="text-emerald-300">read:public</code> selected,
                then switch to the simulator and try requesting{' '}
                <code className="text-rose-300">invoke:inference</code>â€”GateKeep
                will immediately enforce your custom scope policy!
              </div>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
