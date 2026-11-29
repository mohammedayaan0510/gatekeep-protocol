/**
 * Canonical JSON serialization and Ed25519 detached signing
 * Uses standard Web Crypto API (globalThis.crypto.subtle)
 */

import { base64urlEncode } from './keys';

function sortObjectKeys(obj: unknown): unknown {
  if (obj === null || typeof obj !== 'object') {
    return obj;
  }

  if (Array.isArray(obj)) {
    return obj.map(sortObjectKeys);
  }

  const record = obj as Record<string, unknown>;
  const sorted: Record<string, unknown> = {};
  Object.keys(record)
    .sort()
    .forEach((key) => {
      sorted[key] = sortObjectKeys(record[key]);
    });
  return sorted;
}

export function canonicalJsonStringify(obj: unknown): string {
  return JSON.stringify(sortObjectKeys(obj));
}

export async function signEd25519(
  message: string | Uint8Array,
  privateKey: CryptoKey
): Promise<string> {
  const data =
    typeof message === 'string' ? new TextEncoder().encode(message) : message;

  const signature = await globalThis.crypto.subtle.sign(
    { name: 'Ed25519' },
    privateKey,
    data as BufferSource
  );

  return base64urlEncode(signature);
}

export async function signDetached(
  obj: unknown,
  privateKey: CryptoKey
): Promise<string> {
  const canonical = canonicalJsonStringify(obj);
  return signEd25519(canonical, privateKey);
}