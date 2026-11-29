/**
 * Ed25519 detached signature verification with canonical JSON serialization
 * Uses standard Web Crypto API (globalThis.crypto.subtle)
 */

import { base64urlDecode } from './keys';
import { canonicalJsonStringify } from './sign';

export async function verifyEd25519(
  message: string | Uint8Array,
  signature: string,
  publicKey: CryptoKey
): Promise<boolean> {
  try {
    const data =
      typeof message === 'string' ? new TextEncoder().encode(message) : message;
    const sigBytes = base64urlDecode(signature);

    return await globalThis.crypto.subtle.verify(
      { name: 'Ed25519' },
      publicKey,
      sigBytes as BufferSource,
      data as BufferSource
    );
  } catch {
    return false;
  }
}

export async function verifyDetached(
  obj: unknown,
  signature: string,
  publicKey: CryptoKey
): Promise<boolean> {
  const canonical = canonicalJsonStringify(obj);
  return verifyEd25519(canonical, signature, publicKey);
}