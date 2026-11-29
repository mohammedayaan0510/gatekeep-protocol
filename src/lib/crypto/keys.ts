/**
 * Ed25519 keypair generation, import/export to/from JWK, and Base64URL helpers
 * Uses standard Web Crypto API (globalThis.crypto.subtle) for browser & Node.js compatibility
 */

const ED25519_ALG = 'Ed25519';

type CredentialRepresentation = 'raw' | 'spki' | 'pkcs8' | 'jwk';

export interface Ed25519KeyObject {
  privateKey: CryptoKey;
  publicKey: CryptoKey;
}

/**
 * Base64URL encode a buffer (without padding)
 */
export function base64urlEncode(buffer: ArrayBuffer | Uint8Array): string {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary)
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
}

/**
 * Base64URL decode a string to a Uint8Array
 */
export function base64urlDecode(input: string): Uint8Array {
  const base64 = input.replace(/-/g, '+').replace(/_/g, '/');
  const padLength = (4 - (base64.length % 4)) % 4;
  const padded = base64 + '='.repeat(padLength);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/**
 * Ed25519 keypair generation using Web Crypto API
 */
export async function generateEd25519Key(): Promise<Ed25519KeyObject> {
  const keyPair = (await globalThis.crypto.subtle.generateKey(
    { name: ED25519_ALG },
    true,
    ['sign', 'verify']
  )) as CryptoKeyPair;

  return { privateKey: keyPair.privateKey, publicKey: keyPair.publicKey };
}

/**
 * Import an Ed25519 public key from Uint8Array/ArrayBuffer, Base64URL, or JWK
 */
export async function importEd25519PublicKey(
  keyData: ArrayBuffer | Uint8Array | string | JsonWebKey,
  issuer?: string,
  subject?: string,
  isFromKeyObject: boolean = false
): Promise<CryptoKey> {
  if (isFromKeyObject) {
    return keyData as unknown as CryptoKey;
  }

  let keyFormat: CredentialRepresentation = 'raw';
  let keyBytes: unknown;

  if (typeof keyData === 'string') {
    try {
      const parsed = JSON.parse(keyData);
      if (parsed.kty === 'OKP' && parsed.crv === 'Ed25519') {
        keyFormat = 'jwk';
        keyBytes = parsed;
      } else {
        keyFormat = 'raw';
        keyBytes = base64urlDecode(keyData);
      }
    } catch {
      keyFormat = 'raw';
      keyBytes = base64urlDecode(keyData);
    }
  } else if (ArrayBuffer.isView(keyData) || keyData instanceof ArrayBuffer) {
    keyFormat = 'spki';
    keyBytes = keyData;
  } else {
    keyFormat = 'jwk';
    keyBytes = keyData;
  }

  if (keyFormat === 'jwk' && (!issuer || !subject)) {
    throw new Error('JWK import requires both issuer and subject identifiers');
  }

  if (keyFormat === 'jwk') {
    return await globalThis.crypto.subtle.importKey(
      'jwk',
      keyBytes as JsonWebKey,
      { name: ED25519_ALG },
      true,
      ['verify']
    );
  }

  return await globalThis.crypto.subtle.importKey(
    keyFormat as 'raw' | 'spki',
    keyBytes as BufferSource,
    { name: ED25519_ALG },
    true,
    ['verify']
  );
}

/**
 * Import an Ed25519 private key from Uint8Array/ArrayBuffer, Base64URL, or JWK
 */
export async function importEd25519PrivateKey(
  keyData: ArrayBuffer | Uint8Array | string | JsonWebKey,
  issuer?: string,
  subject?: string,
  isFromKeyObject: boolean = false
): Promise<CryptoKey> {
  if (isFromKeyObject) {
    return keyData as unknown as CryptoKey;
  }

  let keyFormat: CredentialRepresentation = 'raw';
  let keyBytes: unknown;

  if (typeof keyData === 'string') {
    try {
      const parsed = JSON.parse(keyData);
      if (parsed.kty === 'OKP' && parsed.crv === 'Ed25519' && parsed.d) {
        keyFormat = 'jwk';
        keyBytes = parsed;
      } else {
        keyFormat = 'raw';
        keyBytes = base64urlDecode(keyData);
      }
    } catch {
      keyFormat = 'raw';
      keyBytes = base64urlDecode(keyData);
    }
  } else if (ArrayBuffer.isView(keyData) || keyData instanceof ArrayBuffer) {
    keyFormat = 'pkcs8';
    keyBytes = keyData;
  } else {
    keyFormat = 'jwk';
    keyBytes = keyData;
  }

  if (keyFormat === 'jwk' && (!issuer || !subject)) {
    throw new Error('JWK import requires both issuer and subject identifiers');
  }

  if (keyFormat === 'jwk') {
    return await globalThis.crypto.subtle.importKey(
      'jwk',
      keyBytes as JsonWebKey,
      { name: ED25519_ALG },
      true,
      ['sign']
    );
  }

  return await globalThis.crypto.subtle.importKey(
    keyFormat as 'raw' | 'pkcs8',
    keyBytes as BufferSource,
    { name: ED25519_ALG },
    true,
    ['sign']
  );
}

/**
 * Export an Ed25519 CryptoKey to JWK format
 */
export async function exportEd25519ToJWK(
  key: CryptoKey,
  privateKey: boolean
): Promise<JsonWebKey & { alg: 'EdDSA' }> {
  const jwk = await globalThis.crypto.subtle.exportKey('jwk', key);
  return {
    ...jwk,
    ...(privateKey ? { d: jwk.d } : {}),
    kty: 'OKP',
    crv: 'Ed25519',
    alg: 'EdDSA',
  };
}

/**
 * Export Ed25519 keypair to JWK format with issuer & subject claims
 */
export async function exportEd25519KeypairToJWK(
  keypair: Ed25519KeyObject,
  issuer: string,
  subject: string
): Promise<{ privateKey: JsonWebKey; publicKey: JsonWebKey }> {
  const privateKey = await exportEd25519ToJWK(keypair.privateKey, true);
  const publicKey = await exportEd25519ToJWK(keypair.publicKey, false);

  Object.assign(privateKey, { issuer, subject });
  Object.assign(publicKey, { issuer, subject });

  return { privateKey, publicKey };
}