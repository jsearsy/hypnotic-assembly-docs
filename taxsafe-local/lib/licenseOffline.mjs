/**
 * Offline Web Crypto ECDSA P-256 License Verification for TaxSafe Local ($199 Firm Pack).
 *
 * Security Invariant:
 * - Zero network calls, zero license server, 100% Airplane-Mode verifiable.
 * - Only the PUBLIC key JWK is bundled in the PWA. The private signing key NEVER
 *   enters client code or the git repository.
 * - Uses standard Web Crypto ECDSA P-256 verification and RFC 4648 Base64URL helpers.
 */

const licTextEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export const LICENSE_PREFIX = 'TXS-FIRM';

/**
 * Bundled production public verification key (ECDSA P-256).
 * Rotate by updating this public JWK when generating a new signing keypair.
 */
export const DEFAULT_PUBLIC_KEY_JWK = Object.freeze({
  kty: 'EC',
  crv: 'P-256',
  x: 'qeJIBHfcuYW_Hdyswi_c-ekAoICz7sat2IQLgCkHE0w',
  y: 'Vho1kJCTnmVxbxZuM_2oZt5xX0TI5tw5p13kLpIbLdc',
});

export function bytesToBase64Url(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function base64UrlToBytes(b64url) {
  const padded = b64url.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  const binary = atob(padded + '='.repeat(padLen));
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

/**
 * Generate a fresh ECDSA P-256 keypair in JWK format (used by offline mint CLI & unit tests).
 * @returns {Promise<{ publicKeyJwk: JsonWebKey, privateKeyJwk: JsonWebKey }>}
 */
export async function generateFirmSigningKeyPair() {
  const pair = await globalThis.crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  const [publicKeyJwk, privateKeyJwk] = await Promise.all([
    globalThis.crypto.subtle.exportKey('jwk', pair.publicKey),
    globalThis.crypto.subtle.exportKey('jwk', pair.privateKey),
  ]);
  return {
    publicKeyJwk: {
      kty: publicKeyJwk.kty,
      crv: publicKeyJwk.crv,
      x: publicKeyJwk.x,
      y: publicKeyJwk.y,
    },
    privateKeyJwk,
  };
}

/**
 * Mint an offline-verifiable `TXS-FIRM-<payloadB64>.<sigB64>` license key using a private ECDSA P-256 JWK.
 * Runs ONLY in offline fulfillment CLI / unit tests — never in the client PWA.
 *
 * @param {{ id: string, firmName: string, iat?: number, exp: number, season?: string }} claims
 * @param {JsonWebKey} privateKeyJwk
 * @returns {Promise<{ licenseKey: string, claims: object }>}
 */
export async function mintFirmLicenseKey(claims, privateKeyJwk) {
  const nowSec = Math.floor(Date.now() / 1000);
  const payloadObj = {
    v: 1,
    product: 'taxsafe-local',
    tier: 'firm',
    id: String(claims.id || `FIRM-${nowSec}`),
    firmName: String(claims.firmName || 'Licensed Firm').slice(0, 80),
    season: String(claims.season || 'TY2026'),
    seats: 'unlimited-firm',
    iat: Number(claims.iat || nowSec),
    exp: Number(claims.exp),
  };

  if (!Number.isFinite(payloadObj.exp) || payloadObj.exp <= 0) {
    throw new Error('License claims must include a valid numeric `exp` Unix timestamp');
  }

  const privateKey = await globalThis.crypto.subtle.importKey(
    'jwk',
    privateKeyJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign']
  );

  const payloadB64 = bytesToBase64Url(licTextEncoder.encode(JSON.stringify(payloadObj)));
  const signingInput = `${LICENSE_PREFIX}-${payloadB64}`;
  const sigBuf = await globalThis.crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    licTextEncoder.encode(signingInput)
  );
  const sigB64 = bytesToBase64Url(new Uint8Array(sigBuf));

  return {
    licenseKey: `${signingInput}.${sigB64}`,
    claims: payloadObj,
  };
}

/**
 * Cryptographically verify a `TXS-FIRM-...` license key 100% offline using Web Crypto ECDSA P-256.
 *
 * @param {string} licenseKey
 * @param {{ publicKeyJwk?: JsonWebKey, nowMs?: number }} [options]
 * @returns {Promise<{ valid: boolean, reason?: string, claims?: object }>}
 */
export async function verifyFirmLicenseKey(licenseKey, options = {}) {
  if (!licenseKey || typeof licenseKey !== 'string') {
    return { valid: false, reason: 'Please enter a Firm Pack license key.' };
  }

  const trimmed = licenseKey.trim();
  const match = trimmed.match(/^TXS-FIRM-([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)$/);
  if (!match) {
    return { valid: false, reason: 'Invalid key format. Firm Pack keys start with TXS-FIRM-.' };
  }

  const [, payloadB64, sigB64] = match;
  const signingInput = `${LICENSE_PREFIX}-${payloadB64}`;

  let sigBytes;
  let claims;
  try {
    sigBytes = base64UrlToBytes(sigB64);
    claims = JSON.parse(textDecoder.decode(base64UrlToBytes(payloadB64)));
  } catch {
    return { valid: false, reason: 'Malformed or corrupted license key payload.' };
  }

  if (claims?.product !== 'taxsafe-local' || claims?.tier !== 'firm') {
    return { valid: false, reason: 'License key is not valid for TaxSafe Local Firm Pack.' };
  }

  const publicKeyJwk = options.publicKeyJwk || DEFAULT_PUBLIC_KEY_JWK;
  let publicKey;
  try {
    publicKey = await globalThis.crypto.subtle.importKey(
      'jwk',
      publicKeyJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );
  } catch {
    return { valid: false, reason: 'Verification key error.' };
  }

  let signatureValid = false;
  try {
    signatureValid = await globalThis.crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      publicKey,
      sigBytes,
      licTextEncoder.encode(signingInput)
    );
  } catch {
    signatureValid = false;
  }

  if (!signatureValid) {
    return { valid: false, reason: 'License key signature could not be verified.' };
  }

  const nowMs = options.nowMs ?? Date.now();
  if (!claims.exp || nowMs > Number(claims.exp) * 1000) {
    return { valid: false, reason: 'This license key has expired.', claims };
  }

  return {
    valid: true,
    claims,
  };
}
