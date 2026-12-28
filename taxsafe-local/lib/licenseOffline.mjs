/**
 * Offline License Verification for TaxSafe Local v3.0 ($199 Firm Pack).
 *
 * Dual-Format Support:
 * 1. Canonical Hypnotic Assembly Ed25519 (`HA1.<payload>.<sig>`, Paddle MoR):
 *    - Reuses `products/shared/ed25519-license/src/ed25519-license.mjs` (WebCrypto Ed25519
 *      with automatic RFC 8032 Pure-JS BigInt fallback for air-gapped `file://` HTML bundles).
 *    - Accepts SKUs: `taxsafe-firm` and `taxsafe-local-pro`.
 * 2. Legacy ECDSA P-256 (`TXS-FIRM-<payload>.<sig>`):
 *    - Retained for 100% backward compatibility with existing offline firm keys and unit tests.
 *
 * Security Invariant:
 * - Zero network calls, zero license server, 100% Airplane-Mode verifiable.
 * - Only PUBLIC verification keys are bundled in client code. Private signing keys NEVER
 *   enter client code or the git repository.
 */

import {
  CANONICAL_ISSUER,
  TOKEN_VERSION,
  base64UrlToBytes as sharedBase64UrlToBytes,
  bytesToBase64Url as sharedBytesToBase64Url,
  generateKeypair,
  signLicense,
  verifyLicense,
  verifyLicensePureJS,
} from './ed25519-license.mjs';

const licTextEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export const LICENSE_PREFIX = 'TXS-FIRM';
export const HA1_TOKEN_PREFIX = `${TOKEN_VERSION}.`;
export const ACCEPTED_ED25519_SKUS = Object.freeze(['taxsafe-firm', 'taxsafe-local-pro']);

/**
 * Bundled production Ed25519 public verification key (32-byte raw base64url).
 * Rotate by updating this public key when provisioning the Paddle MoR signing keypair.
 */
export const DEFAULT_ED25519_PUBLIC_KEY_B64U = 'nk77dZLppW9twSG7ZJXbl_-ZzoHU_IzVXeEK8LJe9gY';

/**
 * Bundled legacy production public verification key (ECDSA P-256).
 * Retained for backward compatibility with legacy `TXS-FIRM-*` keys.
 */
export const DEFAULT_PUBLIC_KEY_JWK = Object.freeze({
  kty: 'EC',
  crv: 'P-256',
  x: 'qeJIBHfcuYW_Hdyswi_c-ekAoICz7sat2IQLgCkHE0w',
  y: 'Vho1kJCTnmVxbxZuM_2oZt5xX0TI5tw5p13kLpIbLdc',
});

export function bytesToBase64Url(bytes) {
  return sharedBytesToBase64Url(bytes);
}

export function base64UrlToBytes(b64url) {
  return sharedBase64UrlToBytes(b64url);
}

/**
 * Generate a fresh Ed25519 keypair via the shared offline license engine (CLI/tests only).
 */
export async function generateEd25519LicenseKeyPair() {
  return generateKeypair();
}

/**
 * Mint an offline-verifiable `HA1.<payload>.<sig>` Ed25519 license key (CLI/tests only).
 *
 * @param {{
 *   sku?: string,
 *   tier?: string,
 *   seats?: number,
 *   sub?: string,
 *   org?: string,
 *   firmName?: string,
 *   iat?: number,
 *   exp: number,
 *   features?: string[],
 *   orderId?: string,
 *   jti?: string,
 * }} claims
 * @param {string | Uint8Array | JsonWebKey | CryptoKey} privateKey
 * @returns {Promise<{ licenseKey: string, payload: object }>}
 */
export async function mintHa1LicenseKey(claims, privateKey) {
  const nowSec = Math.floor(Date.now() / 1000);
  const payload = {
    iss: CANONICAL_ISSUER,
    sku: String(claims.sku || 'taxsafe-firm'),
    tier: String(claims.tier || 'firm'),
    seats: Number.isInteger(claims.seats) ? claims.seats : 1,
    sub: String(claims.sub || claims.orderId || `cus_${nowSec}`),
    iat: Number.isInteger(claims.iat) ? claims.iat : nowSec,
    exp: Number(claims.exp),
    features: Array.isArray(claims.features)
      ? claims.features
      : ['offline-verify', 'raster-burn-pdf', 'ha-evidence-v1', 'batch-scrub', 'starter-checklists'],
  };
  if (claims.org || claims.firmName) {
    payload.org = String(claims.org || claims.firmName).slice(0, 80);
  }
  if (claims.orderId) payload.orderId = String(claims.orderId);
  if (claims.jti) payload.jti = String(claims.jti);

  const licenseKey = await signLicense(payload, privateKey);
  return { licenseKey, payload };
}

/**
 * Verify an `HA1.*` Ed25519 token for TaxSafe Local (`taxsafe-firm` / `taxsafe-local-pro`).
 * Automatically uses WebCrypto Ed25519 when available or pure-JS RFC 8032 BigInt on `file://`.
 *
 * @param {string} licenseKey
 * @param {{
 *   ed25519PublicKey?: string | Uint8Array | JsonWebKey,
 *   allowedSkus?: readonly string[],
 *   nowMs?: number,
 *   clockSkewSec?: number,
 *   forcePureJS?: boolean,
 *   allowFallback?: boolean,
 * }} [options]
 */
export async function verifyHa1LicenseKey(licenseKey, options = {}) {
  const publicKey = options.ed25519PublicKey || DEFAULT_ED25519_PUBLIC_KEY_B64U;
  const allowedSkus = Array.isArray(options.allowedSkus) && options.allowedSkus.length > 0
    ? options.allowedSkus
    : ACCEPTED_ED25519_SKUS;

  const verifyOpts = {
    nowMs: options.nowMs,
    clockSkewSec: options.clockSkewSec ?? 0,
    forcePureJS: Boolean(options.forcePureJS),
    allowFallback: options.allowFallback ?? true,
  };

  const res = verifyOpts.forcePureJS
    ? verifyLicensePureJS(licenseKey, publicKey, verifyOpts)
    : await verifyLicense(licenseKey, publicKey, verifyOpts);

  if (!res.valid) {
    return {
      valid: false,
      format: 'HA1-Ed25519',
      engine: res.engine,
      code: res.code,
      reason: res.reason || 'Ed25519 license verification failed.',
    };
  }

  const p = res.payload;
  if (!allowedSkus.includes(p.sku)) {
    return {
      valid: false,
      format: 'HA1-Ed25519',
      engine: res.engine,
      code: 'SKU_MISMATCH',
      reason: `License SKU "${p.sku}" is not valid for TaxSafe Local (expected ${allowedSkus.join(' or ')}).`,
    };
  }

  const claims = {
    v: 2,
    format: 'HA1-Ed25519',
    product: 'taxsafe-local',
    sku: p.sku,
    tier: p.tier,
    id: p.jti || p.orderId || p.sub,
    sub: p.sub,
    firmName: p.org || p.sub || 'Licensed Firm',
    season: 'TY2026-2027',
    seats: p.seats,
    features: p.features,
    iat: p.iat,
    exp: p.exp,
  };

  return {
    valid: true,
    format: 'HA1-Ed25519',
    engine: res.engine,
    claims,
    payload: p,
  };
}

/**
 * Generate a fresh ECDSA P-256 keypair in JWK format (legacy offline mint CLI & unit tests).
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
 * Mint a legacy offline-verifiable `TXS-FIRM-<payloadB64>.<sigB64>` license key using ECDSA P-256.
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
 * Cryptographically verify a TaxSafe Local Firm Pack license key 100% offline.
 * Supports BOTH:
 * - Canonical `HA1.<payload>.<sig>` Ed25519 tokens (`taxsafe-firm` / `taxsafe-local-pro`)
 *   via WebCrypto or RFC 8032 Pure-JS BigInt fallback (air-gapped `file://` compatible).
 * - Legacy `TXS-FIRM-<payload>.<sig>` ECDSA P-256 tokens.
 *
 * @param {string} licenseKey
 * @param {{
 *   ed25519PublicKey?: string | Uint8Array | JsonWebKey,
 *   allowedSkus?: readonly string[],
 *   publicKeyJwk?: JsonWebKey,
 *   nowMs?: number,
 *   clockSkewSec?: number,
 *   forcePureJS?: boolean,
 *   allowFallback?: boolean,
 * }} [options]
 * @returns {Promise<{ valid: boolean, format?: string, engine?: string, code?: string, reason?: string, claims?: object, payload?: object }>}
 */
export async function verifyFirmLicenseKey(licenseKey, options = {}) {
  if (!licenseKey || typeof licenseKey !== 'string') {
    return { valid: false, reason: 'Please enter a Firm Pack license key.' };
  }

  const trimmed = licenseKey.trim();

  // 1. Canonical Hypnotic Assembly Ed25519 token (`HA1.*`)
  if (trimmed.startsWith(HA1_TOKEN_PREFIX)) {
    return verifyHa1LicenseKey(trimmed, options);
  }

  // 2. Legacy ECDSA P-256 token (`TXS-FIRM-*`)
  const match = trimmed.match(/^TXS-FIRM-([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)$/);
  if (!match) {
    return {
      valid: false,
      reason: 'Invalid key format. Firm Pack keys start with HA1. (Ed25519) or legacy TXS-FIRM-.',
    };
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

  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    return {
      valid: false,
      reason: 'Legacy TXS-FIRM keys require WebCrypto; use an HA1.* Ed25519 key for file:// mode.',
    };
  }

  const publicKeyJwk = options.publicKeyJwk || DEFAULT_PUBLIC_KEY_JWK;
  let publicKey;
  try {
    publicKey = await subtle.importKey(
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
    signatureValid = await subtle.verify(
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
    format: 'TXS-FIRM-ECDSA-P256',
    engine: 'webcrypto',
    claims,
  };
}
