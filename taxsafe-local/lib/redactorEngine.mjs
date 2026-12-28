/**
 * TaxSafe Local — Browser-Native Zero-Egress Redaction Engine.
 *
 * Ported from TokenGuard's secretFirewall.mjs with ZERO `node:*` dependencies:
 * - Uses Web Crypto `crypto.subtle.digest('SHA-256', ...)` for redaction proof hashes.
 * - Uses synchronous 64-bit FNV-1a fingerprints for instant keystroke highlighting.
 * - Integrates high-precision US Tax/Accounting rules, false-positive guards,
 *   custom session name chips, click-to-redact spans, and RAM-only VolatileVault.
 */

import {
  DEFAULT_TAX_ALLOWLIST,
  PORTED_SECRET_RULES,
  TAX_PII_RULES,
} from './taxRules.mjs';
import { VolatileVault } from './volatileVault.mjs';
import { sha256Hex as sha256HexPureJS } from './ha-evidence.mjs';

export const ENGINE_VERSION = '3.0.0';
export const DEFAULT_ENTROPY_THRESHOLD = 4.2;

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const PLACEHOLDER_REGEX = /^\[(?:REDACTED:[A-Z0-9_]+|[A-Z]+_\d+)\]$/;

const redactorTextEncoder = new TextEncoder();

/**
 * 100% synthetic sample W-2 / Client Email for the 10-second onboarding demo.
 * Contains zero real taxpayer data, plus Form 1040 / W-2 / 1099-NEC / 2026 / $ amounts
 * to demonstrate false-positive protection.
 */
export const SAMPLE_CLIENT_EMAIL = `Subject: TY2026 Form 1040 & W-2 / 1099-NEC Follow-Up

Dear Mr. Jordan Avery,

Thank you for sending your 2026 tax organizers for Form 1040 and Schedule C. Please confirm the details below before we finalize your e-file authorization (Form 8879):

Taxpayer: Jordan Avery
Spouse: Morgan Avery
SSN: 123-45-6789
DOB: 04/12/1981
Email: jordan.avery@example.test
Phone: (215) 555-0194
Mailing Address: 742 Evergreen Terrace, Pittsburgh, PA 15213

Employer: Cedar Creek Bakery LLC
Employer EIN: 12-3456789
W-2 Box 1 Wages: $84,250.00
1099-NEC Consulting Income: $12,400.00

Direct Deposit Refund Instructions:
ABA Routing: 021000021
Checking Account: 4829103847
Preparer PTIN: P01234567

Please let us know if Jordan Avery had any additional 2026 estimated tax payments of $1,234.56 or retirement contributions before April 15.`;

/**
 * Compute Shannon entropy in bits per character (ported from secretFirewall.mjs).
 * @param {string} value
 * @returns {number}
 */
export function shannonEntropy(value) {
  if (!value || value.length === 0) return 0;
  const counts = new Map();
  for (let i = 0; i < value.length; i += 1) {
    const ch = value[i];
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = value.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/**
 * Compute full SHA-256 hex digest using standard Web Crypto API (browser + Node 22).
 * Never uses `node:crypto`.
 * @param {string | Uint8Array} input
 * @returns {Promise<string>}
 */
export async function sha256Hex(input) {
  const bytes = typeof input === 'string' ? redactorTextEncoder.encode(input) : input;
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    return sha256HexPureJS(bytes);
  }
  const digest = await subtle.digest('SHA-256', bytes);
  const view = new Uint8Array(digest);
  let hex = '';
  for (let i = 0; i < view.length; i += 1) {
    hex += view[i].toString(16).padStart(2, '0');
  }
  return hex;
}

/**
 * Fast synchronous non-cryptographic fingerprint (dual 32-bit FNV-1a) for instant
 * in-memory UI highlighting without awaiting Web Crypto on every keystroke.
 * @param {string} raw
 * @returns {string}
 */
export function syncFingerprint(raw) {
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    h1 ^= code;
    h1 = Math.imul(h1, 0x01000193);
    h2 ^= (code + i) & 0xff;
    h2 = Math.imul(h2, 0x85ebca6b);
  }
  return `${(h1 >>> 0).toString(16).padStart(8, '0')}${(h2 >>> 0).toString(16).padStart(4, '0').slice(0, 4)}`;
}

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function compileIgnoreMatchers(ignorePatterns = []) {
  return ignorePatterns.map((entry) => {
    if (entry instanceof RegExp) return { type: 'regex', value: entry };
    if (typeof entry === 'string' && entry.startsWith('/') && entry.lastIndexOf('/') > 0) {
      const lastSlash = entry.lastIndexOf('/');
      const body = entry.slice(1, lastSlash);
      const flags = entry.slice(lastSlash + 1);
      try {
        return { type: 'regex', value: new RegExp(body, flags) };
      } catch {
        return { type: 'literal', value: entry };
      }
    }
    return { type: 'literal', value: String(entry) };
  });
}

function isAllowlisted(raw, matchers) {
  if (!matchers || matchers.length === 0) return false;
  const trimmed = raw.trim();
  const lower = trimmed.toLowerCase();
  for (const m of matchers) {
    if (m.type === 'literal' && lower === m.value.trim().toLowerCase()) return true;
    if (m.type === 'regex') {
      m.value.lastIndex = 0;
      if (m.value.test(trimmed)) return true;
    }
  }
  return false;
}

function overlapsExisting(start, end, accepted) {
  for (const span of accepted) {
    if (start < span.end && end > span.start) {
      return true;
    }
  }
  return false;
}

function countCharClasses(token) {
  let classes = 0;
  if (/[a-z]/.test(token)) classes += 1;
  if (/[A-Z]/.test(token)) classes += 1;
  if (/[0-9]/.test(token)) classes += 1;
  if (/[+/=_-]/.test(token)) classes += 1;
  return classes;
}

function looksLikeCodeOrPath(text, start, end, token) {
  if (UUID_REGEX.test(token)) return true;
  if (PLACEHOLDER_REGEX.test(token)) return true;

  const prefix = text.slice(Math.max(0, start - 16), start);
  const suffix = text.slice(end, Math.min(text.length, end + 8));
  if (/https?:\/\/[^\s]*$/i.test(prefix)) return true;
  if (/(?:\/[\w.-]+){2,}$/.test(prefix + token)) return true;
  if (/\[REDACTED:$/i.test(prefix)) return true;
  if (suffix.startsWith('.mjs') || suffix.startsWith('.ts') || suffix.startsWith('.js')) return true;

  if (/^[a-z]+(?:_[a-z]+){2,}$/.test(token)) return true;
  if (/^[A-Z]+(?:_[A-Z]+){2,}$/.test(token)) return true;
  if (/^[A-Za-z]+$/.test(token) && !/[0-9+/=_-]/.test(token)) return true;
  if (/^(?:example|sample|dummy|placeholder|test|fake|mock|changeme)/i.test(token)) return true;

  return false;
}

function isHighEntropySecret(text, start, end, token, threshold) {
  if (token.length < 20) return false;
  if (looksLikeCodeOrPath(text, start, end, token)) return false;

  const entropy = shannonEntropy(token);
  if (/^[0-9a-fA-F]+$/.test(token)) {
    return token.length >= 48 && entropy >= 3.6;
  }

  const classes = countCharClasses(token);
  const digitCount = (token.match(/[0-9]/g) || []).length;
  return classes >= 3 && digitCount >= 2 && entropy >= threshold;
}

function computeLineCol(text, offset) {
  let line = 1;
  let lastNewline = -1;
  for (let i = 0; i < offset; i += 1) {
    if (text.charCodeAt(i) === 10) {
      line += 1;
      lastNewline = i;
    }
  }
  return { line, column: offset - lastNewline };
}

/**
 * Scrub sensitive tax/accounting PII & credentials locally in RAM, replacing each
 * span with a deterministic reversible numbered token via `VolatileVault`.
 *
 * @param {string} text
 * @param {object} [options]
 * @param {VolatileVault} [options.vault]
 * @param {string[]} [options.customNames=[]]
 * @param {Array<{ start: number, end: number, prefix?: string }>} [options.manualSpans=[]]
 * @param {Array<string|RegExp>} [options.ignorePatterns=[]]
 * @param {string[]} [options.disabledRules=[]]
 * @param {string[]} [options.disabledUiGroups=[]]
 * @param {boolean} [options.includeSecrets=true]
 * @param {boolean} [options.enableEntropy=true]
 * @param {number} [options.entropyThreshold=4.2]
 * @returns {{
 *   redactedText: string,
 *   findings: Array<object>,
 *   hasSensitiveData: boolean,
 *   countsByRule: Record<string, number>,
 *   totalRedacted: number,
 *   vault: VolatileVault,
 * }}
 */
export function scrubText(text, options = {}) {
  const vault = options.vault instanceof VolatileVault ? options.vault : new VolatileVault();
  if (typeof text !== 'string' || text.length === 0) {
    return {
      redactedText: text ?? '',
      findings: [],
      hasSensitiveData: false,
      countsByRule: {},
      totalRedacted: 0,
      vault,
    };
  }

  const {
    customNames = [],
    manualSpans = [],
    ignorePatterns = [],
    disabledRules = [],
    disabledUiGroups = [],
    includeSecrets = true,
    enableEntropy = true,
    entropyThreshold = DEFAULT_ENTROPY_THRESHOLD,
  } = options;

  const disabledRuleSet = new Set(disabledRules);
  const disabledGroupSet = new Set(disabledUiGroups);
  const allowMatchers = compileIgnoreMatchers([...DEFAULT_TAX_ALLOWLIST, ...ignorePatterns]);
  const accepted = [];

  // 1. User click-to-redact manual spans
  for (const span of manualSpans) {
    if (
      !span ||
      !Number.isInteger(span.start) ||
      !Number.isInteger(span.end) ||
      span.start < 0 ||
      span.end > text.length ||
      span.end <= span.start
    ) {
      continue;
    }
    const rawValue = text.slice(span.start, span.end);
    if (!rawValue.trim() || PLACEHOLDER_REGEX.test(rawValue)) continue;
    if (overlapsExisting(span.start, span.end, accepted)) continue;
    const prefix = span.prefix || 'CLIENT';
    accepted.push({
      ruleId: 'PII_MANUAL_REDACTION',
      label: 'Selected Item',
      uiGroup: 'names',
      category: 'pii',
      severity: 'high',
      tokenPrefix: prefix,
      rawValue,
      start: span.start,
      end: span.end,
      length: rawValue.length,
      fingerprint: syncFingerprint(rawValue),
      entropy: Number(shannonEntropy(rawValue).toFixed(3)),
    });
  }

  // 2. Custom session name chips (longest first so "Acme Bakery LLC" matches before "Acme")
  const cleanedCustom = Array.from(
    new Set(
      customNames
        .map((n) => String(n || '').trim())
        .filter((n) => n.length >= 2)
    )
  ).sort((a, b) => b.length - a.length);

  for (const customTerm of cleanedCustom) {
    const escaped = escapeRegExp(customTerm);
    const re = new RegExp(`(?<![\\p{L}\\p{N}])${escaped}(?![\\p{L}\\p{N}])`, 'giu');
    let match;
    while ((match = re.exec(text)) !== null) {
      const rawValue = match[0];
      const start = match.index;
      const end = start + rawValue.length;
      if (PLACEHOLDER_REGEX.test(rawValue)) continue;
      if (overlapsExisting(start, end, accepted)) continue;

      accepted.push({
        ruleId: 'PII_CUSTOM_NAME',
        label: 'Custom Name',
        uiGroup: 'names',
        category: 'pii',
        severity: 'high',
        tokenPrefix: 'CLIENT',
        rawValue,
        start,
        end,
        length: rawValue.length,
        fingerprint: syncFingerprint(rawValue),
        entropy: Number(shannonEntropy(rawValue).toFixed(3)),
      });
    }
  }

  // 3. Ordered high-precision Tax/Accounting PII rules + optional ported secret rules
  const activeRules = includeSecrets
    ? [...TAX_PII_RULES, ...PORTED_SECRET_RULES]
    : [...TAX_PII_RULES];

  const discoveredEntityNames = [];

  for (const rule of activeRules) {
    if (disabledRuleSet.has(rule.id)) continue;
    if (disabledGroupSet.has(rule.uiGroup)) continue;

    rule.pattern.lastIndex = 0;
    let match;
    while ((match = rule.pattern.exec(text)) !== null) {
      const fullMatch = match[0];
      const rawValue = rule.group > 0 ? match[rule.group] : fullMatch;
      if (!rawValue) continue;

      let start = match.index;
      if (rule.group > 0) {
        const innerOffset = fullMatch.lastIndexOf(rawValue);
        if (innerOffset === -1) continue;
        start += innerOffset;
      }
      const trimmedRaw = rawValue.trimEnd();
      const end = start + trimmedRaw.length;
      if (end <= start) continue;

      if (PLACEHOLDER_REGEX.test(trimmedRaw)) continue;
      if (isAllowlisted(trimmedRaw, allowMatchers)) continue;
      if (typeof rule.validate === 'function' && !rule.validate(trimmedRaw, text, start)) continue;
      if (overlapsExisting(start, end, accepted)) continue;

      accepted.push({
        ruleId: rule.id,
        label: rule.label,
        uiGroup: rule.uiGroup,
        category: rule.category,
        severity: rule.severity,
        tokenPrefix: rule.tokenPrefix,
        rawValue: trimmedRaw,
        start,
        end,
        length: trimmedRaw.length,
        fingerprint: syncFingerprint(trimmedRaw),
        entropy: Number(shannonEntropy(trimmedRaw).toFixed(3)),
      });

      if (rule.id === 'PII_CLIENT_NAME') {
        // Strip honorific for secondary mentions like "Jordan Avery" after "Dear Mr. Jordan Avery"
        const bareName = trimmedRaw.replace(/^(?:Mr\.|Mrs\.|Ms\.|Dr\.|Mx\.)\s+/i, '').trim();
        if (bareName.length >= 4 && bareName.includes(' ')) {
          discoveredEntityNames.push(bareName);
        }
      }
    }
  }

  // 3b. Propagate discovered full client names across repeated occurrences in prose
  if (!disabledRuleSet.has('PII_CLIENT_NAME') && !disabledGroupSet.has('names')) {
    const uniqueDiscovered = Array.from(new Set(discoveredEntityNames)).sort((a, b) => b.length - a.length);
    for (const name of uniqueDiscovered) {
      if (isAllowlisted(name, allowMatchers)) continue;
      const re = new RegExp(`(?<![\\p{L}\\p{N}])${escapeRegExp(name)}(?![\\p{L}\\p{N}])`, 'gu');
      let match;
      while ((match = re.exec(text)) !== null) {
        const rawValue = match[0];
        const start = match.index;
        const end = start + rawValue.length;
        if (overlapsExisting(start, end, accepted)) continue;
        accepted.push({
          ruleId: 'PII_CLIENT_NAME',
          label: 'Client Name',
          uiGroup: 'names',
          category: 'pii',
          severity: 'high',
          tokenPrefix: 'CLIENT',
          rawValue,
          start,
          end,
          length: rawValue.length,
          fingerprint: syncFingerprint(rawValue),
          entropy: Number(shannonEntropy(rawValue).toFixed(3)),
        });
      }
    }
  }

  // 4. High-entropy secret detector (ported from secretFirewall.mjs)
  if (
    includeSecrets &&
    enableEntropy &&
    !disabledRuleSet.has('HIGH_ENTROPY_SECRET') &&
    !disabledGroupSet.has('secrets')
  ) {
    const tokenRegex = /(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/=_-]{20,}(?![A-Za-z0-9+/=_-])/g;
    let match;
    while ((match = tokenRegex.exec(text)) !== null) {
      const token = match[0];
      const start = match.index;
      const end = start + token.length;

      if (overlapsExisting(start, end, accepted)) continue;
      if (isAllowlisted(token, allowMatchers)) continue;
      if (!isHighEntropySecret(text, start, end, token, entropyThreshold)) continue;

      accepted.push({
        ruleId: 'HIGH_ENTROPY_SECRET',
        label: 'Secret Token',
        uiGroup: 'secrets',
        category: 'secret',
        severity: 'medium',
        tokenPrefix: 'SECRET',
        rawValue: token,
        start,
        end,
        length: token.length,
        fingerprint: syncFingerprint(token),
        entropy: Number(shannonEntropy(token).toFixed(3)),
      });
    }
  }

  // Sort left-to-right so numbered tokens increment in natural reading order
  accepted.sort((a, b) => a.start - b.start);

  let redactedText = '';
  let cursor = 0;
  const countsByRule = {};

  const findings = accepted.map((span) => {
    const placeholder = vault.getOrCreateToken(span.tokenPrefix, span.rawValue, span.ruleId);
    redactedText += text.slice(cursor, span.start) + placeholder;
    cursor = span.end;
    countsByRule[span.ruleId] = (countsByRule[span.ruleId] ?? 0) + 1;
    const pos = computeLineCol(text, span.start);

    return {
      ruleId: span.ruleId,
      label: span.label,
      uiGroup: span.uiGroup,
      category: span.category,
      severity: span.severity,
      placeholder,
      start: span.start,
      end: span.end,
      line: pos.line,
      column: pos.column,
      length: span.length,
      fingerprint: span.fingerprint,
      entropy: span.entropy,
    };
  });

  redactedText += text.slice(cursor);

  return {
    redactedText,
    findings,
    hasSensitiveData: findings.length > 0,
    countsByRule,
    totalRedacted: findings.length,
    vault,
  };
}

/**
 * Restore placeholders inside an AI reply back to their local RAM values.
 * @param {string} aiDraft
 * @param {VolatileVault} vault
 */
export function restoreText(aiDraft, vault) {
  if (!(vault instanceof VolatileVault)) {
    return { restoredText: aiDraft ?? '', restoredCount: 0, unknownTokens: [] };
  }
  return vault.restore(aiDraft);
}

const SAFE_STATIC_DOC_LABELS = new Set([
  'Pasted Text',
  'Sample W-2 / Client Email (Synthetic)',
]);

/**
 * Sanitize Proof Log documentLabel so raw uploaded filenames (which often contain
 * taxpayer names such as `Doe_John_2026_W2.pdf`) NEVER enter exported proof logs.
 *
 * @param {string} documentLabel
 * @param {string} originalSha256
 * @returns {string}
 */
export function sanitizeProofDocumentLabel(documentLabel, originalSha256 = '') {
  const raw = String(documentLabel || '').trim();
  if (!raw || raw === 'Pasted Text') {
    return 'Pasted Text';
  }
  if (SAFE_STATIC_DOC_LABELS.has(raw)) {
    return raw;
  }
  const hashPrefix = String(originalSha256 || '').slice(0, 8) || '00000000';
  if (/^Uploaded (?:\.[a-z0-9]{1,8}|File) \(sha256:[0-9a-f]{8}\)$/i.test(raw)) {
    return raw;
  }
  const extMatch = raw.match(/\.([a-z0-9]{1,8})$/i);
  if (extMatch) {
    return `Uploaded .${extMatch[1].toLowerCase()} (sha256:${hashPrefix})`;
  }
  return `Uploaded File (sha256:${hashPrefix})`;
}

/**
 * Generate a zero-PII Local SHA-256 Redaction Proof record using Web Crypto SHA-256.
 * Contains ONLY cryptographic hashes, counts, and timestamps — NEVER raw taxpayer data
 * or raw uploaded filenames.
 *
 * @param {string} originalText
 * @param {{ redactedText: string, countsByRule: Record<string, number>, totalRedacted: number }} scrubResult
 * @param {string} [documentLabel='Pasted Text']
 * @returns {Promise<object>}
 */
export async function computeRedactionProof(originalText, scrubResult, documentLabel = 'Pasted Text') {
  const [originalSha256, redactedSha256] = await Promise.all([
    sha256Hex(originalText ?? ''),
    sha256Hex(scrubResult?.redactedText ?? ''),
  ]);

  return {
    timestampUtc: new Date().toISOString(),
    documentLabel: sanitizeProofDocumentLabel(documentLabel, originalSha256),
    originalSha256,
    redactedSha256,
    totalRedacted: Number(scrubResult?.totalRedacted ?? 0),
    countsByRule: { ...(scrubResult?.countsByRule ?? {}) },
    engineVersion: ENGINE_VERSION,
  };
}
