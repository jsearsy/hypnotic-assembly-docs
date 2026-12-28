/**
 * Strict RAM-Only Volatile Token Vault for TaxSafe Local.
 *
 * Security Invariant:
 * - Holds original raw values <-> reversible numbered placeholders (`[CLIENT_1]`, `[SSN_1]`, etc.)
 *   STRICTLY in JavaScript heap memory (`Map`).
 * - NEVER reads or writes `localStorage`, `sessionStorage`, `IndexedDB`, cookies, or URL hashes.
 * - Closing/refreshing the tab or calling `wipe()` destroys every reference immediately.
 */

const TOKEN_PATTERN = /\\?\[([A-Za-z]+)(?:\\?[_ -])(\d+)\\?\]/g;
const KNOWN_TOKEN_PREFIXES = new Set([
  'CLIENT',
  'SSN',
  'EIN',
  'ITIN',
  'PTIN',
  'ROUTING',
  'BANK',
  'DOB',
  'EMAIL',
  'PHONE',
  'ADDR',
  'SECRET',
  'ITEM',
]);

export class VolatileVault {
  #rawToToken = new Map();
  #tokenToEntry = new Map();
  #prefixCounters = new Map();
  #preferredLookup = null;
  #wipedAt = null;

  /**
   * Create a fresh RAM-only VolatileVault that prefers reusing existing token numbers
   * from `previousVault` for exact `(prefix, rawValue)` matches, without carrying over
   * stale or partial keystroke fragments. Always call `finalizeCleanPass()` on the new
   * vault and `previousVault.wipe()` once the scrub pass completes.
   *
   * @param {VolatileVault | null | undefined} previousVault
   * @returns {VolatileVault}
   */
  static createCleanSuccessor(previousVault) {
    const next = new VolatileVault();
    if (previousVault instanceof VolatileVault && previousVault.#rawToToken.size > 0) {
      next.#preferredLookup = new Map(previousVault.#rawToToken);
    }
    return next;
  }

  /**
   * Drop the temporary preferred-token map after a clean rebuild pass so zero
   * unreferenced raw keys linger in memory.
   */
  finalizeCleanPass() {
    if (this.#preferredLookup) {
      this.#preferredLookup.clear();
      this.#preferredLookup = null;
    }
  }

  /**
   * Assign or retrieve a deterministic per-session placeholder token for a raw sensitive value.
   * Identical `(prefix, rawValue)` pairs reuse the same numbered token within a session.
   *
   * @param {string} prefix - e.g. 'CLIENT', 'SSN', 'EIN', 'ITIN', 'PTIN', 'ROUTING', 'BANK', 'DOB', 'EMAIL', 'PHONE', 'ADDR', 'SECRET'
   * @param {string} rawValue
   * @param {string} [ruleId]
   * @returns {string} Placeholder token like `[SSN_1]`
   */
  getOrCreateToken(prefix, rawValue, ruleId = 'CUSTOM') {
    const cleanPrefix = String(prefix || 'ITEM').toUpperCase().replace(/[^A-Z]/g, '') || 'ITEM';
    const normalizedLookup =
      cleanPrefix === 'CLIENT' || cleanPrefix === 'EMAIL'
        ? `${cleanPrefix}::${rawValue.trim().toLowerCase()}`
        : `${cleanPrefix}::${rawValue}`;

    const existing = this.#rawToToken.get(normalizedLookup);
    if (existing) {
      return existing;
    }

    let token = null;
    const preferred = this.#preferredLookup?.get(normalizedLookup);
    if (preferred && !this.#tokenToEntry.has(preferred)) {
      const m = preferred.match(/^\[([A-Z]+)_(\d+)\]$/);
      if (m && m[1] === cleanPrefix) {
        const prefNum = Number(m[2]);
        token = preferred;
        const curMax = this.#prefixCounters.get(cleanPrefix) ?? 0;
        if (prefNum > curMax) {
          this.#prefixCounters.set(cleanPrefix, prefNum);
        }
      }
    }

    if (!token) {
      let nextNum = (this.#prefixCounters.get(cleanPrefix) ?? 0) + 1;
      while (this.#tokenToEntry.has(`[${cleanPrefix}_${nextNum}]`)) {
        nextNum += 1;
      }
      this.#prefixCounters.set(cleanPrefix, nextNum);
      token = `[${cleanPrefix}_${nextNum}]`;
    }

    this.#rawToToken.set(normalizedLookup, token);
    this.#tokenToEntry.set(token, {
      token,
      prefix: cleanPrefix,
      ruleId,
      rawValue,
      length: rawValue.length,
    });
    this.#wipedAt = null;
    return token;
  }

  /**
   * Restore all known placeholders in an AI-generated reply back to their original local values.
   * Tolerates common LLM formatting drift (`[Client_1]`, `[ssn_1]`, `[CLIENT 2]`,
   * `[CLIENT-2]`, Markdown-escaped `\[EIN\_1\]`) by normalizing to `[PREFIX_N]`.
   * Operates 100% in memory.
   *
   * @param {string} aiDraft
   * @returns {{ restoredText: string, restoredCount: number, unknownTokens: string[] }}
   */
  restore(aiDraft) {
    if (typeof aiDraft !== 'string' || aiDraft.length === 0) {
      return { restoredText: aiDraft ?? '', restoredCount: 0, unknownTokens: [] };
    }

    let restoredCount = 0;
    const unknownSet = new Set();

    const restoredText = aiDraft.replace(TOKEN_PATTERN, (fullToken, rawPrefix, num) => {
      const upperPrefix = String(rawPrefix).toUpperCase();
      const canonical = `[${upperPrefix}_${num}]`;
      const entry = this.#tokenToEntry.get(canonical);
      if (entry) {
        restoredCount += 1;
        return entry.rawValue;
      }
      // Report unknown redaction placeholders while ignoring unrelated prose like `[Section 1]`
      if (fullToken.includes('_') || KNOWN_TOKEN_PREFIXES.has(upperPrefix)) {
        unknownSet.add(fullToken);
      }
      return fullToken;
    });

    return {
      restoredText,
      restoredCount,
      unknownTokens: Array.from(unknownSet),
    };
  }

  /**
   * Immediately zero out and clear all in-memory sensitive mappings.
   */
  wipe() {
    for (const entry of this.#tokenToEntry.values()) {
      entry.rawValue = '';
    }
    this.#rawToToken.clear();
    this.#tokenToEntry.clear();
    this.#prefixCounters.clear();
    if (this.#preferredLookup) {
      this.#preferredLookup.clear();
      this.#preferredLookup = null;
    }
    this.#wipedAt = new Date().toISOString();
  }

  /**
   * Check whether the vault currently holds any sensitive mappings.
   * @returns {number}
   */
  get size() {
    return this.#tokenToEntry.size;
  }

  /**
   * Timestamp of the most recent wipe(), if any.
   * @returns {string|null}
   */
  get wipedAt() {
    return this.#wipedAt;
  }

  /**
   * Return safe metadata (tokens, prefixes, ruleIds, char lengths — NO raw values).
   * Safe for UI counters and audit logs.
   */
  getSafeSummary() {
    const countsByPrefix = {};
    const tokens = [];
    for (const entry of this.#tokenToEntry.values()) {
      countsByPrefix[entry.prefix] = (countsByPrefix[entry.prefix] ?? 0) + 1;
      tokens.push({
        token: entry.token,
        prefix: entry.prefix,
        ruleId: entry.ruleId,
        length: entry.length,
      });
    }
    return {
      totalUnique: this.#tokenToEntry.size,
      countsByPrefix,
      tokens,
    };
  }

  /**
   * Local-only in-RAM lookup for UI inspection (never exported or persisted).
   * @param {string} token
   * @returns {string|null}
   */
  peekLocalValue(token) {
    return this.#tokenToEntry.get(token)?.rawValue ?? null;
  }
}
