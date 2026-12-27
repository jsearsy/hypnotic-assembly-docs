/**
 * Strict RAM-Only Volatile Token Vault for TaxSafe Local.
 *
 * Security Invariant:
 * - Holds original raw values <-> reversible numbered placeholders (`[CLIENT_1]`, `[SSN_1]`, etc.)
 *   STRICTLY in JavaScript heap memory (`Map`).
 * - NEVER reads or writes `localStorage`, `sessionStorage`, `IndexedDB`, cookies, or URL hashes.
 * - Closing/refreshing the tab or calling `wipe()` destroys every reference immediately.
 */

const TOKEN_PATTERN = /\[([A-Z]+)_(\d+)\]/g;

export class VolatileVault {
  #rawToToken = new Map();
  #tokenToEntry = new Map();
  #prefixCounters = new Map();
  #wipedAt = null;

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

    const nextNum = (this.#prefixCounters.get(cleanPrefix) ?? 0) + 1;
    this.#prefixCounters.set(cleanPrefix, nextNum);

    const token = `[${cleanPrefix}_${nextNum}]`;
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

    const restoredText = aiDraft.replace(TOKEN_PATTERN, (fullToken) => {
      const entry = this.#tokenToEntry.get(fullToken);
      if (entry) {
        restoredCount += 1;
        return entry.rawValue;
      }
      unknownSet.add(fullToken);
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
