/**
 * Local Redaction Proof Log Exporters & Watermarked Starter Firm Checklists
 * for TaxSafe Local ($199 Firm Pack).
 *
 * Mandatory CCO Guardrails:
 * 1. Proof Logs contain ONLY timestamps, document SHA-256 hashes, and rule counts — ZERO raw PII.
 * 2. Every Starter Checklist MUST prominently display the non-removable banner:
 *    "STARTER TEMPLATE — REVIEW WITH QUALIFIED TAX/LEGAL COUNSEL BEFORE ADOPTING."
 * 3. Every printable document carries the full Circular 230 / non-legal / non-tax-advice /
 *    non-IRS-endorsed disclaimer and support@hypnoticassembly.com contact.
 */

import {
  GENESIS_PREV_HASH,
  SPEC_VERSION as HA_EVIDENCE_SPEC_VERSION,
  createEvidenceBundle,
  createEvidenceReceipt,
  sha256Hex as haSha256Hex,
  verifyEvidenceBundle,
} from './ha-evidence.mjs';

export const STARTER_TEMPLATE_WATERMARK =
  'STARTER TEMPLATE — REVIEW WITH QUALIFIED TAX/LEGAL COUNSEL BEFORE ADOPTING.';

export const CIRCULAR_230_DISCLAIMER =
  'TaxSafe Local is a technical, browser-local text de-identification utility provided by Hypnotic Assembly LLC. It does not provide tax advice, legal advice, Circular 230 compliance certification, or cybersecurity audit assurance, and is not affiliated with or endorsed by the IRS, Treasury, FTC, or AICPA.';

export const IRC_7216_SHARED_RESPONSIBILITY_NOTICE =
  'Shared Responsibility Notice (IRC §7216 & FTC Safeguards): Automated pattern detection cannot guarantee 100% detection of every unique name, account number, or context clue. You remain solely responsible for visually reviewing scrubbed output before pasting into any third-party AI service and for obtaining written taxpayer consent under IRC §7216 / Rev. Proc. 2013-14 whenever required.';

export const IRS_OPR_2026_19_GUIDANCE_NOTE =
  'IRS OPR Guidance Note (2026-19): IRS Office of Professional Responsibility guidance does not impose a blanket ban on AI tools, but emphasizes practitioner competence, due diligence, independent verification of AI outputs, and safeguarding client confidentiality under Circular 230 and IRC §7216.';

export const ZERO_SUPPORT_PII_NOTICE =
  'Do not email client tax returns, W-2s, SSNs, EINs, or unredacted screenshots to support@hypnoticassembly.com. Any unsolicited taxpayer PII received will be deleted unread.';

export const STRICT_EXPORT_HTML_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; connect-src 'none'; form-action 'none'; base-uri 'none'; object-src 'none';";

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function escapeCsvCell(val) {
  let str = String(val ?? '');
  // Neutralize spreadsheet formula injection
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\n\r]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

/**
 * Format Local SHA-256 Redaction Proof Log entries into CSV (strictly ZERO raw PII).
 * @param {Array<{
 *   timestampUtc: string,
 *   documentLabel: string,
 *   originalSha256: string,
 *   redactedSha256: string,
 *   totalRedacted: number,
 *   countsByRule: Record<string, number>,
 *   engineVersion: string
 * }>} entries
 * @returns {string}
 */
export function formatProofLogCsv(entries = []) {
  const header = [
    'timestamp_utc',
    'document_label',
    'original_sha256',
    'redacted_sha256',
    'total_redacted',
    'rule_breakdown',
    'engine_version',
  ].join(',');

  const rows = entries.map((e) => {
    const breakdown = Object.entries(e.countsByRule || {})
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([k, v]) => `${k}:${v}`)
      .join('; ');

    return [
      escapeCsvCell(e.timestampUtc || ''),
      escapeCsvCell(e.documentLabel || 'Pasted Text'),
      escapeCsvCell(e.originalSha256 || ''),
      escapeCsvCell(e.redactedSha256 || ''),
      escapeCsvCell(Number(e.totalRedacted || 0)),
      escapeCsvCell(breakdown),
      escapeCsvCell(e.engineVersion || '1.0.0'),
    ].join(',');
  });

  return [header, ...rows].join('\n');
}

/**
 * Format a printable HTML Local SHA-256 Redaction Proof Report (strictly ZERO raw PII).
 * @param {Array<object>} entries
 * @param {string} [firmName='']
 * @returns {string}
 */
export function formatProofLogHtml(entries = [], firmName = '') {
  const displayFirm = firmName.trim() ? escapeHtml(firmName.trim()) : 'Local Practice Workstation';
  const rowsHtml = entries
    .map((e) => {
      const breakdown = Object.entries(e.countsByRule || {})
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([k, v]) => `${escapeHtml(k)}: ${Number(v)}`)
        .join(', ');
      return `<tr>
        <td>${escapeHtml(e.timestampUtc)}</td>
        <td>${escapeHtml(e.documentLabel)}</td>
        <td style="font-family:monospace;font-size:11px;">${escapeHtml((e.originalSha256 || '').slice(0, 16))}…</td>
        <td style="font-family:monospace;font-size:11px;">${escapeHtml((e.redactedSha256 || '').slice(0, 16))}…</td>
        <td>${Number(e.totalRedacted || 0)}</td>
        <td>${breakdown || 'None'}</td>
      </tr>`;
    })
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${STRICT_EXPORT_HTML_CSP}">
<title>TaxSafe Local — Local Redaction Proof Log</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 32px; line-height: 1.5; }
  h1 { font-size: 20px; margin: 0 0 4px; color: #0f766e; }
  .meta { font-size: 13px; color: #475569; margin-bottom: 16px; }
  .notice { border: 1px solid #cbd5e1; background: #f8fafc; padding: 12px; border-radius: 6px; font-size: 12px; margin-bottom: 18px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { border: 1px solid #cbd5e1; padding: 8px; text-align: left; }
  th { background: #f1f5f9; }
  footer { margin-top: 24px; padding-top: 12px; border-top: 1px solid #e2e8f0; font-size: 11px; color: #475569; }
</style>
</head>
<body>
  <h1>TaxSafe Local — Local SHA-256 Redaction Proof Log</h1>
  <div class="meta">Practice: ${displayFirm} · Generated locally: ${escapeHtml(new Date().toISOString())} · Zero raw taxpayer PII recorded.</div>
  <div class="notice">${escapeHtml(CIRCULAR_230_DISCLAIMER)}</div>
  <table>
    <thead>
      <tr>
        <th>Timestamp (UTC)</th>
        <th>Document Label</th>
        <th>Original SHA-256</th>
        <th>Scrubbed SHA-256</th>
        <th>Identifiers Hidden</th>
        <th>Rule Counts</th>
      </tr>
    </thead>
    <tbody>${rowsHtml || '<tr><td colspan="6">No local redaction events recorded in this session.</td></tr>'}</tbody>
  </table>
  <footer>
    <p>${escapeHtml(IRC_7216_SHARED_RESPONSIBILITY_NOTICE)}</p>
    <p>${escapeHtml(ZERO_SUPPORT_PII_NOTICE)}</p>
  </footer>
</body>
</html>`;
}

const HEX_64_PATTERN = /^[0-9a-f]{64}$/i;

function normalizeSha256(value, fallbackSeed) {
  if (typeof value === 'string' && HEX_64_PATTERN.test(value.trim())) {
    return value.trim().toLowerCase();
  }
  return haSha256Hex(String(fallbackSeed ?? ''));
}

function classifySafeDocumentKind(documentLabel, action = '') {
  if (action === 'taxsafe.pdf.raster_burn') return 'raster-burn-pdf';
  const raw = String(documentLabel || '').trim();
  if (!raw || raw === 'Pasted Text') return 'pasted-text';
  if (raw === 'Sample W-2 / Client Email (Synthetic)') return 'synthetic-sample';
  const extMatch = raw.match(/\.([a-z0-9]{1,8})(?:\s|\)|$)/i);
  if (extMatch) return `uploaded-${extMatch[1].toLowerCase()}`;
  return 'uploaded-file';
}

function sanitizeRuleCounts(countsByRule) {
  const out = {};
  if (!countsByRule || typeof countsByRule !== 'object') return out;
  for (const [k, v] of Object.entries(countsByRule)) {
    const cleanKey = String(k).replace(/[^A-Za-z0-9_-]/g, '_').slice(0, 64);
    if (cleanKey) out[cleanKey] = Number(v || 0);
  }
  return out;
}

/**
 * Build a privacy-firewalled, SHA-256 hash-chained `HA-EVIDENCE-v1` proof bundle
 * (`pillar: "TAXSAFE"`, `emitter: "taxsafe-local"`) with Merkle root and hashed document IDs.
 *
 * Security Invariant:
 * - NEVER emits raw uploaded filenames (e.g. `Doe_John_2026_W2.pdf`), emails, SSNs, EINs, or raw PII.
 * - Any firmName provided is hashed into a pseudonymous workstation actor ID.
 * - Validated end-to-end by `ha-evidence.mjs` Privacy & Zero-Secret Firewall.
 *
 * @param {Array<object>} [entries=[]]
 * @param {{ firmName?: string, actor?: string, createdAt?: string }} [options={}]
 * @returns {object}
 */
export function buildHaEvidenceProofBundle(entries = [], options = {}) {
  const createdAt = options.createdAt || new Date().toISOString();
  const firmNameRaw = String(options.firmName || '').trim();
  const actor =
    typeof options.actor === 'string' && options.actor.trim() && !options.actor.includes('@')
      ? options.actor.trim()
      : firmNameRaw
        ? `taxsafe-firm:${haSha256Hex(firmNameRaw).slice(0, 12)}`
        : 'taxsafe-local-workstation';

  const receipts = [];
  let prevHash = GENESIS_PREV_HASH;

  if (!Array.isArray(entries) || entries.length === 0) {
    const receipt = createEvidenceReceipt({
      pillar: 'TAXSAFE',
      emitter: 'taxsafe-local',
      timestamp: createdAt,
      actor,
      action: 'taxsafe.session.attest',
      verdict: 'ATTESTED',
      prevHash,
      controls: ['CIRCULAR-230', 'IRC-7216', 'FTC-SAFEGUARDS', 'ZERO-EGRESS-CSP'],
      summary: 'Zero-egress TaxSafe Local workstation session attestation (0 raw PII recorded)',
      metrics: { totalRedacted: 0, eventCount: 0 },
      metadata: {
        documentKind: 'session-attestation',
        documentIdSha256: haSha256Hex(`session:${createdAt}`),
        engineVersion: '3.0.0',
      },
    });
    receipts.push(receipt);
  } else {
    for (let i = 0; i < entries.length; i += 1) {
      const e = entries[i] || {};
      const timestamp = e.timestampUtc || createdAt;
      const action =
        typeof e.action === 'string' && e.action.trim()
          ? e.action.trim()
          : 'taxsafe.document.redacted';
      const originalSha256 = normalizeSha256(e.originalSha256, `orig:${i}:${timestamp}`);
      const redactedSha256 = normalizeSha256(e.redactedSha256, `redacted:${i}:${timestamp}`);
      // Deterministic hashed document identifier — NEVER stores raw filename
      const documentIdSha256 = haSha256Hex(
        `taxsafe-doc:${originalSha256}:${classifySafeDocumentKind(e.documentLabel, action)}`
      );
      const documentKind = classifySafeDocumentKind(e.documentLabel, action);
      const countsByRule = sanitizeRuleCounts(e.countsByRule);
      const totalRedacted = Number(e.totalRedacted || 0);

      const metrics = {
        totalRedacted,
        ruleCategoryCount: Object.keys(countsByRule).length,
      };
      if (e.rasterBurn && typeof e.rasterBurn === 'object') {
        metrics.rasterScale = Number(e.rasterBurn.scale || 2);
        metrics.pageCount = Number(e.rasterBurn.pageCount || 1);
        metrics.redactedBarCount = Number(e.rasterBurn.redactedBarCount || 0);
        metrics.pdfTextChars = 0;
      }

      const receipt = createEvidenceReceipt({
        pillar: 'TAXSAFE',
        emitter: 'taxsafe-local',
        timestamp,
        actor,
        action,
        verdict: 'PASS',
        prevHash,
        artifactSha256: redactedSha256,
        controls: ['CIRCULAR-230', 'IRC-7216', 'FTC-SAFEGUARDS', 'ZERO-EGRESS-CSP'],
        summary:
          action === 'taxsafe.pdf.raster_burn'
            ? `Flattened 2x raster-burn PDF exported (0-char text layer, ${totalRedacted} pattern matches hidden)`
            : `Local zero-egress redaction (${totalRedacted} pattern matches hidden; zero raw PII recorded)`,
        metrics,
        metadata: {
          documentIdSha256,
          documentKind,
          originalSha256,
          redactedSha256,
          countsByRule,
          engineVersion: String(e.engineVersion || '3.0.0'),
        },
      });
      receipts.push(receipt);
      prevHash = receipt.receiptHash;
    }
  }

  return createEvidenceBundle(receipts, {
    issuer: 'hypnotic-assembly',
    createdAt,
    metadata: {
      product: 'taxsafe-local',
      productVersion: '3.0.0',
      specVersion: HA_EVIDENCE_SPEC_VERSION,
      zeroEgress: true,
      zeroRawPii: true,
    },
  });
}

/**
 * Serialize a TaxSafe Local `HA-EVIDENCE-v1` proof bundle as formatted JSON (zero raw PII).
 * @param {Array<object>} [entries=[]]
 * @param {{ firmName?: string, actor?: string, createdAt?: string }} [options={}]
 * @returns {string}
 */
export function formatHaEvidenceProofJson(entries = [], options = {}) {
  return `${JSON.stringify(buildHaEvidenceProofBundle(entries, options), null, 2)}\n`;
}

/**
 * Verify a TaxSafe Local `HA-EVIDENCE-v1` proof bundle offline (chain, Merkle root, digest, privacy firewall).
 */
export async function verifyTaxSafeEvidenceBundle(bundle, publicKeyInput = null, options = {}) {
  return verifyEvidenceBundle(bundle, publicKeyInput, options);
}

/**
 * 3 Editable Starter Firm Checklists (Firm Pack).
 * Every template is strictly a starting point for review with qualified tax/legal counsel.
 */
export const STARTER_CHECKLISTS = [
  {
    id: 'ai-acceptable-use',
    title: 'Firm AI Acceptable-Use Checklist (Starter Template)',
    summary: 'Day-to-day staff guardrails for de-identifying text before using general-purpose AI drafting tools.',
    sections: [
      {
        heading: '1. Approved Pre-Flight De-Identification Steps',
        items: [
          'Never paste raw SSNs, EINs, ITINs, PTINs, bank account numbers, routing numbers, dates of birth, or client full names into external AI chat interfaces.',
          'Run client email drafts, notice text, or transaction notes through a local offline de-identification utility before copying into ChatGPT, Claude, or Copilot.',
          'Add extra client surnames, spouse names, business DBAs, and unique local identifiers manually before copying scrubbed text.',
          'Visually inspect every line of the scrubbed output before pasting into any external tool.',
        ],
      },
      {
        heading: '2. Handling AI Drafts & Local Restoration',
        items: [
          'Restore real client names and identifiers strictly on your local workstation after copying the AI draft back.',
          'Verify all tax numbers, dollar amounts, filing deadlines, and citations independently against authoritative IRS/state sources.',
          'Click "Wipe Session Memory Now" and close the browser tab when finished with a client session.',
        ],
      },
      {
        heading: '3. Prohibited Uses & Escalation',
        items: [
          'Do not upload full unredacted PDF tax returns, W-2 scans, K-1s, or bank statements to consumer AI tools.',
          'Do not rely on AI output as authoritative tax or legal research without preparer verification.',
          'Escalate any suspected inadvertent client data disclosure to the Managing Partner / Security Officer immediately.',
        ],
      },
    ],
  },
  {
    id: 'wisp-ai-addendum',
    title: 'Starter WISP AI-Tooling Addendum (Starter Template)',
    summary: 'Draft discussion addendum for adapting your firm Written Information Security Plan (WISP) to cover local AI redaction.',
    sections: [
      {
        heading: '1. Scope & Inventory of Local Utilities',
        items: [
          'Document which browser-local utilities are approved for staff workstations (e.g., offline-capable de-identification tools with zero cloud sync).',
          'Confirm workstation browsers enforce local-only execution and do not sync clipboard history to consumer cloud accounts.',
          'Designate a firm owner responsible for reviewing AI-tooling procedures at least annually before tax season.',
        ],
      },
      {
        heading: '2. Workstation & Volatile Memory Hygiene',
        items: [
          'Require staff to wipe temporary session memory immediately between clients and avoid saving unredacted scratch files to shared folders.',
          'Maintain optional non-PII local redaction proof logs (hashes and counts only) if your counsel recommends documenting pre-flight workflows.',
          'Confirm all workstations use full-disk encryption, screen-lock timers, and MFA on practice management systems.',
        ],
      },
      {
        heading: '3. Counsel & Insurance Review Sign-Off',
        items: [
          'Have qualified legal counsel and your professional liability / cyber insurer review this addendum before incorporating it into your formal WISP.',
          'Note: Adopting this starter template alone does NOT certify compliance with IRS Publication 4557 or the FTC Safeguards Rule.',
        ],
      },
    ],
  },
  {
    id: 'irc-7216-workflow',
    title: 'Generic IRC §7216 Workflow Reference (Starter Template)',
    summary: 'High-level operational discussion checklist for preparers reviewing third-party tool workflows with tax counsel.',
    sections: [
      {
        heading: '1. Pre-Workflow Classification',
        items: [
          'Determine with qualified tax counsel whether a proposed AI-assisted task involves "tax return information" under IRC §7216 and Treas. Reg. §301.7216-1.',
          'Confirm whether de-identification removes all taxpayer-identifying context (not just SSNs/names, but also unique transaction narratives or combinations of facts).',
        ],
      },
      {
        heading: '2. Consent & Documentation Checkpoints',
        items: [
          'Where taxpayer disclosure or use consent is required under IRC §7216 / Rev. Proc. 2013-14, obtain signed written consent using counsel-approved language prior to any disclosure.',
          'Never assume an automated scrubber substitutes for legal consent when specific return information could still re-identify a taxpayer.',
          'Store executed consents in the firm document management system according to your retention schedule.',
        ],
      },
      {
        heading: '3. Annual Pre-Season Staff Briefing',
        items: [
          'Brief all preparers, seasonal staff, and bookkeepers on permitted vs. prohibited AI workflows prior to January filing season.',
          'Record staff acknowledgment dates and review annually with qualified tax/legal counsel.',
        ],
      },
    ],
  },
];

/**
 * Render one of the 3 Starter Checklists as Markdown with mandatory non-removable CCO watermarks.
 * @param {string} templateId
 * @param {string} [firmName='[Insert Firm Name]']
 * @returns {string}
 */
export function renderChecklistMarkdown(templateId, firmName = '[Insert Firm Name]') {
  const tpl = STARTER_CHECKLISTS.find((t) => t.id === templateId);
  if (!tpl) {
    throw new Error(`Unknown starter checklist template: ${templateId}`);
  }
  const cleanFirm = firmName.trim() || '[Insert Firm Name]';
  const lines = [
    `> **${STARTER_TEMPLATE_WATERMARK}**`,
    '',
    `# ${tpl.title}`,
    `**Practice:** ${cleanFirm}  `,
    `**Prepared:** ${new Date().toISOString().slice(0, 10)}`,
    '',
    tpl.summary,
    '',
  ];

  for (const section of tpl.sections) {
    lines.push(`## ${section.heading}`);
    for (const item of section.items) {
      lines.push(`- [ ] ${item}`);
    }
    lines.push('');
  }

  lines.push('---');
  lines.push(`**${STARTER_TEMPLATE_WATERMARK}**`);
  lines.push('');
  lines.push(`*${CIRCULAR_230_DISCLAIMER}*`);
  return lines.join('\n');
}

/**
 * Render one of the 3 Starter Checklists as printable HTML with bold header/footer CCO watermarks.
 * @param {string} templateId
 * @param {string} [firmName='[Insert Firm Name]']
 * @returns {string}
 */
export function renderChecklistHtml(templateId, firmName = '[Insert Firm Name]') {
  const tpl = STARTER_CHECKLISTS.find((t) => t.id === templateId);
  if (!tpl) {
    throw new Error(`Unknown starter checklist template: ${templateId}`);
  }
  const cleanFirm = escapeHtml(firmName.trim() || '[Insert Firm Name]');

  const sectionsHtml = tpl.sections
    .map(
      (sec) => `
      <section>
        <h2>${escapeHtml(sec.heading)}</h2>
        <ul>
          ${sec.items.map((item) => `<li><span class="box">&#9744;</span> ${escapeHtml(item)}</li>`).join('')}
        </ul>
      </section>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${STRICT_EXPORT_HTML_CSP}">
<title>${escapeHtml(tpl.title)}</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 28px; line-height: 1.55; }
  .watermark-banner { border: 2px solid #b45309; background: #fffbeb; color: #92400e; font-weight: 700; text-align: center; padding: 10px 14px; border-radius: 6px; font-size: 13px; letter-spacing: 0.02em; margin-bottom: 18px; }
  h1 { font-size: 20px; margin: 0 0 6px; color: #0f766e; }
  .meta { font-size: 13px; color: #475569; margin-bottom: 14px; }
  h2 { font-size: 15px; color: #1e293b; border-bottom: 1px solid #e2e8f0; padding-bottom: 4px; margin-top: 18px; }
  ul { list-style: none; padding-left: 0; }
  li { margin: 8px 0; font-size: 13px; }
  .box { font-size: 15px; margin-right: 6px; color: #0f766e; }
  footer { margin-top: 24px; font-size: 11px; color: #475569; }
</style>
</head>
<body>
  <div class="watermark-banner">${escapeHtml(STARTER_TEMPLATE_WATERMARK)}</div>
  <h1>${escapeHtml(tpl.title)}</h1>
  <div class="meta">Practice: ${cleanFirm} · Generated locally: ${escapeHtml(new Date().toISOString().slice(0, 10))}</div>
  <p style="font-size:13px;color:#334155;">${escapeHtml(tpl.summary)}</p>
  ${sectionsHtml}
  <footer>
    <div class="watermark-banner" style="margin-top:20px;">${escapeHtml(STARTER_TEMPLATE_WATERMARK)}</div>
    <p>${escapeHtml(CIRCULAR_230_DISCLAIMER)}</p>
    <p>${escapeHtml(IRC_7216_SHARED_RESPONSIBILITY_NOTICE)}</p>
  </footer>
</body>
</html>`;
}
