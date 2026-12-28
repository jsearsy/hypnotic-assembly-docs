/**
 * TaxSafe Local — Browser UI Controller (100% Local, Zero Network Calls).
 *
 * Storage Invariant:
 * - Raw input text, scrubbed output, custom session names, and `VolatileVault` mappings
 *   stay STRICTLY in RAM and are NEVER written to localStorage, sessionStorage, IndexedDB,
 *   cookies, or URL fragments.
 * - Only non-sensitive UI preferences (category checkboxes, optional firm display name,
 *   and signed license key) may persist in localStorage (`taxsafe_prefs_v1`).
 */

import {
  SAMPLE_CLIENT_EMAIL,
  computeRedactionProof,
  restoreText,
  scrubText,
} from './lib/redactorEngine.mjs';
import { VolatileVault } from './lib/volatileVault.mjs';
import { parseLocalFile } from './lib/fileParsers.mjs';
import {
  extractPdfTextChars,
  renderRedactedPagesToRasterPdf,
} from './lib/pdfRasterBurn.mjs';
import { verifyFirmLicenseKey } from './lib/licenseOffline.mjs';
import {
  STARTER_CHECKLISTS,
  STARTER_TEMPLATE_WATERMARK,
  formatHaEvidenceProofJson,
  formatProofLogCsv,
  formatProofLogHtml,
  renderChecklistHtml,
  renderChecklistMarkdown,
} from './lib/exports.mjs';

const PREFS_STORAGE_KEY = 'taxsafe_prefs_v1';

// Set to your live Paddle Merchant of Record checkout link once Hypnotic Assembly LLC activates (Jan 3, 2027).
// Keeping this empty pre-launch opens a 100% offline pre-launch purchase info modal with zero external URLs.
const FIRM_PACK_CHECKOUT_URL = '';

const SCRUB_DEBOUNCE_MS = 250;

// Strict RAM-only state (destroyed on wipe() or tab close)
const state = {
  vault: new VolatileVault(),
  customNames: [],
  lastResult: null,
  lastDocumentLabel: 'Pasted Text',
  batchModeActive: false,
  batchDocs: [],
  scrubDebounceTimer: null,
  proofEntries: [],
  firmUnlocked: false,
  firmClaims: null,
  deferredInstallPrompt: null,
};

// DOM references
const el = {
  airplanePill: document.getElementById('airplanePill'),
  airplanePillText: document.getElementById('airplanePillText'),
  airplaneTooltip: document.getElementById('airplaneTooltip'),
  installPwaBtn: document.getElementById('installPwaBtn'),
  wipeTopBtn: document.getElementById('wipeTopBtn'),
  wipeStep3Btn: document.getElementById('wipeStep3Btn'),
  ccoBanner: document.getElementById('ccoBanner'),
  dismissCcoBannerBtn: document.getElementById('dismissCcoBannerBtn'),
  trySampleBtn: document.getElementById('trySampleBtn'),
  dropZone: document.getElementById('dropZone'),
  fileInput: document.getElementById('fileInput'),
  fileNotice: document.getElementById('fileNotice'),
  rawInput: document.getElementById('rawInput'),
  customNameInput: document.getElementById('customNameInput'),
  addCustomNameBtn: document.getElementById('addCustomNameBtn'),
  customChipsList: document.getElementById('customChipsList'),
  highlightPreview: document.getElementById('highlightPreview'),
  safeOutput: document.getElementById('safeOutput'),
  verifyPill: document.getElementById('verifyPill'),
  copySafeBtn: document.getElementById('copySafeBtn'),
  exportRasterPdfBtn: document.getElementById('exportRasterPdfBtn'),
  rasterPdfStatus: document.getElementById('rasterPdfStatus'),
  sessionVaultCount: document.getElementById('sessionVaultCount'),
  tokenSummaryText: document.getElementById('tokenSummaryText'),
  tokenChipsList: document.getElementById('tokenChipsList'),
  aiReplyInput: document.getElementById('aiReplyInput'),
  restoredOutput: document.getElementById('restoredOutput'),
  restoreBtn: document.getElementById('restoreBtn'),
  copyRestoredBtn: document.getElementById('copyRestoredBtn'),
  restoreStatus: document.getElementById('restoreStatus'),
  firmPackBadge: document.getElementById('firmPackBadge'),
  buyFirmPackBtn: document.getElementById('buyFirmPackBtn'),
  buyFirmPackNote: document.getElementById('buyFirmPackNote'),
  firmToolsGrid: document.getElementById('firmToolsGrid'),
  licenseKeyInput: document.getElementById('licenseKeyInput'),
  firmNameInput: document.getElementById('firmNameInput'),
  unlockFirmBtn: document.getElementById('unlockFirmBtn'),
  clearLicenseBtn: document.getElementById('clearLicenseBtn'),
  licenseStatusMsg: document.getElementById('licenseStatusMsg'),
  batchFileInput: document.getElementById('batchFileInput'),
  batchSummary: document.getElementById('batchSummary'),
  proofLogCount: document.getElementById('proofLogCount'),
  exportProofCsvBtn: document.getElementById('exportProofCsvBtn'),
  printProofBtn: document.getElementById('printProofBtn'),
  exportHaEvidenceBtn: document.getElementById('exportHaEvidenceBtn'),
  modalBackdrop: document.getElementById('modalBackdrop'),
  modalTitle: document.getElementById('modalTitle'),
  modalWatermark: document.getElementById('modalWatermark'),
  modalBody: document.getElementById('modalBody'),
  modalActions: document.getElementById('modalActions'),
  modalCloseBtn: document.getElementById('modalCloseBtn'),
  privacyLink: document.getElementById('privacyLink'),
  eulaLink: document.getElementById('eulaLink'),
  toast: document.getElementById('toast'),
};

function showToast(msg) {
  el.toast.textContent = msg;
  el.toast.classList.remove('hidden');
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => {
    el.toast.classList.add('hidden');
  }, 2800);
}

function showFileNotice(msg, isInfo = false) {
  if (!msg) {
    el.fileNotice.classList.add('hidden');
    el.fileNotice.textContent = '';
    return;
  }
  el.fileNotice.textContent = msg;
  el.fileNotice.classList.toggle('info', isInfo);
  el.fileNotice.classList.remove('hidden');
}

/* ---------------- Non-Sensitive Preferences Only ---------------- */
function loadNonSensitivePrefs() {
  try {
    const raw = localStorage.getItem(PREFS_STORAGE_KEY);
    if (!raw) return {};
    return JSON.parse(raw);
  } catch {
    return {};
  }
}

function saveNonSensitivePrefs(patch) {
  try {
    const current = loadNonSensitivePrefs();
    const next = {
      disabledUiGroups: current.disabledUiGroups || [],
      firmName: current.firmName || '',
      licenseKey: current.licenseKey || '',
      ...patch,
    };
    localStorage.setItem(PREFS_STORAGE_KEY, JSON.stringify(next));
  } catch {
    // Ignore storage errors in private browsing / air-gapped sandboxes
  }
}

function getDisabledUiGroups() {
  const disabled = [];
  document.querySelectorAll('input[data-ui-group]').forEach((cb) => {
    if (!cb.checked) disabled.push(cb.dataset.uiGroup);
  });
  return disabled;
}

/* ---------------- Airplane-Mode Status Badge ---------------- */
function updateAirplaneBadge() {
  const isOffline = navigator.onLine === false;
  el.airplanePill.classList.toggle('is-offline', isOffline);
  el.airplanePillText.textContent = isOffline
    ? 'Airplane Mode Active · Verified 100% Offline'
    : 'Airplane-Mode Safe · 0 Bytes Leave Your Computer';
}

/* ---------------- Local Clipboard Helper (HTTPS + file:// Safe) ---------------- */
async function copyTextLocally(text, fallbackInputEl = null) {
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fall through to execCommand('copy') in non-secure file:// contexts
    }
  }
  if (fallbackInputEl && typeof fallbackInputEl.select === 'function') {
    try {
      fallbackInputEl.focus();
      fallbackInputEl.select();
      return Boolean(document.execCommand('copy'));
    } catch {
      // Fall through to temporary off-screen textarea
    }
  }
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.style.position = 'fixed';
  ta.style.top = '-9999px';
  ta.style.left = '-9999px';
  document.body.appendChild(ta);
  ta.select();
  let copied = false;
  try {
    copied = Boolean(document.execCommand('copy'));
  } catch {
    copied = false;
  } finally {
    ta.value = '';
    ta.remove();
  }
  return copied;
}

/* ---------------- Core Scrub & Highlight Rendering ---------------- */
function scheduleScrub() {
  clearTimeout(state.scrubDebounceTimer);
  state.scrubDebounceTimer = setTimeout(() => {
    state.scrubDebounceTimer = null;
    runScrub();
  }, SCRUB_DEBOUNCE_MS);
}

async function runBatchScrub(recordProofs = false) {
  clearTimeout(state.scrubDebounceTimer);
  state.scrubDebounceTimer = null;

  const disabledGroups = getDisabledUiGroups();
  const nextVault = VolatileVault.createCleanSuccessor(state.vault);
  const outputs = [];
  let totalMatches = 0;

  for (let i = 0; i < state.batchDocs.length; i += 1) {
    const doc = state.batchDocs[i];
    const res = scrubText(doc.text, {
      vault: nextVault,
      customNames: state.customNames,
      disabledUiGroups: disabledGroups,
      includeSecrets: !disabledGroups.includes('secrets'),
      enableEntropy: !disabledGroups.includes('secrets'),
    });
    totalMatches += res.totalRedacted;
    if (recordProofs) {
      await recordProofEntry(doc.text, res, doc.safeLabel);
    }
    outputs.push(
      `===== Document ${i + 1} (${doc.ext ? `.${doc.ext}` : 'file'} · ${res.totalRedacted} pattern matches hidden) =====\n${res.redactedText}`
    );
  }

  nextVault.finalizeCleanPass();
  state.vault.wipe();
  state.vault = nextVault;

  state.lastResult = null;
  state.lastDocumentLabel = 'Batch Documents';
  el.rawInput.value = '';
  el.safeOutput.value = outputs.join('\n\n');

  if (totalMatches > 0) {
    el.verifyPill.textContent = `${totalMatches} Pattern Matches Hidden · Visually Review Before Pasting`;
    el.verifyPill.classList.remove('empty');
  } else {
    el.verifyPill.textContent = '0 Sensitive Identifiers Detected';
    el.verifyPill.classList.add('empty');
  }

  el.highlightPreview.textContent = '';
  const batchHint = document.createElement('span');
  batchHint.className = 'preview-hint';
  batchHint.textContent = `Batch mode active (${state.batchDocs.length} local documents scrubbed in RAM). Adding extra names or toggling categories re-scrubs all batch files automatically.`;
  el.highlightPreview.appendChild(batchHint);

  el.batchSummary.textContent = `Scrubbed ${state.batchDocs.length} file(s) locally in RAM (${totalMatches} total pattern matches hidden).`;
  renderVaultSummary();
}

function runScrub() {
  clearTimeout(state.scrubDebounceTimer);
  state.scrubDebounceTimer = null;

  if (state.batchModeActive && state.batchDocs.length > 0) {
    void runBatchScrub(false);
    return;
  }

  const text = el.rawInput.value;
  if (!text) {
    state.lastResult = null;
    el.safeOutput.value = '';
    el.verifyPill.textContent = '0 Identifiers Hidden · Ready';
    el.verifyPill.classList.add('empty');
    renderHighlightPreview('', []);
    renderVaultSummary();
    return;
  }

  const disabledGroups = getDisabledUiGroups();
  // Rebuild a clean per-document vault so aborted partial keystrokes never linger in RAM
  const nextVault = VolatileVault.createCleanSuccessor(state.vault);
  const result = scrubText(text, {
    vault: nextVault,
    customNames: state.customNames,
    disabledUiGroups: disabledGroups,
    includeSecrets: !disabledGroups.includes('secrets'),
    enableEntropy: !disabledGroups.includes('secrets'),
  });
  nextVault.finalizeCleanPass();
  state.vault.wipe();
  state.vault = nextVault;

  state.lastResult = result;
  el.safeOutput.value = result.redactedText;

  if (result.totalRedacted > 0) {
    el.verifyPill.textContent = `${result.totalRedacted} Pattern Matches Hidden · Visually Review Before Pasting`;
    el.verifyPill.classList.remove('empty');
  } else {
    el.verifyPill.textContent = '0 Sensitive Identifiers Detected';
    el.verifyPill.classList.add('empty');
  }

  renderHighlightPreview(text, result.findings);
  renderVaultSummary();
}

function appendClickableWords(parent, segment) {
  const parts = segment.split(/(\s+)/);
  for (const part of parts) {
    if (!part) continue;
    if (/^\s+$/.test(part) || part.length < 2) {
      parent.appendChild(document.createTextNode(part));
      continue;
    }
    const cleanWord = part.replace(/^[^A-Za-z0-9]+|[^A-Za-z0-9]+$/g, '');
    if (cleanWord.length >= 2) {
      const span = document.createElement('span');
      span.className = 'click-word';
      span.title = `Click to hide "${cleanWord}" across this session`;
      span.textContent = part;
      span.addEventListener('click', () => addCustomName(cleanWord));
      parent.appendChild(span);
    } else {
      parent.appendChild(document.createTextNode(part));
    }
  }
}

function renderHighlightPreview(text, findings) {
  el.highlightPreview.textContent = '';
  if (!text) {
    const hint = document.createElement('span');
    hint.className = 'preview-hint';
    hint.textContent =
      'Detected SSNs, EINs, routing/account numbers, DOBs, and client names will highlight here in real time.';
    el.highlightPreview.appendChild(hint);
    return;
  }

  let cursor = 0;
  for (const f of findings) {
    if (f.start > cursor) {
      appendClickableWords(el.highlightPreview, text.slice(cursor, f.start));
    }
    const chip = document.createElement('span');
    chip.className = 'hl-chip';
    chip.dataset.group = f.uiGroup || 'names';
    chip.title = `Replaced with ${f.placeholder}`;

    const tag = document.createElement('span');
    tag.className = 'hl-tag';
    tag.textContent = f.label;

    const code = document.createElement('span');
    code.textContent = f.placeholder;

    chip.appendChild(tag);
    chip.appendChild(code);
    el.highlightPreview.appendChild(chip);
    cursor = f.end;
  }

  if (cursor < text.length) {
    appendClickableWords(el.highlightPreview, text.slice(cursor));
  }
}

function renderVaultSummary() {
  const summary = state.vault.getSafeSummary();
  el.sessionVaultCount.textContent = `Session Memory: ${summary.totalUnique} unique items in temporary RAM`;
  el.tokenChipsList.textContent = '';

  if (summary.totalUnique === 0) {
    el.tokenSummaryText.textContent =
      'No sensitive items are currently held in memory. Closing or refreshing this tab clears everything automatically.';
    return;
  }

  el.tokenSummaryText.textContent =
    'These reversible codes live strictly in temporary browser memory and can be restored in Step 3 or wiped anytime:';

  for (const entry of summary.tokens.slice(0, 30)) {
    const chip = document.createElement('span');
    chip.className = 'chip';
    chip.textContent = entry.token;
    el.tokenChipsList.appendChild(chip);
  }
}

function renderCustomNameChips() {
  el.customChipsList.textContent = '';
  for (const name of state.customNames) {
    const chip = document.createElement('span');
    chip.className = 'chip';
    chip.textContent = name;

    const rm = document.createElement('button');
    rm.type = 'button';
    rm.setAttribute('aria-label', `Remove ${name}`);
    rm.textContent = '×';
    rm.addEventListener('click', () => {
      state.customNames = state.customNames.filter((n) => n !== name);
      renderCustomNameChips();
      runScrub();
    });
    chip.appendChild(rm);
    el.customChipsList.appendChild(chip);
  }
}

function addCustomName(raw) {
  const cleaned = String(raw || '').trim();
  if (cleaned.length < 2) return;
  if (!state.customNames.some((n) => n.toLowerCase() === cleaned.toLowerCase())) {
    state.customNames.push(cleaned);
    renderCustomNameChips();
    runScrub();
    showToast(`Added "${cleaned}" to hidden names`);
  }
}

/* ---------------- Local Proof Recording (Zero Raw PII) ---------------- */
async function recordProofEntry(originalText, scrubResult, label, extra = {}) {
  if (!scrubResult || !originalText) return;
  try {
    const proof = await computeRedactionProof(originalText, scrubResult, label);
    state.proofEntries.push({ ...proof, ...extra });
    el.proofLogCount.textContent = `${state.proofEntries.length} proof entries recorded this session (hashes & counts only).`;
  } catch {
    // Non-fatal
  }
}

/* ---------------- File Handling ---------------- */
async function handleIncomingFiles(fileList, isBatchMode = false) {
  const files = Array.from(fileList || []);
  if (files.length === 0) return;

  showFileNotice('');
  const parsedBatchDocs = [];

  for (const file of files) {
    const ext = (file.name.split('.').pop() || '').toLowerCase();
    if ((ext === 'docx' || ext === 'pdf') && !state.firmUnlocked) {
      showFileNotice(
        `".${ext}" local document parsing is part of the $199 Firm Pack. Paste text directly for free, or enter your offline Firm Pack key below.`
      );
      continue;
    }

    try {
      const parsed = await parseLocalFile(file);
      if (!parsed.ok) {
        showFileNotice(parsed.notice || `Could not extract text from ${file.name}.`);
        continue;
      }

      const safeFileLabel = ext ? `Uploaded .${ext}` : 'Uploaded File';
      if (isBatchMode && files.length > 1) {
        parsedBatchDocs.push({ ext, safeLabel: safeFileLabel, text: parsed.text });
      } else {
        state.batchModeActive = false;
        state.batchDocs = [];
        state.lastDocumentLabel = safeFileLabel;
        el.rawInput.value = parsed.text;
        runScrub();
        if (state.lastResult) {
          await recordProofEntry(parsed.text, state.lastResult, safeFileLabel);
        }
        showFileNotice(`Loaded local .${ext || 'file'} document 100% locally in your browser.`, true);
      }
    } catch (err) {
      showFileNotice(`Unable to read "${file.name}": ${err.message}`);
    }
  }

  if (isBatchMode && files.length > 1 && parsedBatchDocs.length > 0) {
    state.batchModeActive = true;
    state.batchDocs = parsedBatchDocs;
    await runBatchScrub(true);
    showToast(`Batch scrubbed ${parsedBatchDocs.length} files locally`);
  }
}

/* ---------------- Wipe Session Memory ---------------- */
function wipeSessionMemory() {
  clearTimeout(state.scrubDebounceTimer);
  state.scrubDebounceTimer = null;
  state.vault.wipe();
  state.customNames = [];
  state.lastResult = null;
  state.lastDocumentLabel = 'Pasted Text';
  state.batchModeActive = false;
  state.batchDocs = [];
  state.proofEntries = [];
  el.rawInput.value = '';
  el.customNameInput.value = '';
  el.safeOutput.value = '';
  el.aiReplyInput.value = '';
  el.restoredOutput.value = '';
  el.restoreStatus.textContent = '';
  if (el.rasterPdfStatus) el.rasterPdfStatus.textContent = '';
  el.batchSummary.textContent = '0 files queued in this session.';
  el.proofLogCount.textContent = '0 proof entries recorded this session.';
  showFileNotice('');
  renderCustomNameChips();
  runScrub();
  showToast('Session memory wiped — 0 sensitive items remain in RAM');
}

/* ---------------- Firm Pack Offline Verification ---------------- */
async function applyLicenseKey(key, persist = true) {
  const result = await verifyFirmLicenseKey(key);
  if (!result.valid) {
    state.firmUnlocked = false;
    state.firmClaims = null;
    el.firmPackBadge.textContent = 'Free Mode Active';
    el.firmPackBadge.classList.remove('unlocked');
    el.firmToolsGrid.classList.add('locked-overlay');
    el.clearLicenseBtn.classList.add('hidden');
    el.licenseStatusMsg.textContent = result.reason || 'License key could not be verified.';
    return false;
  }

  state.firmUnlocked = true;
  state.firmClaims = result.claims;
  el.firmPackBadge.textContent = `Firm Pack Unlocked · ${result.claims.firmName}`;
  el.firmPackBadge.classList.add('unlocked');
  el.firmToolsGrid.classList.remove('locked-overlay');
  el.clearLicenseBtn.classList.remove('hidden');
  const formatTag = result.format === 'HA1-Ed25519'
    ? `Ed25519 (${result.engine || 'offline'})`
    : 'ECDSA P-256';
  el.licenseStatusMsg.textContent = `Verified 100% offline via ${formatTag} for ${result.claims.firmName} (${result.claims.season || 'TY2026-2027'}).`;
  if (!el.firmNameInput.value && result.claims.firmName) {
    el.firmNameInput.value = result.claims.firmName;
  }
  if (persist) {
    saveNonSensitivePrefs({ licenseKey: key.trim(), firmName: el.firmNameInput.value.trim() });
  }
  return true;
}

/* ---------------- Modals & Local Downloads ---------------- */
function openModal({ title, bodyEl, showWatermark = false, actions = [] }) {
  el.modalTitle.textContent = title;
  el.modalWatermark.classList.toggle('hidden', !showWatermark);
  el.modalBody.textContent = '';
  el.modalBody.appendChild(bodyEl);
  el.modalActions.textContent = '';
  for (const act of actions) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = act.className || 'btn btn-outline btn-sm';
    btn.textContent = act.label;
    btn.addEventListener('click', act.onClick);
    el.modalActions.appendChild(btn);
  }
  el.modalBackdrop.classList.remove('hidden');
}

function closeModal() {
  el.modalBackdrop.classList.add('hidden');
}

function downloadBlob(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function openPrintableHtml(html) {
  const win = window.open('', '_blank');
  if (!win) {
    downloadBlob('taxsafe-local-report.html', html, 'text/html;charset=utf-8');
    showToast('Pop-up blocked — downloaded printable HTML instead');
    return;
  }
  win.document.open();
  win.document.write(html);
  win.document.close();
  try {
    win.opener = null;
  } catch {
    // Ignore read-only opener in strict browsers
  }
}

/* ---------------- Event Wiring ---------------- */
el.airplanePill.addEventListener('click', () => {
  const isHidden = el.airplaneTooltip.classList.toggle('hidden');
  el.airplanePill.setAttribute('aria-expanded', String(!isHidden));
});

document.addEventListener('click', (evt) => {
  if (!el.airplanePill.contains(evt.target) && !el.airplaneTooltip.contains(evt.target)) {
    el.airplaneTooltip.classList.add('hidden');
    el.airplanePill.setAttribute('aria-expanded', 'false');
  }
});

window.addEventListener('online', updateAirplaneBadge);
window.addEventListener('offline', updateAirplaneBadge);

el.dismissCcoBannerBtn.addEventListener('click', () => {
  el.ccoBanner.classList.add('hidden');
});

el.trySampleBtn.addEventListener('click', () => {
  state.batchModeActive = false;
  state.batchDocs = [];
  state.lastDocumentLabel = 'Sample W-2 / Client Email (Synthetic)';
  el.rawInput.value = SAMPLE_CLIENT_EMAIL;
  runScrub();
  showToast('Loaded synthetic sample W-2 / Client Email — 100% fake data');
});

el.rawInput.addEventListener('input', () => {
  state.batchModeActive = false;
  state.batchDocs = [];
  state.lastDocumentLabel = 'Pasted Text';
  scheduleScrub();
});

el.addCustomNameBtn.addEventListener('click', () => {
  addCustomName(el.customNameInput.value);
  el.customNameInput.value = '';
});

el.customNameInput.addEventListener('keydown', (evt) => {
  if (evt.key === 'Enter') {
    evt.preventDefault();
    addCustomName(el.customNameInput.value);
    el.customNameInput.value = '';
  }
});

document.querySelectorAll('input[data-ui-group]').forEach((cb) => {
  cb.addEventListener('change', () => {
    saveNonSensitivePrefs({ disabledUiGroups: getDisabledUiGroups() });
    runScrub();
  });
});

el.fileInput.addEventListener('change', (evt) => {
  handleIncomingFiles(evt.target.files, false);
  el.fileInput.value = '';
});

el.batchFileInput.addEventListener('change', (evt) => {
  if (!state.firmUnlocked) {
    showToast('Enter an offline Firm Pack key to unlock multi-file batch scrubbing');
    el.batchFileInput.value = '';
    return;
  }
  handleIncomingFiles(evt.target.files, true);
  el.batchFileInput.value = '';
});

el.dropZone.addEventListener('dragover', (evt) => {
  evt.preventDefault();
  el.dropZone.classList.add('drag-over');
});

el.dropZone.addEventListener('dragleave', () => {
  el.dropZone.classList.remove('drag-over');
});

el.dropZone.addEventListener('drop', (evt) => {
  evt.preventDefault();
  el.dropZone.classList.remove('drag-over');
  const files = evt.dataTransfer?.files;
  if (files && files.length > 0) {
    handleIncomingFiles(files, files.length > 1 && state.firmUnlocked);
  }
});

el.copySafeBtn.addEventListener('click', async () => {
  // Flush any pending debounced scrub before copying
  if (state.scrubDebounceTimer) {
    runScrub();
  }
  const safeText = el.safeOutput.value;
  if (!safeText) {
    showToast('Paste text or click Try Sample first');
    return;
  }
  const copied = await copyTextLocally(safeText, el.safeOutput);
  // Always record single-doc proof outside clipboard try/catch so file:// fallback logs proofs reliably
  if (!state.batchModeActive && state.lastResult) {
    await recordProofEntry(el.rawInput.value, state.lastResult, state.lastDocumentLabel);
  }
  showToast(
    copied
      ? 'Safe scrubbed text copied — ready to paste into ChatGPT or Claude'
      : 'Press Ctrl+C / Cmd+C to copy the selected safe text'
  );
});

if (el.exportRasterPdfBtn) {
  el.exportRasterPdfBtn.addEventListener('click', async () => {
    if (!state.firmUnlocked) {
      showToast('Enter an offline Firm Pack key to export Flattened 2× Raster-Burn PDFs');
      if (el.rasterPdfStatus) {
        el.rasterPdfStatus.textContent =
          'Flattened 2× Raster-Burn PDF export is included in the $199 Firm Pack. Verify an offline Firm Pack key below to unlock.';
      }
      return;
    }
    if (state.scrubDebounceTimer) {
      runScrub();
    }
    const safeText = el.safeOutput.value;
    if (!safeText) {
      showToast('Paste text or click Try Sample first');
      return;
    }
    try {
      const rendered = renderRedactedPagesToRasterPdf(safeText, { scale: 2 });
      const verifiedTextChars = extractPdfTextChars(rendered.pdfBytes);
      if (verifiedTextChars !== 0) {
        throw new Error(`Forensic check failed: unexpected ${verifiedTextChars} text-layer chars`);
      }
      const dateStr = new Date().toISOString().slice(0, 10);
      downloadBlob(`taxsafe-redacted-flattened-${dateStr}.pdf`, rendered.pdfBytes, 'application/pdf');
      const rasterProofExtra = {
        action: 'taxsafe.pdf.raster_burn',
        rasterBurn: {
          scale: rendered.scale,
          pageCount: rendered.pageCount,
          redactedBarCount: rendered.redactedBarCount,
          pdfTextChars: 0,
        },
      };
      if (!state.batchModeActive && state.lastResult) {
        await recordProofEntry(el.rawInput.value, state.lastResult, state.lastDocumentLabel, rasterProofExtra);
      } else if (state.batchModeActive && state.batchDocs.length > 0) {
        const combinedBatchRaw = state.batchDocs.map((d) => d.text).join('\n\n');
        await recordProofEntry(
          combinedBatchRaw,
          { redactedText: safeText, totalRedacted: rendered.redactedBarCount, countsByRule: {} },
          'Batch Documents',
          rasterProofExtra
        );
      }
      if (el.rasterPdfStatus) {
        el.rasterPdfStatus.textContent =
          `Exported ${rendered.pageCount} flattened 2× raster page(s) (${rendered.redactedBarCount} black bar(s), 0-char text layer verified, canvas memory torn down).`;
      }
      showToast('Exported flattened 2× Raster-Burn PDF (0-char text layer verified)');
    } catch (err) {
      showToast(`Raster-Burn PDF export failed: ${err.message}`);
    }
  });
}

el.restoreBtn.addEventListener('click', () => {
  const draft = el.aiReplyInput.value;
  if (!draft) {
    showToast('Paste an AI reply containing codes like [CLIENT_1] first');
    return;
  }
  const { restoredText, restoredCount, unknownTokens } = restoreText(draft, state.vault);
  el.restoredOutput.value = restoredText;
  let status = `Restored ${restoredCount} local identifier(s) strictly in browser memory.`;
  if (unknownTokens.length > 0) {
    status += ` Unrecognized codes left unchanged: ${unknownTokens.join(', ')}.`;
  }
  el.restoreStatus.textContent = status;
  showToast(`Restored ${restoredCount} local identifier(s)`);
});

el.copyRestoredBtn.addEventListener('click', async () => {
  const restored = el.restoredOutput.value;
  if (!restored) {
    showToast('Click Restore Real Names Locally first');
    return;
  }
  const copied = await copyTextLocally(restored, el.restoredOutput);
  showToast(copied ? 'Restored draft copied locally' : 'Press Ctrl+C / Cmd+C to copy the selected restored draft');
});

el.wipeTopBtn.addEventListener('click', wipeSessionMemory);
el.wipeStep3Btn.addEventListener('click', wipeSessionMemory);

el.unlockFirmBtn.addEventListener('click', async () => {
  const ok = await applyLicenseKey(el.licenseKeyInput.value, true);
  if (ok) showToast('Firm Pack unlocked 100% offline');
});

el.clearLicenseBtn.addEventListener('click', () => {
  el.licenseKeyInput.value = '';
  saveNonSensitivePrefs({ licenseKey: '' });
  state.firmUnlocked = false;
  state.firmClaims = null;
  el.firmPackBadge.textContent = 'Free Mode Active';
  el.firmPackBadge.classList.remove('unlocked');
  el.firmToolsGrid.classList.add('locked-overlay');
  el.clearLicenseBtn.classList.add('hidden');
  el.licenseStatusMsg.textContent = 'Firm Pack key cleared from local preferences.';
});

el.firmNameInput.addEventListener('change', () => {
  saveNonSensitivePrefs({ firmName: el.firmNameInput.value.trim() });
});

el.exportProofCsvBtn.addEventListener('click', () => {
  if (!state.firmUnlocked) {
    showToast('Enter an offline Firm Pack key to export Proof Logs');
    return;
  }
  const csv = formatProofLogCsv(state.proofEntries);
  downloadBlob(`taxsafe-redaction-proof-${new Date().toISOString().slice(0, 10)}.csv`, csv, 'text/csv;charset=utf-8');
  showToast('Downloaded local SHA-256 Proof Log CSV (zero raw PII)');
});

el.printProofBtn.addEventListener('click', () => {
  if (!state.firmUnlocked) {
    showToast('Enter an offline Firm Pack key to print Proof Reports');
    return;
  }
  const html = formatProofLogHtml(state.proofEntries, el.firmNameInput.value);
  openPrintableHtml(html);
});

if (el.exportHaEvidenceBtn) {
  el.exportHaEvidenceBtn.addEventListener('click', () => {
    if (!state.firmUnlocked) {
      showToast('Enter an offline Firm Pack key to export HA-EVIDENCE-v1 Proof Bundles');
      return;
    }
    const json = formatHaEvidenceProofJson(state.proofEntries, {
      firmName: el.firmNameInput.value || state.firmClaims?.firmName || '',
    });
    const dateStr = new Date().toISOString().slice(0, 10);
    downloadBlob(`taxsafe-ha-evidence-v1-${dateStr}.json`, json, 'application/json;charset=utf-8');
    showToast('Exported HA-EVIDENCE-v1 Proof Bundle JSON (hash-chained, Merkle root, 0 raw PII)');
  });
}

document.querySelectorAll('.checklist-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    if (!state.firmUnlocked) {
      showToast('Enter an offline Firm Pack key to open Starter Firm Checklists');
      return;
    }
    const tplId = btn.dataset.template;
    const tpl = STARTER_CHECKLISTS.find((t) => t.id === tplId);
    if (!tpl) return;
    const firmName = el.firmNameInput.value || state.firmClaims?.firmName || '[Insert Firm Name]';
    const md = renderChecklistMarkdown(tplId, firmName);
    const html = renderChecklistHtml(tplId, firmName);

    const pre = document.createElement('pre');
    pre.textContent = md;

    openModal({
      title: tpl.title,
      bodyEl: pre,
      showWatermark: true,
      actions: [
        {
          label: 'Copy Editable Text',
          className: 'btn btn-primary btn-sm',
          onClick: async () => {
            const copied = await copyTextLocally(md);
            showToast(
              copied
                ? 'Copied starter checklist with counsel review banner'
                : 'Select the checklist text above and press Ctrl+C / Cmd+C to copy'
            );
          },
        },
        {
          label: 'Open Printable View',
          className: 'btn btn-outline btn-sm',
          onClick: () => openPrintableHtml(html),
        },
      ],
    });
  });
});

// In air-gapped standalone HTML mode, open inlined Privacy Policy & EULA inside the local modal
function openStandaloneLegalDoc(kind) {
  const legal = globalThis.__TAXSAFE_STANDALONE_LEGAL__;
  if (!legal) return false;
  const htmlContent = kind === 'privacy' ? legal.privacyHtml : legal.eulaHtml;
  if (!htmlContent) return false;
  const container = document.createElement('div');
  container.className = 'legal-container';
  container.innerHTML = htmlContent;
  openModal({
    title: kind === 'privacy' ? 'Privacy Policy — TaxSafe Local' : 'End User License Agreement (EULA) — TaxSafe Local',
    bodyEl: container,
    showWatermark: false,
    actions: [],
  });
  return true;
}

if (el.privacyLink) {
  el.privacyLink.addEventListener('click', (evt) => {
    if (globalThis.__TAXSAFE_STANDALONE_LEGAL__) {
      evt.preventDefault();
      openStandaloneLegalDoc('privacy');
    }
  });
}

if (el.eulaLink) {
  el.eulaLink.addEventListener('click', (evt) => {
    if (globalThis.__TAXSAFE_STANDALONE_LEGAL__) {
      evt.preventDefault();
      openStandaloneLegalDoc('eula');
    }
  });
}

el.modalCloseBtn.addEventListener('click', closeModal);
el.modalBackdrop.addEventListener('click', (evt) => {
  if (evt.target === el.modalBackdrop) closeModal();
});

/* ---------------- PWA Install Button & Offline SW ---------------- */
window.addEventListener('beforeinstallprompt', (evt) => {
  evt.preventDefault();
  state.deferredInstallPrompt = evt;
});

el.installPwaBtn.addEventListener('click', async () => {
  if (state.deferredInstallPrompt) {
    state.deferredInstallPrompt.prompt();
    await state.deferredInstallPrompt.userChoice;
    state.deferredInstallPrompt = null;
    return;
  }
  const div = document.createElement('div');
  div.innerHTML = `
    <p style="margin-top:0;font-size:14px;color:#334155;">Pin TaxSafe Local to your Windows Taskbar or Mac Dock so it opens in its own offline window:</p>
    <ul style="font-size:13.5px;color:#334155;padding-left:20px;">
      <li><strong>Chrome / Edge (Windows &amp; Mac):</strong> Click the install icon in the right side of the address bar, or open the browser menu → <em>Save and share → Install TaxSafe Local</em>.</li>
      <li><strong>Safari (Mac):</strong> Choose <em>File → Add to Dock…</em> from the top menu bar.</li>
    </ul>
    <p style="font-size:12.5px;color:#64748b;">Once pinned, you can turn on Airplane Mode and launch TaxSafe Local completely offline.</p>
  `;
  openModal({ title: 'Pin TaxSafe Local to Taskbar / Dock', bodyEl: div });
});

// Always wipe volatile RAM vault on page unload
window.addEventListener('pagehide', () => {
  state.vault.wipe();
});

// Register offline-first same-origin Service Worker (when served over http/https)
if ('serviceWorker' in navigator && (location.protocol === 'https:' || location.hostname === 'localhost')) {
  navigator.serviceWorker.register('./sw.js').catch(() => {});
}

// Configure Firm Pack purchase CTA (live Paddle MoR checkout URL vs. offline pre-launch modal)
function initFirmPackCheckoutCta() {
  if (!el.buyFirmPackBtn) return;
  const url = String(FIRM_PACK_CHECKOUT_URL || '').trim();
  const isPaddleHttps = /^https:\/\/(?:buy|checkout|pay)\.paddle\.com\//i.test(url);
  if (isPaddleHttps) {
    el.buyFirmPackBtn.href = url;
    el.buyFirmPackBtn.target = '_blank';
    el.buyFirmPackBtn.rel = 'noopener noreferrer';
    el.buyFirmPackBtn.textContent = 'Buy Firm Pack ($199 via Paddle)';
    if (el.buyFirmPackNote) {
      el.buyFirmPackNote.textContent = 'Opens Paddle Merchant of Record checkout in a new tab · Paste HA1.* key below';
    }
    return;
  }

  el.buyFirmPackBtn.href = '#firmPackSection';
  el.buyFirmPackBtn.textContent = 'Buy Firm Pack ($199 · Opens Jan 3, 2027)';
  if (el.buyFirmPackNote) {
    el.buyFirmPackNote.textContent = 'Paddle Merchant of Record checkout opens Jan 3, 2027 · Instant offline HA1.* key';
  }
  el.buyFirmPackBtn.addEventListener('click', (evt) => {
    evt.preventDefault();
    const div = document.createElement('div');
    div.innerHTML = `
      <p style="margin-top:0;font-size:14px;color:#334155;">
        <strong>TaxSafe Local Firm Pack ($199 / 2027 Tax Season · One-Time Payment, No Auto-Renewal)</strong> opens for instant online checkout via <strong>Paddle (Merchant of Record)</strong> on <strong>January 3, 2027</strong> under Hypnotic Assembly LLC.
      </p>
      <ul style="font-size:13.5px;color:#334155;padding-left:20px;">
        <li><strong>Unlimited firm workstations</strong> for your practice (no per-seat tracking, no cloud account).</li>
        <li><strong>Instant offline <code>HA1.*</code> Ed25519 license key</strong> verified locally in Airplane Mode.</li>
        <li>Unlocks multi-file batch <code>.docx</code>/<code>.pdf</code> scrubbing, local SHA-256 &amp; <code>HA-EVIDENCE-v1</code> proof bundles, and 3 starter firm checklists.</li>
      </ul>
      <p style="font-size:13px;color:#475569;">
        Want an early firm invoice reservation? Email <a href="mailto:support@hypnoticassembly.com">support@hypnoticassembly.com</a> (do not include client tax documents or taxpayer PII).
      </p>
    `;
    openModal({
      title: 'Firm Pack ($199) — Opening January 3, 2027',
      bodyEl: div,
      showWatermark: false,
      actions: [],
    });
  });
}

// Hydrate strictly non-sensitive preferences on load
(async function init() {
  updateAirplaneBadge();
  initFirmPackCheckoutCta();
  const prefs = loadNonSensitivePrefs();
  if (Array.isArray(prefs.disabledUiGroups)) {
    const disabledSet = new Set(prefs.disabledUiGroups);
    document.querySelectorAll('input[data-ui-group]').forEach((cb) => {
      cb.checked = !disabledSet.has(cb.dataset.uiGroup);
    });
  }
  if (prefs.firmName) {
    el.firmNameInput.value = prefs.firmName;
  }
  if (prefs.licenseKey) {
    el.licenseKeyInput.value = prefs.licenseKey;
    await applyLicenseKey(prefs.licenseKey, false);
  }
  // Ensure watermark constant is referenced so strict bundling retains it
  void STARTER_TEMPLATE_WATERMARK;
})();
