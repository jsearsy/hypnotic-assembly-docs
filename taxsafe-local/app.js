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
import { verifyFirmLicenseKey } from './lib/licenseOffline.mjs';
import {
  STARTER_CHECKLISTS,
  STARTER_TEMPLATE_WATERMARK,
  formatProofLogCsv,
  formatProofLogHtml,
  renderChecklistHtml,
  renderChecklistMarkdown,
} from './lib/exports.mjs';

const PREFS_STORAGE_KEY = 'taxsafe_prefs_v1';

// Strict RAM-only state (destroyed on wipe() or tab close)
const state = {
  vault: new VolatileVault(),
  customNames: [],
  lastResult: null,
  lastDocumentLabel: 'Pasted Text',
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
  sessionVaultCount: document.getElementById('sessionVaultCount'),
  tokenSummaryText: document.getElementById('tokenSummaryText'),
  tokenChipsList: document.getElementById('tokenChipsList'),
  aiReplyInput: document.getElementById('aiReplyInput'),
  restoredOutput: document.getElementById('restoredOutput'),
  restoreBtn: document.getElementById('restoreBtn'),
  copyRestoredBtn: document.getElementById('copyRestoredBtn'),
  restoreStatus: document.getElementById('restoreStatus'),
  firmPackBadge: document.getElementById('firmPackBadge'),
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
  modalBackdrop: document.getElementById('modalBackdrop'),
  modalTitle: document.getElementById('modalTitle'),
  modalWatermark: document.getElementById('modalWatermark'),
  modalBody: document.getElementById('modalBody'),
  modalActions: document.getElementById('modalActions'),
  modalCloseBtn: document.getElementById('modalCloseBtn'),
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

/* ---------------- Core Scrub & Highlight Rendering ---------------- */
function runScrub() {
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

  const result = scrubText(text, {
    vault: state.vault,
    customNames: state.customNames,
    disabledUiGroups: getDisabledUiGroups(),
    includeSecrets: !getDisabledUiGroups().includes('secrets'),
    enableEntropy: !getDisabledUiGroups().includes('secrets'),
  });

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
async function recordProofEntry(originalText, scrubResult, label) {
  if (!scrubResult || !originalText) return;
  try {
    const proof = await computeRedactionProof(originalText, scrubResult, label);
    state.proofEntries.push(proof);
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
  const outputs = [];
  let processed = 0;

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

      processed += 1;
      const safeFileLabel = ext ? `Uploaded .${ext}` : 'Uploaded File';
      if (isBatchMode && files.length > 1) {
        const res = scrubText(parsed.text, {
          vault: state.vault,
          customNames: state.customNames,
          disabledUiGroups: getDisabledUiGroups(),
        });
        await recordProofEntry(parsed.text, res, safeFileLabel);
        outputs.push(`===== Document ${processed} (${ext ? `.${ext}` : 'file'} · ${res.totalRedacted} pattern matches hidden) =====\n${res.redactedText}`);
      } else {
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

  if (isBatchMode && files.length > 1 && outputs.length > 0) {
    el.safeOutput.value = outputs.join('\n\n');
    el.batchSummary.textContent = `Scrubbed ${processed} of ${files.length} files locally in RAM.`;
    renderVaultSummary();
    showToast(`Batch scrubbed ${processed} files locally`);
  }
}

/* ---------------- Wipe Session Memory ---------------- */
function wipeSessionMemory() {
  state.vault.wipe();
  state.customNames = [];
  state.lastResult = null;
  state.lastDocumentLabel = 'Pasted Text';
  state.proofEntries = [];
  el.rawInput.value = '';
  el.customNameInput.value = '';
  el.safeOutput.value = '';
  el.aiReplyInput.value = '';
  el.restoredOutput.value = '';
  el.restoreStatus.textContent = '';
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
  el.licenseStatusMsg.textContent = `Verified 100% offline for ${result.claims.firmName} (${result.claims.season || 'TY2026'}).`;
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
  state.lastDocumentLabel = 'Sample W-2 / Client Email (Synthetic)';
  el.rawInput.value = SAMPLE_CLIENT_EMAIL;
  runScrub();
  showToast('Loaded synthetic sample W-2 / Client Email — 100% fake data');
});

el.rawInput.addEventListener('input', () => {
  state.lastDocumentLabel = 'Pasted Text';
  runScrub();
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
  const safeText = el.safeOutput.value;
  if (!safeText) {
    showToast('Paste text or click Try Sample first');
    return;
  }
  try {
    await navigator.clipboard.writeText(safeText);
    if (state.lastResult) {
      await recordProofEntry(el.rawInput.value, state.lastResult, state.lastDocumentLabel);
    }
    showToast('Safe scrubbed text copied — ready to paste into ChatGPT or Claude');
  } catch {
    el.safeOutput.select();
    document.execCommand('copy');
    showToast('Safe scrubbed text copied');
  }
});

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
  try {
    await navigator.clipboard.writeText(restored);
    showToast('Restored draft copied locally');
  } catch {
    el.restoredOutput.select();
    document.execCommand('copy');
    showToast('Restored draft copied locally');
  }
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
            await navigator.clipboard.writeText(md);
            showToast('Copied starter checklist with counsel review banner');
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

// Hydrate strictly non-sensitive preferences on load
(async function init() {
  updateAirplaneBadge();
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
