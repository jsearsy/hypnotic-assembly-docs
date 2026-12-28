/**
 * Zero-CDN Local Document Parsers for TaxSafe Local.
 *
 * Supports 100% browser-local parsing with ZERO network requests and ZERO external CDNs:
 * - `.txt` and `.csv`: Native UTF-8 decoding
 * - `.docx`: Pure-JS ZIP Central Directory parser + standard Web Streams `DecompressionStream('deflate-raw')`
 *            + WordprocessingML (`word/document.xml`, headers, footers) text extraction
 * - `.pdf`: Pure-JS PDF content-stream parser + `DecompressionStream('deflate')` + `Tj`/`TJ` text extractor
 *           + automatic scanned-image fallback notice (no OCR bundled)
 */

const utf8Decoder = new TextDecoder('utf-8', { fatal: false });
const latin1Decoder = new TextDecoder('latin1');

export const SCANNED_PDF_NOTICE =
  'This PDF appears to be a scanned image with no selectable text. Please run OCR in Adobe/your scanner first or copy-paste text directly.';

export const ENCRYPTED_PDF_NOTICE =
  'This PDF is encrypted/password-protected. Unlock or print-to-PDF locally first.';

/**
 * Inflate compressed bytes using standard Web Streams `DecompressionStream`
 * (natively supported in modern Chromium, Firefox, Safari, and Node >= 18).
 * @param {Uint8Array} bytes
 * @param {'deflate' | 'deflate-raw'} format
 * @returns {Promise<Uint8Array>}
 */
async function inflateStream(bytes, format) {
  if (typeof globalThis.DecompressionStream !== 'function') {
    throw new Error('Browser does not support local DecompressionStream');
  }
  const ds = new globalThis.DecompressionStream(format);
  const writer = ds.writable.getWriter();
  // Fire write + close without blocking before reading so large chunks never deadlock,
  // and attach a noop rejection handler so reader errors never emit unhandledRejection.
  const writePromise = writer.write(bytes).then(() => writer.close());
  writePromise.catch(() => {});
  const reader = ds.readable.getReader();
  const chunks = [];
  let total = 0;

  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    chunks.push(value);
    total += value.byteLength;
  }
  await writePromise;

  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

/**
 * Decode common XML character entities (decoding `&amp;` LAST so `&amp;lt;` is never double-unescaped).
 * @param {string} str
 * @returns {string}
 */
function decodeXmlEntities(str) {
  return str
    .replace(/&#x([0-9a-fA-F]+);/g, (_, hex) => String.fromCodePoint(parseInt(hex, 16)))
    .replace(/&#(\d+);/g, (_, dec) => String.fromCodePoint(parseInt(dec, 10)))
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&');
}

/**
 * Parse a `.txt` or `.csv` Uint8Array into text.
 * @param {Uint8Array} bytes
 * @returns {{ ok: boolean, text: string, format: string, notice?: string }}
 */
export function parsePlainTextBytes(bytes, ext = 'txt') {
  const clean = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  // Strip UTF-8 BOM if present
  const text = utf8Decoder.decode(clean).replace(/^\uFEFF/, '');
  return {
    ok: true,
    format: ext,
    text,
  };
}

/**
 * Read a ZIP archive's Central Directory and return a Map of filename -> decompressed Uint8Array.
 * Supports compression method 0 (Stored) and method 8 (Deflate).
 * @param {Uint8Array} bytes
 * @returns {Promise<Map<string, Uint8Array>>}
 */
export async function unzipEntries(bytes) {
  const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);

  // Locate End of Central Directory (EOCD) signature 0x06054b50 from end
  const minEocd = Math.max(0, data.length - 65557);
  let eocdOffset = -1;
  for (let i = data.length - 22; i >= minEocd; i -= 1) {
    if (view.getUint32(i, true) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset === -1) {
    throw new Error('Not a valid ZIP/.docx archive (missing EOCD record)');
  }

  const totalEntries = view.getUint16(eocdOffset + 10, true);
  const cdOffset = view.getUint32(eocdOffset + 16, true);
  const entries = new Map();

  let cursor = cdOffset;
  for (let i = 0; i < totalEntries; i += 1) {
    if (cursor + 46 > data.length || view.getUint32(cursor, true) !== 0x02014b50) {
      break;
    }
    const method = view.getUint16(cursor + 10, true);
    const compressedSize = view.getUint32(cursor + 20, true);
    const nameLen = view.getUint16(cursor + 28, true);
    const extraLen = view.getUint16(cursor + 30, true);
    const commentLen = view.getUint16(cursor + 32, true);
    const localHeaderOffset = view.getUint32(cursor + 42, true);

    const nameBytes = data.subarray(cursor + 46, cursor + 46 + nameLen);
    const fileName = utf8Decoder.decode(nameBytes);
    cursor += 46 + nameLen + extraLen + commentLen;

    if (fileName.endsWith('/')) continue;
    if (localHeaderOffset + 30 > data.length) continue;
    if (view.getUint32(localHeaderOffset, true) !== 0x04034b50) continue;

    const lfhNameLen = view.getUint16(localHeaderOffset + 26, true);
    const lfhExtraLen = view.getUint16(localHeaderOffset + 28, true);
    const dataStart = localHeaderOffset + 30 + lfhNameLen + lfhExtraLen;
    const compressedSlice = data.subarray(dataStart, dataStart + compressedSize);

    if (method === 0) {
      entries.set(fileName, compressedSlice.slice());
    } else if (method === 8) {
      const inflated = await inflateStream(compressedSlice, 'deflate-raw');
      entries.set(fileName, inflated);
    }
  }

  return entries;
}

/**
 * Extract readable text paragraphs from WordprocessingML XML (`word/document.xml`).
 * @param {string} xml
 * @returns {string}
 */
function extractWordXmlText(xml) {
  const paragraphs = [];
  const pRegex = /<w:p\b[^>]*>([\s\S]*?)<\/w:p>/g;
  let pMatch;
  while ((pMatch = pRegex.exec(xml)) !== null) {
    const inner = pMatch[1]
      .replace(/<w:tab\b[^>]*\/>/g, '\t')
      .replace(/<w:br\b[^>]*\/>/g, '\n');

    let line = '';
    const tRegex = /<w:t\b[^>]*>([\s\S]*?)<\/w:t>/g;
    let tMatch;
    while ((tMatch = tRegex.exec(inner)) !== null) {
      line += decodeXmlEntities(tMatch[1]);
    }
    if (line.trim().length > 0) {
      paragraphs.push(line);
    }
  }
  return paragraphs.join('\n');
}

/**
 * Parse a `.docx` file locally in RAM and return extracted text (including headers,
 * body, footers, footnotes, endnotes, and comments).
 * @param {Uint8Array} bytes
 * @returns {Promise<{ ok: boolean, format: string, text: string, notice?: string }>}
 */
export async function parseDocxBytes(bytes) {
  const entries = await unzipEntries(bytes);
  const parts = [];

  // Include headers, primary document body, footers, footnotes, endnotes, and comments
  const orderedNames = [
    ...Array.from(entries.keys()).filter((k) => /^word\/header\d*\.xml$/i.test(k)).sort(),
    'word/document.xml',
    ...Array.from(entries.keys()).filter((k) => /^word\/footer\d*\.xml$/i.test(k)).sort(),
    'word/footnotes.xml',
    'word/endnotes.xml',
    'word/comments.xml',
  ];

  for (const name of orderedNames) {
    const raw = entries.get(name);
    if (!raw) continue;
    const xml = utf8Decoder.decode(raw);
    const extracted = extractWordXmlText(xml);
    if (extracted.trim()) {
      parts.push(extracted);
    }
  }

  const text = parts.join('\n\n').trim();
  if (!text) {
    return {
      ok: false,
      format: 'docx',
      text: '',
      notice: 'No selectable text was found inside this Word document.',
    };
  }
  return { ok: true, format: 'docx', text };
}

/**
 * Unescape a PDF literal string `(...)` and handle UTF-16BE BOM (`\xFE\xFF`) when present.
 * @param {string} raw
 * @returns {string}
 */
function decodePdfLiteralString(raw) {
  const bytes = [];
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (ch !== '\\') {
      bytes.push(raw.charCodeAt(i) & 0xff);
      continue;
    }
    i += 1;
    if (i >= raw.length) break;
    const next = raw[i];
    if (next === 'n') bytes.push(10);
    else if (next === 'r') bytes.push(13);
    else if (next === 't') bytes.push(9);
    else if (next === 'b') bytes.push(8);
    else if (next === 'f') bytes.push(12);
    else if (next === '(' || next === ')' || next === '\\') bytes.push(next.charCodeAt(0));
    else if (next === '\r' || next === '\n') {
      if (next === '\r' && raw[i + 1] === '\n') i += 1;
    } else if (next >= '0' && next <= '7') {
      let oct = next;
      if (raw[i + 1] >= '0' && raw[i + 1] <= '7') {
        oct += raw[i + 1];
        i += 1;
        if (raw[i + 1] >= '0' && raw[i + 1] <= '7') {
          oct += raw[i + 1];
          i += 1;
        }
      }
      bytes.push(parseInt(oct, 8) & 0xff);
    } else {
      bytes.push(next.charCodeAt(0) & 0xff);
    }
  }

  // Handle UTF-16BE BOM in AcroForm /V or PDF string literals
  if (bytes.length >= 4 && bytes[0] === 0xfe && bytes[1] === 0xff) {
    let out = '';
    for (let i = 2; i + 1 < bytes.length; i += 2) {
      out += String.fromCharCode((bytes[i] << 8) | bytes[i + 1]);
    }
    return out;
  }

  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += String.fromCharCode(bytes[i]);
  }
  return out;
}

/**
 * Decode a `/ToUnicode` CMap destination hex string (UTF-16BE code units) into a JS string.
 * @param {string} hex
 * @returns {string}
 */
function decodeCMapUnicodeHex(hex) {
  const cleaned = hex.replace(/\s+/g, '');
  if (!cleaned) return '';
  if (cleaned.length <= 2) {
    return String.fromCharCode(parseInt(cleaned, 16));
  }
  const padded = cleaned.length % 4 === 0 ? cleaned : cleaned.padStart(Math.ceil(cleaned.length / 4) * 4, '0');
  let out = '';
  for (let i = 0; i + 3 < padded.length; i += 4) {
    out += String.fromCharCode(parseInt(padded.slice(i, i + 4), 16));
  }
  return out;
}

/**
 * Increment a CMap destination UTF-16BE hex string by `delta` (for `beginbfrange` linear spans).
 * @param {string} startHex
 * @param {number} delta
 * @returns {string}
 */
function offsetCMapUnicodeHex(startHex, delta) {
  const cleaned = startHex.replace(/\s+/g, '');
  if (delta === 0) return decodeCMapUnicodeHex(cleaned);
  if (cleaned.length <= 4) {
    const cp = parseInt(cleaned, 16) + delta;
    return cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
  }
  const prefix = cleaned.slice(0, -4);
  const lastUnit = (parseInt(cleaned.slice(-4), 16) + delta) & 0xffff;
  return decodeCMapUnicodeHex(`${prefix}${lastUnit.toString(16).padStart(4, '0')}`);
}

/**
 * Parse a PDF `/ToUnicode` CMap stream (`beginbfchar`/`beginbfrange`) into 1-byte and 2-byte lookup maps.
 * @param {string} cmapStr
 * @returns {{ map1: Map<number, string>, map2: Map<number, string> }}
 */
function parseToUnicodeCMap(cmapStr) {
  const map1 = new Map();
  const map2 = new Map();

  const putMapping = (srcHex, unicodeStr) => {
    const cleanSrc = srcHex.replace(/\s+/g, '');
    if (!cleanSrc || !unicodeStr) return;
    const code = parseInt(cleanSrc, 16);
    if (!Number.isFinite(code)) return;
    if (cleanSrc.length <= 2) map1.set(code, unicodeStr);
    else map2.set(code, unicodeStr);
  };

  // Parse beginbfchar ... endbfchar
  const bfCharRe = /beginbfchar([\s\S]*?)endbfchar/g;
  let m;
  while ((m = bfCharRe.exec(cmapStr)) !== null) {
    const pairRe = /<([0-9A-Fa-f\s]+)>\s*<([0-9A-Fa-f\s]+)>/g;
    let pm;
    while ((pm = pairRe.exec(m[1])) !== null) {
      putMapping(pm[1], decodeCMapUnicodeHex(pm[2]));
    }
  }

  // Parse beginbfrange ... endbfrange
  const bfRangeRe = /beginbfrange([\s\S]*?)endbfrange/g;
  while ((m = bfRangeRe.exec(cmapStr)) !== null) {
    const body = m[1];
    // Array form: <start> <end> [<dst1> <dst2> ...]
    const arrRe = /<([0-9A-Fa-f\s]+)>\s*<([0-9A-Fa-f\s]+)>\s*\[([\s\S]*?)\]/g;
    let rm;
    while ((rm = arrRe.exec(body)) !== null) {
      const srcStartHex = rm[1].replace(/\s+/g, '');
      const srcEndHex = rm[2].replace(/\s+/g, '');
      const startCode = parseInt(srcStartHex, 16);
      const endCode = parseInt(srcEndHex, 16);
      if (!Number.isFinite(startCode) || !Number.isFinite(endCode) || endCode < startCode) continue;
      const maxSpan = Math.min(endCode - startCode + 1, 4096);
      const dstHexes = [];
      const dstRe = /<([0-9A-Fa-f\s]+)>/g;
      let dm;
      while ((dm = dstRe.exec(rm[3])) !== null) {
        dstHexes.push(dm[1]);
      }
      for (let i = 0; i < maxSpan && i < dstHexes.length; i += 1) {
        const code = startCode + i;
        const unicodeStr = decodeCMapUnicodeHex(dstHexes[i]);
        if (srcStartHex.length <= 2) map1.set(code, unicodeStr);
        else map2.set(code, unicodeStr);
      }
    }

    // Linear form: <start> <end> <dstStart>
    const linRe = /<([0-9A-Fa-f\s]+)>\s*<([0-9A-Fa-f\s]+)>\s*<([0-9A-Fa-f\s]+)>/g;
    while ((rm = linRe.exec(body)) !== null) {
      const srcStartHex = rm[1].replace(/\s+/g, '');
      const srcEndHex = rm[2].replace(/\s+/g, '');
      const startCode = parseInt(srcStartHex, 16);
      const endCode = parseInt(srcEndHex, 16);
      if (!Number.isFinite(startCode) || !Number.isFinite(endCode) || endCode < startCode) continue;
      const maxSpan = Math.min(endCode - startCode + 1, 4096);
      for (let i = 0; i < maxSpan; i += 1) {
        const code = startCode + i;
        const unicodeStr = offsetCMapUnicodeHex(rm[3], i);
        if (srcStartHex.length <= 2) map1.set(code, unicodeStr);
        else map2.set(code, unicodeStr);
      }
    }
  }

  return { map1, map2 };
}

/**
 * Decode a PDF hex string `<48656c6c6f>`, applying a parsed `/ToUnicode` CMap when available
 * (supports subsetted CID/Type0 fonts from UltraTax, Drake, Lacerte, Chrome Print-to-PDF, Word, and IRS forms).
 * @param {string} hex
 * @param {{ map1: Map<number, string>, map2: Map<number, string> } | null} [cmap]
 * @returns {string}
 */
function decodePdfHexString(hex, cmap = null) {
  const cleaned = hex.replace(/\s+/g, '');
  if (!cleaned) return '';
  const padded = cleaned.length % 2 === 1 ? `${cleaned}0` : cleaned;

  // Detect UTF-16BE BOM (FEFF) first (standard for AcroForm /V and Unicode strings)
  if (padded.toUpperCase().startsWith('FEFF') && padded.length >= 8) {
    let out = '';
    for (let i = 4; i + 3 < padded.length; i += 4) {
      out += String.fromCharCode(parseInt(padded.slice(i, i + 4), 16));
    }
    return out;
  }

  // Apply /ToUnicode CMap for CID/Type0 2-byte glyph IDs or 1-byte subset encodings
  if (cmap) {
    if (cmap.map2.size > 0 && padded.length >= 4 && padded.length % 4 === 0) {
      let hits = 0;
      const total = padded.length / 4;
      let out = '';
      for (let i = 0; i < padded.length; i += 4) {
        const code = parseInt(padded.slice(i, i + 4), 16);
        const mapped = cmap.map2.get(code);
        if (mapped !== undefined) {
          out += mapped;
          hits += 1;
        }
      }
      if (hits > 0 && hits >= Math.ceil(total * 0.5)) {
        return out;
      }
    }
    if (cmap.map1.size > 0 && padded.length >= 2) {
      let hits = 0;
      const total = padded.length / 2;
      let out = '';
      for (let i = 0; i < padded.length; i += 2) {
        const code = parseInt(padded.slice(i, i + 2), 16);
        const mapped = cmap.map1.get(code);
        if (mapped !== undefined) {
          out += mapped;
          hits += 1;
        }
      }
      if (hits > 0 && hits >= Math.ceil(total * 0.5)) {
        return out;
      }
    }
  }

  let out = '';
  for (let i = 0; i + 1 < padded.length; i += 2) {
    const code = parseInt(padded.slice(i, i + 2), 16);
    if (code >= 32 || code === 9 || code === 10 || code === 13) {
      out += String.fromCharCode(code);
    }
  }
  return out;
}

/**
 * Unfilter PNG-predicted FlateDecode streams (`/Predictor 10..15`, `/Columns N`) used in PDF 1.5+ `/ObjStm` & `/XRef`.
 * @param {Uint8Array} data
 * @param {number} columns
 * @returns {Uint8Array}
 */
function unfilterPngPredictor(data, columns) {
  if (!Number.isInteger(columns) || columns <= 0) return data;
  const rowStride = columns + 1;
  if (data.length < rowStride || data.length % rowStride !== 0) return data;
  const rows = data.length / rowStride;
  const out = new Uint8Array(rows * columns);

  for (let r = 0; r < rows; r += 1) {
    const filterType = data[r * rowStride];
    const srcOff = r * rowStride + 1;
    const dstOff = r * columns;
    const prevOff = (r - 1) * columns;

    for (let c = 0; c < columns; c += 1) {
      const raw = data[srcOff + c];
      const left = c > 0 ? out[dstOff + c - 1] : 0;
      const up = r > 0 ? out[prevOff + c] : 0;
      const upLeft = r > 0 && c > 0 ? out[prevOff + c - 1] : 0;

      let val = raw;
      if (filterType === 1) {
        val = (raw + left) & 0xff;
      } else if (filterType === 2) {
        val = (raw + up) & 0xff;
      } else if (filterType === 3) {
        val = (raw + ((left + up) >> 1)) & 0xff;
      } else if (filterType === 4) {
        const p = left + up - upLeft;
        const pa = Math.abs(p - left);
        const pb = Math.abs(p - up);
        const pc = Math.abs(p - upLeft);
        const pred = pa <= pb && pa <= pc ? left : pb <= pc ? up : upLeft;
        val = (raw + pred) & 0xff;
      }
      out[dstOff + c] = val;
    }
  }
  return out;
}

/**
 * Extract text tokens from a decoded PDF content stream (`BT ... ET` blocks).
 * Handles `(str) Tj`, `<hex> Tj`, `[(str) -120 (str)] TJ`, `/Font Tf` CMap switching, and `'`/`"`/`T*`/`Td` breaks.
 * @param {string} content
 * @param {{ fontNameToCmap?: Map<string, object>, fallbackCmap?: object | null }} [cmapCtx]
 * @returns {string}
 */
function extractTextFromPdfStream(content, cmapCtx = {}) {
  const fontNameToCmap = cmapCtx.fontNameToCmap || new Map();
  const fallbackCmap = cmapCtx.fallbackCmap || null;
  const lines = [];
  const btRegex = /BT\b([\s\S]*?)\bET/g;
  let btMatch;

  while ((btMatch = btRegex.exec(content)) !== null) {
    const block = btMatch[1];
    let currentLine = '';
    let currentCmap = fallbackCmap;
    let i = 0;

    while (i < block.length) {
      const ch = block[i];

      // Track active font `/F1 12 Tf` so hex strings use the font's specific /ToUnicode CMap
      if (ch === '/') {
        const tfMatch = block.slice(i, i + 40).match(/^\/([A-Za-z0-9_.+-]+)\s+[-+]?\d*\.?\d+\s+Tf\b/);
        if (tfMatch) {
          currentCmap = fontNameToCmap.get(tfMatch[1]) || fallbackCmap;
          i += tfMatch[0].length;
          continue;
        }
      }

      // Literal string (...) followed by Tj or ' or "
      if (ch === '(') {
        let depth = 1;
        let j = i + 1;
        while (j < block.length && depth > 0) {
          if (block[j] === '\\') {
            j += 2;
            continue;
          }
          if (block[j] === '(') depth += 1;
          else if (block[j] === ')') depth -= 1;
          j += 1;
        }
        const literal = block.slice(i + 1, j - 1);
        const after = block.slice(j, j + 10);
        if (/^\s*(?:Tj|'|\")/.test(after)) {
          currentLine += decodePdfLiteralString(literal);
        }
        i = j;
        continue;
      }

      // Hex string <...> followed by Tj
      if (ch === '<' && block[i + 1] !== '<') {
        const endHex = block.indexOf('>', i + 1);
        if (endHex !== -1) {
          const hex = block.slice(i + 1, endHex);
          const after = block.slice(endHex + 1, endHex + 10);
          if (/^\s*(?:Tj|')/.test(after)) {
            currentLine += decodePdfHexString(hex, currentCmap);
          }
          i = endHex + 1;
          continue;
        }
      }

      // TJ array: [(Hello) -180 (World)] TJ
      if (ch === '[') {
        let j = i + 1;
        let arrText = '';
        let inStr = false;
        let strDepth = 0;
        let strStart = -1;
        let numBuf = '';

        while (j < block.length) {
          const c = block[j];
          if (inStr) {
            if (c === '\\') {
              j += 2;
              continue;
            }
            if (c === '(') strDepth += 1;
            else if (c === ')') {
              strDepth -= 1;
              if (strDepth === 0) {
                arrText += decodePdfLiteralString(block.slice(strStart, j));
                inStr = false;
              }
            }
            j += 1;
            continue;
          }

          if (c === ']') {
            j += 1;
            break;
          }
          if (c === '(') {
            if (numBuf) {
              const adj = Number(numBuf);
              if (Number.isFinite(adj) && adj < -150) arrText += ' ';
              numBuf = '';
            }
            inStr = true;
            strDepth = 1;
            strStart = j + 1;
            j += 1;
            continue;
          }
          if (c === '<') {
            if (numBuf) {
              const adj = Number(numBuf);
              if (Number.isFinite(adj) && adj < -150) arrText += ' ';
              numBuf = '';
            }
            const endHex = block.indexOf('>', j + 1);
            if (endHex !== -1) {
              arrText += decodePdfHexString(block.slice(j + 1, endHex), currentCmap);
              j = endHex + 1;
              continue;
            }
          }
          if (/[0-9.-]/.test(c)) {
            numBuf += c;
          } else if (numBuf) {
            const adj = Number(numBuf);
            if (Number.isFinite(adj) && adj < -150) arrText += ' ';
            numBuf = '';
          }
          j += 1;
        }

        const after = block.slice(j, j + 10);
        if (/^\s*TJ\b/.test(after)) {
          currentLine += arrText;
        }
        i = j;
        continue;
      }

      // Line positioning operators -> flush line
      if (
        (ch === 'T' && (block[i + 1] === '*' || block[i + 1] === 'd' || block[i + 1] === 'D')) &&
        (i === 0 || /\s/.test(block[i - 1]))
      ) {
        if (currentLine.trim()) {
          lines.push(currentLine.trimEnd());
          currentLine = '';
        }
        i += 2;
        continue;
      }

      i += 1;
    }

    if (currentLine.trim()) {
      lines.push(currentLine.trimEnd());
    }
  }

  return lines.join('\n');
}

/**
 * Read a balanced PDF literal string starting at `openParenIdx` (`(`).
 * @param {string} str
 * @param {number} openParenIdx
 * @returns {{ value: string, endIdx: number } | null}
 */
function readBalancedPdfLiteral(str, openParenIdx) {
  if (str[openParenIdx] !== '(') return null;
  let depth = 1;
  let j = openParenIdx + 1;
  while (j < str.length && depth > 0) {
    if (str[j] === '\\') {
      j += 2;
      continue;
    }
    if (str[j] === '(') depth += 1;
    else if (str[j] === ')') depth -= 1;
    j += 1;
  }
  if (depth !== 0) return null;
  return {
    value: decodePdfLiteralString(str.slice(openParenIdx + 1, j - 1)),
    endIdx: j,
  };
}

/**
 * Extract AcroForm field values (`/V (...)` and `/V <...>`) from PDF object dictionaries
 * so fillable IRS Form 1040, W-2, W-9, and 8879 PDFs are never silently dropped.
 * @param {string} structuralPdf
 * @returns {string[]}
 */
function extractAcroFormFieldValues(structuralPdf) {
  const values = [];
  const seen = new Set();
  const vKeyRe = /\/V(?=[ \t\r\n(<])/g;
  let match;

  while ((match = vKeyRe.exec(structuralPdf)) !== null) {
    // Skip PDF version header or unrelated keys like /Version
    let pos = match.index + 2;
    while (pos < structuralPdf.length && /\s/.test(structuralPdf[pos])) pos += 1;
    if (pos >= structuralPdf.length) break;

    let decoded = '';
    if (structuralPdf[pos] === '(') {
      const lit = readBalancedPdfLiteral(structuralPdf, pos);
      if (!lit) continue;
      decoded = lit.value.trim();
      vKeyRe.lastIndex = lit.endIdx;
    } else if (structuralPdf[pos] === '<' && structuralPdf[pos + 1] !== '<') {
      const endHex = structuralPdf.indexOf('>', pos + 1);
      if (endHex === -1) continue;
      decoded = decodePdfHexString(structuralPdf.slice(pos + 1, endHex), null).trim();
      vKeyRe.lastIndex = endHex + 1;
    } else {
      continue;
    }

    if (!decoded || decoded.length > 2000) continue;

    // Look for an optional clean human-readable field label `/T (...)` in the same dictionary
    const dictStart = Math.max(0, structuralPdf.lastIndexOf('<<', match.index));
    const dictEnd = structuralPdf.indexOf('>>', match.index);
    const dictSlice = structuralPdf.slice(dictStart, dictEnd > match.index ? dictEnd : Math.min(structuralPdf.length, match.index + 300));
    let label = '';
    const tIdx = dictSlice.search(/\/T\s*\(/);
    if (tIdx !== -1) {
      const openIdx = dictSlice.indexOf('(', tIdx);
      const tLit = readBalancedPdfLiteral(dictSlice, openIdx);
      if (tLit) {
        const candidate = tLit.value.trim();
        // Use label only when it is a clean human-readable field name (not cryptic IRS `f1_01[0]`)
        if (/^[A-Za-z][A-Za-z ]{1,28}$/.test(candidate)) {
          label = candidate;
        }
      }
    }

    const line = label && !decoded.toLowerCase().startsWith(label.toLowerCase())
      ? `${label}: ${decoded}`
      : decoded;

    if (!seen.has(line)) {
      seen.add(line);
      values.push(line);
    }
  }

  return values;
}

/**
 * Unpack PDF 1.5+ `/Type /ObjStm` compressed object stream into individual object definition strings.
 * @param {string} objStmContent
 * @param {string} dictSlice
 * @returns {Array<{ objNum: number, body: string }>}
 */
function unpackObjStm(objStmContent, dictSlice) {
  const nMatch = dictSlice.match(/\/N\s+(\d+)/);
  const firstMatch = dictSlice.match(/\/First\s+(\d+)/);
  if (!nMatch || !firstMatch) return [];
  const count = Number(nMatch[1]);
  const firstOffset = Number(firstMatch[1]);
  if (!Number.isInteger(count) || count <= 0 || !Number.isInteger(firstOffset) || firstOffset <= 0 || firstOffset > objStmContent.length) {
    return [];
  }

  const headerNums = objStmContent.slice(0, firstOffset).trim().split(/\s+/).map(Number);
  const entries = [];
  for (let i = 0; i < count && i * 2 + 1 < headerNums.length; i += 1) {
    const objNum = headerNums[i * 2];
    const relOff = headerNums[i * 2 + 1];
    if (Number.isInteger(objNum) && Number.isInteger(relOff) && relOff >= 0) {
      entries.push({ objNum, start: firstOffset + relOff });
    }
  }

  const unpacked = [];
  for (let i = 0; i < entries.length; i += 1) {
    const start = entries[i].start;
    const end = i + 1 < entries.length ? entries[i + 1].start : objStmContent.length;
    if (start < objStmContent.length && end > start) {
      unpacked.push({ objNum: entries[i].objNum, body: objStmContent.slice(start, end) });
    }
  }
  return unpacked;
}

/**
 * Parse a text-selectable `.pdf` locally in RAM.
 * - Detects encrypted/password-protected PDFs (`/Encrypt`) early with an actionable notice.
 * - Decodes `/ToUnicode` CMap streams (`beginbfchar`/`beginbfrange`) for CID/Type0 subset fonts.
 * - Extracts fillable AcroForm `/V (...)` & `/V <...>` fields alongside page `BT...ET` streams.
 * - Supports `/Length`-bounded streams, `/ObjStm` compressed object streams, and PNG predictors.
 * - Detects scanned image-only PDFs and returns `isScannedImage: true` with the mandatory
 *   friendly fallback notice (never loads remote OCR or external CDNs).
 *
 * @param {Uint8Array} bytes
 * @returns {Promise<{ ok: boolean, format: string, text: string, isEncrypted?: boolean, isScannedImage?: boolean, notice?: string, hasImageObjects?: boolean }>}
 */
export async function parsePdfBytes(bytes) {
  const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const header = latin1Decoder.decode(data.subarray(0, Math.min(16, data.length)));
  if (!header.includes('%PDF-')) {
    throw new Error('File does not start with a valid %PDF- header');
  }

  const rawLatin1 = latin1Decoder.decode(data);
  const hasImageObjects = /\/Subtype\s*\/Image\b/.test(rawLatin1);

  const decodedStreams = [];
  const structuralParts = [];
  const unpackedObjStrings = [];
  let structuralCursor = 0;

  // Pass 1: Scan all `stream ... endstream` blocks (honoring direct `/Length` when valid)
  let searchPos = 0;
  while (searchPos < rawLatin1.length) {
    const streamIdx = rawLatin1.indexOf('stream', searchPos);
    if (streamIdx === -1) break;

    // Verify `stream` is preceded by dict close / whitespace and followed by CR/LF
    const afterKeyword = rawLatin1[streamIdx + 6];
    let dataStart = streamIdx + 6;
    if (afterKeyword === '\r' && rawLatin1[streamIdx + 7] === '\n') {
      dataStart = streamIdx + 8;
    } else if (afterKeyword === '\n' || afterKeyword === '\r') {
      dataStart = streamIdx + 7;
    } else {
      searchPos = streamIdx + 6;
      continue;
    }

    // Inspect preceding object dictionary strictly within the current object (after previous endobj/endstream)
    const lookback = rawLatin1.slice(Math.max(0, streamIdx - 600), streamIdx);
    const prevBoundary = Math.max(lookback.lastIndexOf('endobj'), lookback.lastIndexOf('endstream'));
    const dictSlice = prevBoundary >= 0 ? lookback.slice(prevBoundary) : lookback;
    const objMatches = Array.from(dictSlice.matchAll(/(\d+)\s+\d+\s+obj\b/g));
    const objNum = objMatches.length > 0 ? Number(objMatches[objMatches.length - 1][1]) : null;

    // Prefer direct integer `/Length N` (not indirect `N 0 R`) so embedded `endstream` bytes don't truncate
    let dataEnd = -1;
    let endStreamIdx = -1;
    const lenMatch = dictSlice.match(/\/Length\s+(\d+)(?!\s+\d+\s+R\b)/);
    if (lenMatch) {
      const declaredLen = Number(lenMatch[1]);
      if (Number.isInteger(declaredLen) && declaredLen >= 0 && dataStart + declaredLen <= data.length) {
        const probeEnd = rawLatin1.indexOf('endstream', dataStart + declaredLen);
        if (probeEnd !== -1 && probeEnd - (dataStart + declaredLen) <= 8) {
          dataEnd = dataStart + declaredLen;
          endStreamIdx = probeEnd;
        }
      }
    }

    if (endStreamIdx === -1) {
      endStreamIdx = rawLatin1.indexOf('endstream', dataStart);
      if (endStreamIdx === -1) break;
      dataEnd = endStreamIdx;
      while (dataEnd > dataStart && (data[dataEnd - 1] === 10 || data[dataEnd - 1] === 13)) {
        dataEnd -= 1;
      }
    }

    // Record non-stream structural PDF text (for /Encrypt, /ToUnicode, and AcroForm /V inspection)
    structuralParts.push(rawLatin1.slice(structuralCursor, streamIdx));
    structuralCursor = endStreamIdx + 9;

    const isImageStream = /\/Subtype\s*\/Image\b/.test(dictSlice);
    const isFlate = /\/Filter\s*(?:\[[^\]]*)?\/FlateDecode\b/.test(dictSlice);
    const isObjStm = /\/Type\s*\/ObjStm\b/.test(dictSlice);

    if (!isImageStream) {
      const streamBytes = data.subarray(dataStart, dataEnd);
      let inflatedBytes = null;

      if (isFlate) {
        try {
          inflatedBytes = await inflateStream(streamBytes, 'deflate');
        } catch {
          try {
            inflatedBytes = await inflateStream(streamBytes, 'deflate-raw');
          } catch {
            inflatedBytes = null;
          }
        }
        if (inflatedBytes) {
          const predMatch = dictSlice.match(/\/Predictor\s+(1[0-5])/);
          const colsMatch = dictSlice.match(/\/Columns\s+(\d+)/);
          if (predMatch && colsMatch) {
            inflatedBytes = unfilterPngPredictor(inflatedBytes, Number(colsMatch[1]));
          }
        }
      } else {
        inflatedBytes = streamBytes;
      }

      if (inflatedBytes && inflatedBytes.length > 0) {
        const decodedStr = latin1Decoder.decode(inflatedBytes);
        if (isObjStm) {
          const unpacked = unpackObjStm(decodedStr, dictSlice);
          for (const item of unpacked) {
            unpackedObjStrings.push(`${item.objNum} 0 obj\n${item.body}\nendobj`);
          }
        } else {
          decodedStreams.push({ objNum, dictSlice, content: decodedStr });
        }
      }
    }

    searchPos = endStreamIdx + 9;
  }

  structuralParts.push(rawLatin1.slice(structuralCursor));
  const structuralPdf = `${structuralParts.join('\n')}\n${unpackedObjStrings.join('\n')}`;

  // Early /Encrypt detection (password-protected or permissions-locked PDFs)
  if (/\/Encrypt(?:\s+\d+\s+\d+\s+R|\s*<<)/.test(structuralPdf)) {
    return {
      ok: false,
      format: 'pdf',
      text: '',
      isEncrypted: true,
      isScannedImage: false,
      notice: ENCRYPTED_PDF_NOTICE,
      hasImageObjects,
    };
  }

  // Pass 2: Build /ToUnicode CMap tables & map fonts to their CMaps
  const cmapByObjNum = new Map();
  const fallbackCmap = { map1: new Map(), map2: new Map() };

  for (const st of decodedStreams) {
    if (st.content.includes('beginbfchar') || st.content.includes('beginbfrange')) {
      const parsed = parseToUnicodeCMap(st.content);
      if (st.objNum !== null) {
        cmapByObjNum.set(st.objNum, parsed);
      }
      for (const [k, v] of parsed.map1) fallbackCmap.map1.set(k, v);
      for (const [k, v] of parsed.map2) fallbackCmap.map2.set(k, v);
    }
  }

  const fontObjToCmap = new Map();
  const objRe = /(\d+)\s+\d+\s+obj\b([\s\S]*?)endobj/g;
  let objMatch;
  while ((objMatch = objRe.exec(structuralPdf)) !== null) {
    const num = Number(objMatch[1]);
    const body = objMatch[2];
    const toUni = body.match(/\/ToUnicode\s+(\d+)\s+\d+\s+R\b/);
    if (toUni) {
      const cmap = cmapByObjNum.get(Number(toUni[1]));
      if (cmap) fontObjToCmap.set(num, cmap);
    }
  }

  const fontNameToCmap = new Map();
  const fontDictRe = /\/Font\s*<<([\s\S]*?)>>/g;
  let fdMatch;
  while ((fdMatch = fontDictRe.exec(structuralPdf)) !== null) {
    const refRe = /\/([A-Za-z0-9_.+-]+)\s+(\d+)\s+\d+\s+R\b/g;
    let rm;
    while ((rm = refRe.exec(fdMatch[1])) !== null) {
      const cmap = fontObjToCmap.get(Number(rm[2]));
      if (cmap) fontNameToCmap.set(rm[1], cmap);
    }
  }

  const activeFallbackCmap =
    fallbackCmap.map1.size > 0 || fallbackCmap.map2.size > 0 ? fallbackCmap : null;

  // Pass 3: Extract page content streams (`BT ... ET`) using parsed /ToUnicode CMaps
  const extractedBlocks = [];
  for (const st of decodedStreams) {
    if (st.content.includes('beginbfchar') || st.content.includes('beginbfrange')) {
      continue;
    }
    if (st.content.includes('BT')) {
      const text = extractTextFromPdfStream(st.content, {
        fontNameToCmap,
        fallbackCmap: activeFallbackCmap,
      });
      if (text.trim()) {
        extractedBlocks.push(text);
      }
    }
  }

  // Pass 4: Extract AcroForm `/V (...)` and `/V <...>` field values (fillable IRS 1040/W-2/W-9/8879)
  const acroValues = extractAcroFormFieldValues(structuralPdf);
  if (acroValues.length > 0) {
    const existingJoined = extractedBlocks.join('\n');
    const uniqueAcro = acroValues.filter((v) => !existingJoined.includes(v));
    if (uniqueAcro.length > 0) {
      extractedBlocks.push(uniqueAcro.join('\n'));
    }
  }

  const combinedText = extractedBlocks.join('\n\n').trim();
  const readableAlnumCount = (combinedText.match(/[A-Za-z0-9]/g) || []).length;

  if (readableAlnumCount < 10) {
    return {
      ok: false,
      format: 'pdf',
      text: '',
      isEncrypted: false,
      isScannedImage: true,
      notice: SCANNED_PDF_NOTICE,
      hasImageObjects,
    };
  }

  return {
    ok: true,
    format: 'pdf',
    text: combinedText,
    isEncrypted: false,
    isScannedImage: false,
  };
}

/**
 * Unified local file parser accepting `{ name, bytes }` or a browser `File`.
 * @param {File | { name: string, bytes?: Uint8Array, arrayBuffer?: () => Promise<ArrayBuffer> }} fileInput
 * @returns {Promise<{ ok: boolean, format: string, fileName: string, text: string, isScannedImage?: boolean, notice?: string }>}
 */
export async function parseLocalFile(fileInput) {
  const fileName = String(fileInput?.name || 'document.txt');
  const ext = (fileName.split('.').pop() || 'txt').toLowerCase();

  let bytes;
  if (fileInput?.bytes instanceof Uint8Array) {
    bytes = fileInput.bytes;
  } else if (typeof fileInput?.arrayBuffer === 'function') {
    bytes = new Uint8Array(await fileInput.arrayBuffer());
  } else {
    throw new Error('Unsupported file input: expected File or { name, bytes }');
  }

  if (ext === 'txt' || ext === 'csv' || ext === 'md' || ext === 'tsv') {
    const res = parsePlainTextBytes(bytes, ext);
    return { ...res, fileName };
  }
  if (ext === 'docx') {
    const res = await parseDocxBytes(bytes);
    return { ...res, fileName };
  }
  if (ext === 'pdf') {
    const res = await parsePdfBytes(bytes);
    return { ...res, fileName };
  }

  return {
    ok: false,
    format: ext,
    fileName,
    text: '',
    notice: `Unsupported file type ".${ext}". Supported local formats: .txt, .csv, .docx, and text-selectable .pdf.`,
  };
}
