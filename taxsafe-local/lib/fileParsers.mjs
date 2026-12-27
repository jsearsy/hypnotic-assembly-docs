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
  // Fire write + close without blocking before reading so large chunks never deadlock
  const writePromise = writer.write(bytes).then(() => writer.close());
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
 * Decode common XML character entities.
 * @param {string} str
 * @returns {string}
 */
function decodeXmlEntities(str) {
  return str
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#x([0-9a-fA-F]+);/g, (_, hex) => String.fromCodePoint(parseInt(hex, 16)))
    .replace(/&#(\d+);/g, (_, dec) => String.fromCodePoint(parseInt(dec, 10)));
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
 * Parse a `.docx` file locally in RAM and return extracted text.
 * @param {Uint8Array} bytes
 * @returns {Promise<{ ok: boolean, format: string, text: string, notice?: string }>}
 */
export async function parseDocxBytes(bytes) {
  const entries = await unzipEntries(bytes);
  const parts = [];

  // Include headers, primary document body, and footers in logical order
  const orderedNames = [
    ...Array.from(entries.keys()).filter((k) => /^word\/header\d*\.xml$/i.test(k)).sort(),
    'word/document.xml',
    ...Array.from(entries.keys()).filter((k) => /^word\/footer\d*\.xml$/i.test(k)).sort(),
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
 * Unescape a PDF literal string `(...)`.
 * @param {string} raw
 * @returns {string}
 */
function decodePdfLiteralString(raw) {
  let out = '';
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (ch !== '\\') {
      out += ch;
      continue;
    }
    i += 1;
    if (i >= raw.length) break;
    const next = raw[i];
    if (next === 'n') out += '\n';
    else if (next === 'r') out += '\r';
    else if (next === 't') out += '\t';
    else if (next === 'b') out += '\b';
    else if (next === 'f') out += '\f';
    else if (next === '(' || next === ')' || next === '\\') out += next;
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
      out += String.fromCharCode(parseInt(oct, 8));
    } else {
      out += next;
    }
  }
  return out;
}

/**
 * Decode a PDF hex string `<48656c6c6f>`.
 * @param {string} hex
 * @returns {string}
 */
function decodePdfHexString(hex) {
  const cleaned = hex.replace(/\s+/g, '');
  const padded = cleaned.length % 2 === 1 ? `${cleaned}0` : cleaned;
  // Detect UTF-16BE BOM (FEFF)
  if (padded.toUpperCase().startsWith('FEFF') && padded.length >= 8) {
    let out = '';
    for (let i = 4; i + 3 < padded.length; i += 4) {
      out += String.fromCharCode(parseInt(padded.slice(i, i + 4), 16));
    }
    return out;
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
 * Extract text tokens from a decoded PDF content stream (`BT ... ET` blocks).
 * Handles `(str) Tj`, `<hex> Tj`, `[(str) -120 (str)] TJ`, and `'`/`"`/`T*`/`Td` breaks.
 * @param {string} content
 * @returns {string}
 */
function extractTextFromPdfStream(content) {
  const lines = [];
  const btRegex = /BT\b([\s\S]*?)\bET/g;
  let btMatch;

  while ((btMatch = btRegex.exec(content)) !== null) {
    const block = btMatch[1];
    let currentLine = '';
    let i = 0;

    while (i < block.length) {
      const ch = block[i];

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
            currentLine += decodePdfHexString(hex);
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
            const endHex = block.indexOf('>', j + 1);
            if (endHex !== -1) {
              arrText += decodePdfHexString(block.slice(j + 1, endHex));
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
 * Parse a text-selectable `.pdf` locally in RAM.
 * Detects scanned image-only PDFs and returns `isScannedImage: true` with the mandatory
 * friendly fallback notice (never loads remote OCR or external CDNs).
 *
 * @param {Uint8Array} bytes
 * @returns {Promise<{ ok: boolean, format: string, text: string, isScannedImage?: boolean, notice?: string }>}
 */
export async function parsePdfBytes(bytes) {
  const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const header = latin1Decoder.decode(data.subarray(0, Math.min(16, data.length)));
  if (!header.includes('%PDF-')) {
    throw new Error('File does not start with a valid %PDF- header');
  }

  const rawLatin1 = latin1Decoder.decode(data);
  const hasImageObjects = /\/Subtype\s*\/Image\b/.test(rawLatin1);
  const extractedBlocks = [];

  // Scan all stream ... endstream blocks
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

    const endStreamIdx = rawLatin1.indexOf('endstream', dataStart);
    if (endStreamIdx === -1) break;

    // Inspect preceding object dictionary (up to 400 bytes before `stream`)
    const dictSlice = rawLatin1.slice(Math.max(0, streamIdx - 400), streamIdx);
    const isImageStream = /\/Subtype\s*\/Image\b/.test(dictSlice);
    const isFlate = /\/Filter\s*(?:\[[^\]]*)?\/FlateDecode\b/.test(dictSlice);

    if (!isImageStream) {
      let dataEnd = endStreamIdx;
      while (dataEnd > dataStart && (data[dataEnd - 1] === 10 || data[dataEnd - 1] === 13)) {
        dataEnd -= 1;
      }
      const streamBytes = data.subarray(dataStart, dataEnd);
      let decodedStr = '';

      if (isFlate) {
        try {
          const inflated = await inflateStream(streamBytes, 'deflate');
          decodedStr = latin1Decoder.decode(inflated);
        } catch {
          try {
            const inflatedRaw = await inflateStream(streamBytes, 'deflate-raw');
            decodedStr = latin1Decoder.decode(inflatedRaw);
          } catch {
            decodedStr = '';
          }
        }
      } else {
        decodedStr = latin1Decoder.decode(streamBytes);
      }

      if (decodedStr && decodedStr.includes('BT')) {
        const text = extractTextFromPdfStream(decodedStr);
        if (text.trim()) {
          extractedBlocks.push(text);
        }
      }
    }

    searchPos = endStreamIdx + 9;
  }

  const combinedText = extractedBlocks.join('\n\n').trim();
  const readableAlnumCount = (combinedText.match(/[A-Za-z0-9]/g) || []).length;

  if (readableAlnumCount < 10) {
    return {
      ok: false,
      format: 'pdf',
      text: '',
      isScannedImage: true,
      notice: SCANNED_PDF_NOTICE,
      hasImageObjects,
    };
  }

  return {
    ok: true,
    format: 'pdf',
    text: combinedText,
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
