/**
 * TaxSafe Local v3.0 — Zero-Dependency 2x <canvas> PDF Raster-Burn Exporter & Forensic Auditor.
 *
 * Security & Privacy Invariants:
 * - Pure-JS minimal PDF 1.4 writer emitting ONLY rasterized Image XObjects (`2x` scale).
 * - ZERO text operators (`BT`/`ET`/`Tj`/`TJ`), ZERO `/Font` resources -> `0`-char text layer.
 * - ZERO `/Info` dictionary PII (`/Author`, `/Creator`, `/Producer`, `/Title` scrubbed).
 * - ZERO XMP `/Metadata` stream & strips JPEG EXIF/XMP/COM markers (`APP1`–`APP15`, `COM`).
 * - ZERO `/OCProperties` (OCG hidden layers) and ZERO AcroForm/annotation layers.
 * - Safari-safe offscreen `<canvas>` memory teardown (`canvas.width = 0; canvas.height = 0;`)
 *   executed unconditionally in `finally` blocks so zero pixel buffers linger in RAM.
 * - Strictly RAM-only: 0 browser storage writes, 0 network requests, 0 external CDNs.
 */

const pdfAsciiEncoder = new TextEncoder();
const pdfLatin1Decoder = new TextDecoder('latin1');

const PDF_B64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const PLACEHOLDER_SPLIT_RE = /(\[(?:REDACTED:[A-Z0-9_]+|[A-Z]+_\d+)\])/g;
const PLACEHOLDER_EXACT_RE = /^\[(?:REDACTED:[A-Z0-9_]+|[A-Z]+_\d+)\]$/;

export const DEFAULT_RASTER_SCALE = 2;
export const US_LETTER_WIDTH_PT = 612;
export const US_LETTER_HEIGHT_PT = 792;
export const MIN_PAGE_PT = 72;
export const MAX_PAGE_PT = 14400;
export const MAX_CANVAS_PIXELS = 16_000_000;

const PAGE_MARGIN_X_PT = 44;
const BODY_START_Y_PT = 68;
const FOOTER_RESERVE_PT = 36;
const LINE_HEIGHT_PT = 13.8;

/**
 * Decode standard Base64 string (or `data:...;base64,...` URI) into a `Uint8Array`
 * without relying on Node Buffer or browser-specific quirks.
 * @param {string} dataUrlOrB64
 * @returns {Uint8Array}
 */
export function dataUrlToUint8Array(dataUrlOrB64) {
  if (typeof dataUrlOrB64 !== 'string' || dataUrlOrB64.length === 0) {
    throw new Error('Expected a non-empty base64 string or data URL');
  }
  const commaIdx = dataUrlOrB64.indexOf(',');
  const b64 = (commaIdx >= 0 ? dataUrlOrB64.slice(commaIdx + 1) : dataUrlOrB64)
    .replace(/\s+/g, '')
    .replace(/=+$/g, '');

  const outLen = Math.floor((b64.length * 3) / 4);
  const out = new Uint8Array(outLen);
  let oi = 0;

  for (let i = 0; i < b64.length; i += 4) {
    const c0 = PDF_B64_CHARS.indexOf(b64[i]);
    const c1 = PDF_B64_CHARS.indexOf(b64[i + 1]);
    const c2 = i + 2 < b64.length ? PDF_B64_CHARS.indexOf(b64[i + 2]) : 0;
    const c3 = i + 3 < b64.length ? PDF_B64_CHARS.indexOf(b64[i + 3]) : 0;
    if (c0 < 0 || c1 < 0 || c2 < 0 || c3 < 0) {
      throw new Error('Invalid base64 character in raster image payload');
    }
    const n = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
    out[oi++] = (n >>> 16) & 0xff;
    if (i + 2 < b64.length) out[oi++] = (n >>> 8) & 0xff;
    if (i + 3 < b64.length) out[oi++] = n & 0xff;
  }
  return out;
}

/**
 * Strip EXIF/XMP/IPTC (`APP1`..`APP15`) and comment (`COM`) segments from a JPEG byte stream
 * while keeping SOI, JFIF `APP0`, quantization/Huffman tables, SOF, SOS scan payload, and EOI.
 * @param {Uint8Array} jpegBytes
 * @returns {Uint8Array}
 */
export function stripJpegMetadata(jpegBytes) {
  const bytes = jpegBytes instanceof Uint8Array ? jpegBytes : new Uint8Array(jpegBytes);
  if (bytes.length < 4 || bytes[0] !== 0xff || bytes[1] !== 0xd8) {
    throw new Error('Invalid JPEG stream (missing SOI 0xFFD8 header)');
  }

  const keptSegments = [bytes.subarray(0, 2)]; // SOI
  let pos = 2;
  let sawSos = false;

  while (pos + 1 < bytes.length) {
    if (bytes[pos] !== 0xff) {
      // Non-standard minimal JPEG: preserve remainder safely
      keptSegments.push(bytes.subarray(pos));
      break;
    }
    // Skip fill 0xFF bytes
    while (pos < bytes.length && bytes[pos] === 0xff) pos += 1;
    if (pos >= bytes.length) break;
    const marker = bytes[pos];
    pos += 1;

    // EOI or standalone restart markers
    if (marker === 0xd9) {
      keptSegments.push(new Uint8Array([0xff, 0xd9]));
      break;
    }
    if ((marker >= 0xd0 && marker <= 0xd7) || marker === 0x01) {
      keptSegments.push(new Uint8Array([0xff, marker]));
      continue;
    }

    // Start of Scan (SOS) — remainder is compressed image scan + EOI
    if (marker === 0xda) {
      keptSegments.push(bytes.subarray(pos - 2));
      sawSos = true;
      break;
    }

    if (pos + 1 >= bytes.length) break;
    const segLen = (bytes[pos] << 8) | bytes[pos + 1];
    if (segLen < 2 || pos + segLen > bytes.length) {
      keptSegments.push(bytes.subarray(pos - 2));
      break;
    }

    // Drop APP1..APP15 (0xE1..0xEF: EXIF/XMP/Adobe/ICC) and COM (0xFE: comments)
    const isMetadataSegment = (marker >= 0xe1 && marker <= 0xef) || marker === 0xfe;
    if (!isMetadataSegment) {
      keptSegments.push(bytes.subarray(pos - 2, pos + segLen));
    }
    pos += segLen;
  }

  if (!sawSos && keptSegments.length <= 1) {
    return new Uint8Array(bytes);
  }

  let total = 0;
  for (const seg of keptSegments) total += seg.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const seg of keptSegments) {
    out.set(seg, offset);
    offset += seg.length;
  }
  return out;
}

/**
 * Convert an RGBA pixel buffer (e.g. `ImageData.data`) to RGB24 composited over opaque white.
 * @param {Uint8Array | Uint8ClampedArray} rgbaBytes
 * @param {number} pixelWidth
 * @param {number} pixelHeight
 * @returns {Uint8Array}
 */
export function rgbaToRgbBytes(rgbaBytes, pixelWidth, pixelHeight) {
  const expected = pixelWidth * pixelHeight * 4;
  if (!rgbaBytes || rgbaBytes.length !== expected) {
    throw new Error(`Expected ${expected} RGBA bytes for ${pixelWidth}x${pixelHeight} image`);
  }
  const rgb = new Uint8Array(pixelWidth * pixelHeight * 3);
  for (let i = 0, j = 0; i < expected; i += 4, j += 3) {
    const a = rgbaBytes[i + 3] / 255;
    const inv = 1 - a;
    rgb[j] = Math.round(rgbaBytes[i] * a + 255 * inv);
    rgb[j + 1] = Math.round(rgbaBytes[i + 1] * a + 255 * inv);
    rgb[j + 2] = Math.round(rgbaBytes[i + 2] * a + 255 * inv);
  }
  return rgb;
}

function concatUint8Arrays(chunks) {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

function clampPagePt(value, fallback) {
  const num = Number(value ?? fallback);
  if (!Number.isFinite(num) || num <= 0) {
    throw new Error(`Invalid PDF positive dimension: ${value}`);
  }
  return Math.min(MAX_PAGE_PT, Math.max(MIN_PAGE_PT, num));
}

export function formatPdfNumber(n) {
  const num = Number(n);
  if (!Number.isFinite(num) || num <= 0) {
    throw new Error(`Invalid PDF positive dimension: ${n}`);
  }
  if (Number.isInteger(num)) return String(num);
  const formatted = num.toFixed(2).replace(/\.?0+$/, '');
  if (!formatted || Number(formatted) <= 0) {
    const fine = num.toFixed(6).replace(/\.?0+$/, '');
    return fine && Number(fine) > 0 ? fine : '0.01';
  }
  return formatted;
}

/**
 * Build a minimal, standards-compliant PDF 1.4 containing ONLY flattened rasterized
 * page Image XObjects.
 *
 * Forensic Guarantees:
 * - ZERO text operators (`BT`, `ET`, `Tj`, `TJ`, `Tf`) and ZERO `/Font` entries.
 * - ZERO `/Info` dictionary (no Author/Creator/Producer/Title/CreationDate/ModDate).
 * - ZERO XMP `/Metadata` stream (and JPEG EXIF/XMP/COM markers stripped).
 * - ZERO `/OCProperties` (no OCG hidden layers).
 *
 * @param {Array<{
 *   widthPt?: number,
 *   heightPt?: number,
 *   pixelWidth: number,
 *   pixelHeight: number,
 *   jpegBytes?: Uint8Array,
 *   rgbBytes?: Uint8Array,
 *   rgbaBytes?: Uint8Array,
 * }>} pages
 * @param {object} [_opts] Intentionally ignores any PII metadata options to enforce scrubbing.
 * @returns {Uint8Array}
 */
export function buildRasterBurnedPdf(pages, _opts = {}) {
  if (!Array.isArray(pages) || pages.length === 0) {
    throw new Error('buildRasterBurnedPdf requires a non-empty array of rasterized pages');
  }

  const normalizedPages = pages.map((page, idx) => {
    if (!page || typeof page !== 'object') {
      throw new Error(`Invalid raster page entry at index ${idx}`);
    }
    const widthPt = clampPagePt(page.widthPt, US_LETTER_WIDTH_PT);
    const heightPt = clampPagePt(page.heightPt, US_LETTER_HEIGHT_PT);
    const pixelWidth = Math.floor(Number(page.pixelWidth));
    const pixelHeight = Math.floor(Number(page.pixelHeight));
    if (!Number.isInteger(pixelWidth) || pixelWidth <= 0 || !Number.isInteger(pixelHeight) || pixelHeight <= 0) {
      throw new Error(`Page ${idx} requires positive integer pixelWidth and pixelHeight`);
    }

    if (page.jpegBytes instanceof Uint8Array && page.jpegBytes.length > 0) {
      return {
        widthPt,
        heightPt,
        pixelWidth,
        pixelHeight,
        filter: '/DCTDecode',
        streamBytes: stripJpegMetadata(page.jpegBytes),
      };
    }
    if (page.rgbBytes instanceof Uint8Array) {
      const expectedRgb = pixelWidth * pixelHeight * 3;
      if (page.rgbBytes.length !== expectedRgb) {
        throw new Error(`Page ${idx} rgbBytes length ${page.rgbBytes.length} !== expected ${expectedRgb}`);
      }
      return {
        widthPt,
        heightPt,
        pixelWidth,
        pixelHeight,
        filter: null,
        streamBytes: page.rgbBytes,
      };
    }
    if (page.rgbaBytes instanceof Uint8Array || page.rgbaBytes instanceof Uint8ClampedArray) {
      return {
        widthPt,
        heightPt,
        pixelWidth,
        pixelHeight,
        filter: null,
        streamBytes: rgbaToRgbBytes(page.rgbaBytes, pixelWidth, pixelHeight),
      };
    }
    throw new Error(`Page ${idx} must provide jpegBytes, rgbBytes, or rgbaBytes`);
  });

  // PDF 1.4 header + 4 high-bit binary comment bytes
  const headerBytes = new Uint8Array([
    0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x34, 0x0a, // %PDF-1.4\n
    0x25, 0xe2, 0xe3, 0xcf, 0xd3, 0x0a,                   // %<binary>\n
  ]);

  const chunks = [headerBytes];
  let byteOffset = headerBytes.length;

  const pageCount = normalizedPages.length;
  const maxObjNum = 2 + pageCount * 3;
  const offsets = new Array(maxObjNum + 1).fill(0);

  function pushBytes(u8) {
    chunks.push(u8);
    byteOffset += u8.length;
  }

  function pushAscii(str) {
    pushBytes(pdfAsciiEncoder.encode(str));
  }

  function beginObj(objNum) {
    offsets[objNum] = byteOffset;
    pushAscii(`${objNum} 0 obj\n`);
  }

  function endObj() {
    pushAscii('endobj\n');
  }

  // Object 1: Catalog (ZERO /Metadata, ZERO /OCProperties, ZERO /AcroForm)
  beginObj(1);
  pushAscii('<< /Type /Catalog /Pages 2 0 R >>\n');
  endObj();

  // Object 2: Pages Tree
  const kidsRefs = normalizedPages.map((_, i) => `${3 + i * 3} 0 R`).join(' ');
  beginObj(2);
  pushAscii(`<< /Type /Pages /Kids [${kidsRefs}] /Count ${pageCount} >>\n`);
  endObj();

  // Per-page objects: Page dict, Image XObject, Image-only Content Stream
  for (let i = 0; i < pageCount; i += 1) {
    const p = normalizedPages[i];
    const pageObjNum = 3 + i * 3;
    const imgObjNum = 4 + i * 3;
    const contentObjNum = 5 + i * 3;
    const wStr = formatPdfNumber(p.widthPt);
    const hStr = formatPdfNumber(p.heightPt);

    // Page object — strictly NO /Font dictionary
    beginObj(pageObjNum);
    pushAscii(
      `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${wStr} ${hStr}] ` +
      `/Resources << /XObject << /Im0 ${imgObjNum} 0 R >> >> ` +
      `/Contents ${contentObjNum} 0 R >>\n`
    );
    endObj();

    // Image XObject
    const filterPart = p.filter ? ` /Filter ${p.filter}` : '';
    beginObj(imgObjNum);
    pushAscii(
      `<< /Type /XObject /Subtype /Image /Width ${p.pixelWidth} /Height ${p.pixelHeight} ` +
      `/ColorSpace /DeviceRGB /BitsPerComponent 8${filterPart} /Length ${p.streamBytes.length} >>\nstream\n`
    );
    pushBytes(p.streamBytes);
    pushAscii('\nendstream\n');
    endObj();

    // Content stream — ONLY graphics state + matrix + Do operator (ZERO text ops)
    const contentCmd = `q\n${wStr} 0 0 ${hStr} 0 0 cm\n/Im0 Do\nQ\n`;
    const contentBytes = pdfAsciiEncoder.encode(contentCmd);
    beginObj(contentObjNum);
    pushAscii(`<< /Length ${contentBytes.length} >>\nstream\n`);
    pushBytes(contentBytes);
    pushAscii('endstream\n');
    endObj();
  }

  // Cross-reference table
  const xrefOffset = byteOffset;
  pushAscii(`xref\n0 ${maxObjNum + 1}\n`);
  pushAscii('0000000000 65535 f \n');
  for (let objNum = 1; objNum <= maxObjNum; objNum += 1) {
    pushAscii(`${String(offsets[objNum]).padStart(10, '0')} 00000 n \n`);
  }

  // Trailer — STRICTLY NO /Info dictionary
  pushAscii(
    `trailer\n<< /Size ${maxObjNum + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`
  );

  return concatUint8Arrays(chunks);
}

/**
 * Safari-safe memory teardown for offscreen `<canvas>` backing stores.
 * Immediately clears pixels and zeros both dimensions so iOS/macOS WebKit releases VRAM/RAM.
 * @param {HTMLCanvasElement | { width: number, height: number, getContext?: Function }} canvas
 */
export function teardownCanvas(canvas) {
  if (!canvas) return;
  try {
    const ctx = typeof canvas.getContext === 'function' ? canvas.getContext('2d') : null;
    if (ctx && typeof ctx.clearRect === 'function') {
      ctx.clearRect(0, 0, canvas.width || 0, canvas.height || 0);
    }
  } catch {
    // Ignore context teardown errors in headless mocks
  }
  canvas.width = 0;
  canvas.height = 0;
}

/**
 * Derive maximum body lines per page dynamically from `heightPt` so landscape or custom
 * pages never clip lines below the canvas bottom or over the footer.
 * @param {number} [heightPt=US_LETTER_HEIGHT_PT]
 * @returns {number}
 */
export function computeMaxLinesPerPage(heightPt = US_LETTER_HEIGHT_PT) {
  const clampedH = clampPagePt(heightPt, US_LETTER_HEIGHT_PT);
  return Math.max(1, Math.floor((clampedH - BODY_START_Y_PT - FOOTER_RESERVE_PT) / LINE_HEIGHT_PT));
}

function mergeAdjacentTextSegments(segments) {
  const merged = [];
  for (const seg of segments) {
    if (!seg || !seg.text) continue;
    const prev = merged[merged.length - 1];
    if (seg.type === 'text' && prev && prev.type === 'text') {
      prev.text += seg.text;
    } else {
      merged.push({ type: seg.type, text: seg.text });
    }
  }
  return merged;
}

/**
 * Wrap and paginate scrubbed text into page line arrays with placeholder segments marked
 * for opaque black bar burn-in. Tokenizes placeholders BEFORE wrapping so `[SSN_1]` /
 * `[CLIENT_1]` atoms are NEVER split mid-token across line breaks (even on no-space CSV lines).
 * Never accepts or outputs raw unredacted PII.
 *
 * @param {string} redactedText
 * @param {{
 *   maxCharsPerLine?: number,
 *   maxLinesPerPage?: number,
 *   widthPt?: number,
 *   heightPt?: number,
 *   maxLineWidth?: number,
 *   measureSegment?: (seg: { type: 'text' | 'redacted', text: string }) => number,
 * }} [opts]
 * @returns {Array<Array<Array<{ type: 'text' | 'redacted', text: string }>>>}
 */
export function paginateRedactedTextForPdf(redactedText, opts = {}) {
  const widthPt = clampPagePt(opts.widthPt, US_LETTER_WIDTH_PT);
  const heightPt = clampPagePt(opts.heightPt, US_LETTER_HEIGHT_PT);
  const defaultChars = Math.max(20, Math.floor((widthPt - PAGE_MARGIN_X_PT * 2) / 6.1));
  const maxCharsPerLine = Math.max(10, Number(opts.maxCharsPerLine ?? defaultChars));
  const maxLinesPerPage = Math.max(1, Number(opts.maxLinesPerPage ?? computeMaxLinesPerPage(heightPt)));

  const useCustomMeasure =
    typeof opts.measureSegment === 'function' && Number.isFinite(opts.maxLineWidth) && opts.maxLineWidth > 0;
  const maxWidth = useCustomMeasure ? Number(opts.maxLineWidth) : maxCharsPerLine;
  const measure = useCustomMeasure
    ? opts.measureSegment
    : (seg) => seg.text.length;

  const normalized = String(redactedText ?? '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const rawLines = normalized.split('\n');
  const wrappedSegmentLines = [];

  for (const rawLine of rawLines) {
    if (rawLine.length === 0) {
      wrappedSegmentLines.push([]);
      continue;
    }

    // 1. Tokenize placeholders FIRST so every `[TOKEN_N]` is an indivisible atom
    const rawParts = rawLine.split(PLACEHOLDER_SPLIT_RE).filter((p) => p.length > 0);
    const atoms = [];
    for (const part of rawParts) {
      if (PLACEHOLDER_EXACT_RE.test(part)) {
        atoms.push({ type: 'redacted', text: part });
      } else {
        // Split plain text into whitespace + non-whitespace tokens for clean word wrapping
        const subParts = part.split(/([ \t]+)/).filter((s) => s.length > 0);
        for (const sub of subParts) {
          atoms.push({ type: 'text', text: sub });
        }
      }
    }

    // 2. Accumulate atoms onto visual lines without EVER splitting a 'redacted' atom
    let currentLine = [];
    let currentWidth = 0;

    const flushLine = () => {
      wrappedSegmentLines.push(mergeAdjacentTextSegments(currentLine));
      currentLine = [];
      currentWidth = 0;
    };

    for (const atom of atoms) {
      const isSpace = atom.type === 'text' && /^[ \t]+$/.test(atom.text);
      if (isSpace && currentLine.length === 0) {
        continue;
      }

      const atomW = measure(atom);

      if (currentLine.length > 0 && currentWidth + atomW > maxWidth) {
        flushLine();
        if (isSpace) continue;
      }

      if (atom.type === 'redacted') {
        // Indivisible atom: always stays intact on a single line
        currentLine.push(atom);
        currentWidth += atomW;
        continue;
      }

      // Plain-text word wider than an entire line: split ONLY plain text by char chunks
      if (atomW > maxWidth && atom.text.length > 1) {
        let remaining = atom.text;
        while (remaining.length > 0) {
          const avail = Math.max(1, maxWidth - currentWidth);
          // Binary search longest prefix fitting `avail`
          let lo = 1;
          let hi = remaining.length;
          let best = 1;
          if (measure({ type: 'text', text: remaining }) <= avail) {
            best = remaining.length;
          } else {
            while (lo <= hi) {
              const mid = (lo + hi) >> 1;
              const chunkW = measure({ type: 'text', text: remaining.slice(0, mid) });
              if (chunkW <= avail) {
                best = mid;
                lo = mid + 1;
              } else {
                hi = mid - 1;
              }
            }
          }
          const piece = remaining.slice(0, best);
          const pieceSeg = { type: 'text', text: piece };
          currentLine.push(pieceSeg);
          currentWidth += measure(pieceSeg);
          remaining = remaining.slice(best);
          if (remaining.length > 0) {
            flushLine();
          }
        }
      } else {
        currentLine.push(atom);
        currentWidth += atomW;
      }
    }

    if (currentLine.length > 0) {
      flushLine();
    }
  }

  if (wrappedSegmentLines.length === 0) {
    wrappedSegmentLines.push([]);
  }

  const pages = [];
  for (let i = 0; i < wrappedSegmentLines.length; i += maxLinesPerPage) {
    pages.push(wrappedSegmentLines.slice(i, i + maxLinesPerPage));
  }

  return pages;
}

/**
 * Render scrubbed text onto offscreen `2x` scale `<canvas>` pages, burn opaque solid black
 * (`#000000`) redaction bars directly into the pixel buffer over every redacted span, encode
 * as a flattened image-only PDF 1.4 (`0`-char text layer), and execute Safari-safe canvas
 * teardown (`canvas.width = 0; canvas.height = 0;`) for every page immediately.
 *
 * Enforces:
 * - Page dimensions clamped to `[72, 14400]` pt.
 * - Safari-safe canvas pixel cap `widthPx * heightPx <= 16_000_000` (auto-downscales if needed).
 * - Dynamic `maxLinesPerPage` from `heightPt` & pixel-width wrapping via `ctx.measureText`.
 * - Indivisible `[TOKEN_N]` atom wrapping (never splits redaction tokens across lines).
 *
 * @param {string} redactedText
 * @param {{
 *   scale?: number,
 *   widthPt?: number,
 *   heightPt?: number,
 *   jpegQuality?: number,
 *   createCanvas?: () => any,
 * }} [opts]
 * @returns {{
 *   pdfBytes: Uint8Array,
 *   pageCount: number,
 *   scale: number,
 *   widthPt: number,
 *   heightPt: number,
 *   widthPx: number,
 *   heightPx: number,
 *   redactedBarCount: number,
 *   teardownCount: number,
 *   byteLength: number,
 * }}
 */
export function renderRedactedPagesToRasterPdf(redactedText, opts = {}) {
  const widthPt = clampPagePt(opts.widthPt, US_LETTER_WIDTH_PT);
  const heightPt = clampPagePt(opts.heightPt, US_LETTER_HEIGHT_PT);
  let scale = Math.max(DEFAULT_RASTER_SCALE, Number(opts.scale ?? DEFAULT_RASTER_SCALE));
  if (!Number.isFinite(scale)) scale = DEFAULT_RASTER_SCALE;

  let widthPx = Math.round(widthPt * scale);
  let heightPx = Math.round(heightPt * scale);
  if (widthPx * heightPx > MAX_CANVAS_PIXELS) {
    scale = Math.sqrt(MAX_CANVAS_PIXELS / (widthPt * heightPt));
    widthPx = Math.max(1, Math.floor(widthPt * scale));
    heightPx = Math.max(1, Math.floor(heightPt * scale));
  }

  const jpegQuality = Math.min(0.98, Math.max(0.6, Number(opts.jpegQuality ?? 0.92)));

  const createCanvas =
    typeof opts.createCanvas === 'function'
      ? opts.createCanvas
      : () => {
          if (typeof document === 'undefined' || typeof document.createElement !== 'function') {
            throw new Error('Canvas factory required outside browser DOM environment');
          }
          return document.createElement('canvas');
        };

  const rasterPages = [];
  let redactedBarCount = 0;
  let teardownCount = 0;

  const marginX = Math.round(PAGE_MARGIN_X_PT * scale);
  const headerY = Math.round(36 * scale);
  const bodyStartY = Math.round(BODY_START_Y_PT * scale);
  const lineHeight = Math.round(LINE_HEIGHT_PT * scale);
  const fontSize = Math.round(10 * scale);
  const charWidthFallback = Math.max(1, Math.round(6.1 * scale));
  const padX = Math.max(1, Math.round(2 * scale));
  const minBarWidth = Math.max(4, Math.round(24 * scale));
  const maxLineWidthPx = Math.max(charWidthFallback * 10, widthPx - marginX * 2);

  function measureTextPx(ctx, text) {
    const measured =
      typeof ctx.measureText === 'function'
        ? Number(ctx.measureText(text)?.width || 0)
        : 0;
    return measured > 0 ? measured : text.length * charWidthFallback;
  }

  function measureSegmentPx(ctx, seg) {
    const textW = measureTextPx(ctx, seg.text);
    if (seg.type === 'redacted') {
      return Math.max(minBarWidth, Math.ceil(textW) + padX * 2);
    }
    return textW;
  }

  function renderSinglePage(canvas, ctx, lines, pageIdx, totalPages) {
    // Opaque white page background
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, widthPx, heightPx);

    // Non-PII header bar
    ctx.fillStyle = '#0f172a';
    ctx.font = `bold ${Math.round(9 * scale)}px monospace`;
    ctx.fillText(
      `TAXSAFE LOCAL — FLATTENED REDACTED COPY (2x RASTER-BURN · 0-CHAR TEXT LAYER)  Page ${pageIdx + 1}/${totalPages}`,
      marginX,
      headerY
    );
    ctx.fillStyle = '#cbd5e1';
    ctx.fillRect(marginX, headerY + Math.round(8 * scale), widthPx - marginX * 2, Math.max(1, Math.round(scale)));

    // Body text + opaque black redaction bars burned directly into pixel buffer
    ctx.font = `${fontSize}px monospace`;
    let cursorY = bodyStartY;

    for (const segments of lines) {
      let cursorX = marginX;
      for (const seg of segments) {
        const segWidth = measureTextPx(ctx, seg.text);

        if (seg.type === 'redacted') {
          // Burn solid opaque black redaction bar directly at cursorX (never overlapping previous text)
          const barHeight = Math.round(11.5 * scale);
          const barY = cursorY - Math.round(9.5 * scale);
          const barW = Math.max(minBarWidth, Math.ceil(segWidth) + padX * 2);
          ctx.fillStyle = '#000000';
          ctx.fillRect(cursorX, barY, barW, barHeight);
          redactedBarCount += 1;
          cursorX += barW;
        } else {
          ctx.fillStyle = '#0f172a';
          ctx.fillText(seg.text, cursorX, cursorY);
          cursorX += segWidth;
        }
      }
      cursorY += lineHeight;
    }

    // Non-PII Circular 230 / IRC §7216 footer
    const footerY = heightPx - Math.round(26 * scale);
    ctx.fillStyle = '#64748b';
    ctx.font = `${Math.round(7.5 * scale)}px sans-serif`;
    ctx.fillText(
      'Circular 230 / IRC §7216 Notice: Local image-only de-identification utility by Hypnotic Assembly LLC. Not IRS-endorsed. Visually review before sharing.',
      marginX,
      footerY
    );

    // Encode rasterized bitmap into JPEG (browser canvas) or RGB24 fallback (headless mock)
    let pageRecord = null;
    if (typeof canvas.toDataURL === 'function') {
      const dataUrl = canvas.toDataURL('image/jpeg', jpegQuality);
      if (typeof dataUrl === 'string' && dataUrl.startsWith('data:image/jpeg;base64,')) {
        pageRecord = {
          widthPt,
          heightPt,
          pixelWidth: widthPx,
          pixelHeight: heightPx,
          jpegBytes: dataUrlToUint8Array(dataUrl),
        };
      }
    }

    if (!pageRecord && typeof ctx.getImageData === 'function') {
      const imgData = ctx.getImageData(0, 0, widthPx, heightPx);
      pageRecord = {
        widthPt,
        heightPt,
        pixelWidth: widthPx,
        pixelHeight: heightPx,
        rgbaBytes: imgData.data,
      };
    }

    if (!pageRecord) {
      throw new Error('Canvas did not return JPEG data URL or ImageData pixel buffer');
    }

    return pageRecord;
  }

  // Create page 0 canvas first so pagination uses exact `ctx.measureText()` without leaking an extra canvas
  let paginatedPages = null;
  const firstCanvas = createCanvas();
  firstCanvas.width = widthPx;
  firstCanvas.height = heightPx;

  try {
    const firstCtx = firstCanvas.getContext('2d');
    if (!firstCtx) {
      throw new Error('Unable to acquire 2D canvas context for PDF raster-burn');
    }
    firstCtx.font = `${fontSize}px monospace`;

    paginatedPages = paginateRedactedTextForPdf(redactedText, {
      ...opts,
      widthPt,
      heightPt,
      maxLineWidth: maxLineWidthPx,
      measureSegment: (seg) => measureSegmentPx(firstCtx, seg),
    });

    const firstPageRecord = renderSinglePage(firstCanvas, firstCtx, paginatedPages[0], 0, paginatedPages.length);
    rasterPages.push(firstPageRecord);
  } finally {
    // Mandatory Safari-safe memory teardown
    teardownCanvas(firstCanvas);
    teardownCount += 1;
  }

  for (let pageIdx = 1; pageIdx < paginatedPages.length; pageIdx += 1) {
    const canvas = createCanvas();
    canvas.width = widthPx;
    canvas.height = heightPx;

    try {
      const ctx = canvas.getContext('2d');
      if (!ctx) {
        throw new Error('Unable to acquire 2D canvas context for PDF raster-burn');
      }
      const pageRecord = renderSinglePage(canvas, ctx, paginatedPages[pageIdx], pageIdx, paginatedPages.length);
      rasterPages.push(pageRecord);
    } finally {
      // Mandatory Safari-safe memory teardown
      teardownCanvas(canvas);
      teardownCount += 1;
    }
  }

  const pdfBytes = buildRasterBurnedPdf(rasterPages);
  return {
    pdfBytes,
    pageCount: rasterPages.length,
    scale,
    widthPt,
    heightPt,
    widthPx,
    heightPx,
    redactedBarCount,
    teardownCount,
    byteLength: pdfBytes.length,
  };
}

// ============================================================================
// Automated 0-Char Forensic PDF Text-Layer & Metadata Audit Helpers
// ============================================================================

/**
 * Return the PDF structural Latin-1 view with binary `/Subtype /Image` stream payloads
 * blanked out so operator & dictionary checks inspect real PDF objects without false hits
 * from random image compression bytes.
 * @param {Uint8Array} pdfBytes
 * @returns {string}
 */
export function stripImageStreamPayloads(pdfBytes) {
  const bytes = pdfBytes instanceof Uint8Array ? pdfBytes : new Uint8Array(pdfBytes);
  const raw = pdfLatin1Decoder.decode(bytes);
  let out = '';
  let cursor = 0;

  while (cursor < raw.length) {
    const streamIdx = raw.indexOf('stream', cursor);
    if (streamIdx === -1) {
      out += raw.slice(cursor);
      break;
    }

    const after = raw[streamIdx + 6];
    let dataStart = streamIdx + 6;
    if (after === '\r' && raw[streamIdx + 7] === '\n') dataStart = streamIdx + 8;
    else if (after === '\n' || after === '\r') dataStart = streamIdx + 7;
    else {
      out += raw.slice(cursor, streamIdx + 6);
      cursor = streamIdx + 6;
      continue;
    }

    const endStreamIdx = raw.indexOf('endstream', dataStart);
    if (endStreamIdx === -1) {
      out += raw.slice(cursor);
      break;
    }

    const dictSlice = raw.slice(Math.max(0, streamIdx - 400), streamIdx);
    const isImageStream = /\/Subtype\s*\/Image\b/.test(dictSlice);
    if (isImageStream) {
      out += raw.slice(cursor, dataStart);
      out += '\n';
      out += raw.slice(endStreamIdx, endStreamIdx + 9);
    } else {
      out += raw.slice(cursor, endStreamIdx + 9);
    }
    cursor = endStreamIdx + 9;
  }

  return out;
}

/**
 * Forensically count extractable text-layer characters inside a PDF byte buffer.
 * Returns `0` for flattened raster-burned image-only PDFs and `> 0` for any PDF containing
 * `BT ... ET` / `Tj` / `TJ` / `'` / `"` text operators.
 *
 * @param {Uint8Array} pdfBytes
 * @returns {number}
 */
export function extractPdfTextChars(pdfBytes) {
  const structural = stripImageStreamPayloads(pdfBytes);
  let totalChars = 0;

  // Extract from BT ... ET text blocks
  const btRegex = /\bBT\b([\s\S]*?)\bET\b/g;
  let btMatch;
  while ((btMatch = btRegex.exec(structural)) !== null) {
    const block = btMatch[1];

    // Literal strings followed by Tj, ', or "
    const litRe = /\(((?:\\.|[^\\()])*)\)\s*(?:Tj|'|\")/g;
    let m;
    while ((m = litRe.exec(block)) !== null) {
      totalChars += m[1].replace(/\\./g, 'x').length;
    }

    // Hex strings followed by Tj or '
    const hexRe = /<([0-9A-Fa-f\s]+)>\s*(?:Tj|')/g;
    while ((m = hexRe.exec(block)) !== null) {
      const hex = m[1].replace(/\s+/g, '');
      const isUtf16 = hex.toUpperCase().startsWith('FEFF') && hex.length >= 8;
      totalChars += isUtf16 ? Math.floor((hex.length - 4) / 4) : Math.floor(hex.length / 2);
    }

    // TJ arrays: [(abc) -120 (def)] TJ
    const tjArrRe = /\[([\s\S]*?)\]\s*TJ\b/g;
    while ((m = tjArrRe.exec(block)) !== null) {
      const inner = m[1];
      const innerLitRe = /\(((?:\\.|[^\\()])*)\)/g;
      let im;
      while ((im = innerLitRe.exec(inner)) !== null) {
        totalChars += im[1].replace(/\\./g, 'x').length;
      }
      const innerHexRe = /<([0-9A-Fa-f\s]+)>/g;
      while ((im = innerHexRe.exec(inner)) !== null) {
        const hex = im[1].replace(/\s+/g, '');
        totalChars += Math.floor(hex.length / 2);
      }
    }
  }

  return totalChars;
}

function indexOfSubarray(haystack, needle) {
  if (needle.length === 0 || needle.length > haystack.length) return -1;
  outer: for (let i = 0; i <= haystack.length - needle.length; i += 1) {
    for (let j = 0; j < needle.length; j += 1) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}

function encodeUtf16Be(str) {
  const out = new Uint8Array(str.length * 2);
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    out[i * 2] = (code >> 8) & 0xff;
    out[i * 2 + 1] = code & 0xff;
  }
  return out;
}

/**
 * Full automated forensic audit of a raster-burned PDF binary.
 * Verifies 0 text-layer characters, zero PDF text operators, zero `/Info` PII,
 * zero XMP `/Metadata`, zero `/OCProperties`, valid PDF 1.4 structure, and
 * zero raw sensitive string bytes anywhere in the binary (UTF-8 or UTF-16BE).
 *
 * @param {Uint8Array} pdfBytes
 * @param {string[]} [forbiddenStrings=[]]
 */
export function auditRasterBurnedPdf(pdfBytes, forbiddenStrings = []) {
  const bytes = pdfBytes instanceof Uint8Array ? pdfBytes : new Uint8Array(pdfBytes);
  const structural = stripImageStreamPayloads(bytes);
  const rawAll = pdfLatin1Decoder.decode(bytes);
  const errors = [];

  const hasPdfHeader = rawAll.startsWith('%PDF-1.4');
  if (!hasPdfHeader) errors.push('Missing %PDF-1.4 header');

  const hasXref = structural.includes('\nxref\n') && structural.includes('\nstartxref\n');
  if (!hasXref) errors.push('Missing xref/startxref table');

  const hasEof = rawAll.trimEnd().endsWith('%%EOF');
  if (!hasEof) errors.push('Missing %%EOF trailer');

  const imageMatches = structural.match(/\/Subtype\s*\/Image\b/g) || [];
  const imageObjectCount = imageMatches.length;
  if (imageObjectCount < 1) errors.push('PDF contains zero /Subtype /Image XObjects');

  const textCharCount = extractPdfTextChars(bytes);
  if (textCharCount !== 0) errors.push(`PDF contains ${textCharCount} extractable text-layer characters`);

  const hasTextOperators = /\b(?:BT|ET|Tj|TJ|Tf)\b|\/Font\b/.test(structural);
  if (hasTextOperators) errors.push('PDF contains forbidden text operators or /Font resource');

  const hasInfoDict = /\/(?:Info|Author|Creator|Producer|Title|Subject|Keywords)\b/.test(structural);
  if (hasInfoDict) errors.push('PDF contains forbidden /Info PII metadata dictionary');

  const hasXmpMetadata = /\/Metadata\b|x:xmpmeta|rdf:RDF/i.test(rawAll);
  if (hasXmpMetadata) errors.push('PDF contains forbidden XMP /Metadata stream');

  const hasOcgLayers = /\/(?:OCProperties|OCGs)\b/.test(rawAll);
  if (hasOcgLayers) errors.push('PDF contains forbidden /OCProperties hidden OCG layers');

  const leakedStrings = [];
  for (const secret of forbiddenStrings) {
    if (typeof secret !== 'string' || secret.length === 0) continue;
    const utf8Needle = pdfAsciiEncoder.encode(secret);
    const utf16Needle = encodeUtf16Be(secret);
    if (indexOfSubarray(bytes, utf8Needle) !== -1 || indexOfSubarray(bytes, utf16Needle) !== -1) {
      leakedStrings.push(secret);
    }
  }
  if (leakedStrings.length > 0) {
    errors.push(`Raw sensitive bytes leaked in PDF binary (${leakedStrings.length} match(es))`);
  }

  return {
    passed: errors.length === 0,
    hasPdfHeader,
    hasXref,
    hasEof,
    imageObjectCount,
    textCharCount,
    hasTextOperators,
    hasInfoDict,
    hasXmpMetadata,
    hasOcgLayers,
    leakedStrings,
    errors,
  };
}
