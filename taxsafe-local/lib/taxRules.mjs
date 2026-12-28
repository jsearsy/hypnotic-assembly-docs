/**
 * High-precision US Tax, Accounting & PII detection rules with strict validators
 * and false-positive guards (100% browser-safe ES module, zero Node builtins).
 */

/**
 * Valid IRS EIN two-digit campus prefixes (IRS Pub 1635 / official prefix table).
 */
export const VALID_IRS_EIN_PREFIXES = new Set([
  '01', '02', '03', '04', '05', '06',
  '10', '11', '12', '13', '14', '15', '16',
  '20', '21', '22', '23', '24', '25', '26', '27',
  '30', '31', '32', '33', '34', '35', '36', '37', '38', '39',
  '40', '41', '42', '43', '44', '45', '46', '47', '48',
  '50', '51', '52', '53', '54', '55', '56', '57', '58', '59',
  '60', '61', '62', '63', '64', '65', '66', '67', '68',
  '71', '72', '73', '74', '75', '76', '77',
  '80', '81', '82', '83', '84', '85', '86', '87', '88',
  '90', '91', '92', '93', '94', '95', '98', '99',
]);

/**
 * Default safe non-PII tax/accounting terms that must never be falsely flagged.
 */
export const DEFAULT_TAX_ALLOWLIST = [
  'IRS',
  'FTC',
  'AICPA',
  'Treasury',
  'Form 1040',
  'Form 1040-SR',
  'Form 1040-NR',
  'Form 1040-X',
  'Form W-2',
  'Form W-4',
  'Form W-9',
  'Form 1099',
  'Form 1099-NEC',
  'Form 1099-MISC',
  'Form 1099-INT',
  'Form 1099-DIV',
  'Form 1099-B',
  'Form 1099-K',
  'Form 1099-R',
  'Form 1098',
  'Form 1120',
  'Form 1120-S',
  'Form 1065',
  'Form 8879',
  'Schedule A',
  'Schedule B',
  'Schedule C',
  'Schedule D',
  'Schedule E',
  'Schedule K-1',
  'Schedule SE',
  '1040',
  'W-2',
  'W-4',
  'W-9',
  '1099',
  '1099-NEC',
  '1099-MISC',
  '1099-INT',
  '1099-DIV',
  '1099-K',
  '1099-R',
  '1098',
  '1120',
  '1120-S',
  '1065',
  'K-1',
  'Circular 230',
  'Pub 4557',
  'IRC 7216',
  'IRC §7216',
  'Internal Revenue Service',
  'Social Security Administration',
  'Hypnotic Assembly LLC',
];

/**
 * Validate a 9-digit US ABA Routing Transit Number using the official 3-7-1 checksum
 * and Federal Reserve routing symbol ranges (00-12, 21-32, 61-72, 80).
 * @param {string} raw
 * @returns {boolean}
 */
export function isValidAbaRouting(raw) {
  if (typeof raw !== 'string') return false;
  const digits = raw.replace(/[\s-]/g, '');
  if (!/^\d{9}$/.test(digits)) return false;
  if (/^(\d)\1{8}$/.test(digits)) return false;

  const prefix = Number(digits.slice(0, 2));
  const validPrefix =
    (prefix >= 1 && prefix <= 12) ||
    (prefix >= 21 && prefix <= 32) ||
    (prefix >= 61 && prefix <= 72) ||
    prefix === 80;
  if (!validPrefix) return false;

  const d = Array.from(digits, (ch) => Number(ch));
  const sum =
    3 * (d[0] + d[3] + d[6]) +
    7 * (d[1] + d[4] + d[7]) +
    1 * (d[2] + d[5] + d[8]);
  return sum % 10 === 0;
}

/**
 * Validate an EIN string (`XX-XXXXXXX`, `XX XXXXXXX`, `XX–XXXXXXX`, or 9 digits when labeled)
 * against official IRS campus prefixes.
 * @param {string} raw
 * @returns {boolean}
 */
export function isValidIrsEin(raw) {
  if (typeof raw !== 'string') return false;
  const match = raw.trim().match(/^(\d{2})[-\s\u2010-\u2015]?(\d{7})$/);
  if (!match) return false;
  if (match[2] === '0000000') return false;
  return VALID_IRS_EIN_PREFIXES.has(match[1]);
}

/**
 * Validate an SSN string (`AAA-GG-SSSS`, `AAA GG SSSS`, `AAA.GG.SSSS`, `AAA–GG–SSSS`, or 9 digits).
 * Rejects invalid area numbers (000, 666, 900-999), group 00, and serial 0000.
 * @param {string} raw
 * @returns {boolean}
 */
export function isValidSsn(raw) {
  if (typeof raw !== 'string') return false;
  const digits = raw.replace(/[\s.\-\u2010-\u2015]/g, '');
  if (!/^\d{9}$/.test(digits)) return false;
  const area = Number(digits.slice(0, 3));
  const group = Number(digits.slice(3, 5));
  const serial = Number(digits.slice(5, 9));
  if (area === 0 || area === 666 || area >= 900) return false;
  if (group === 0 || serial === 0) return false;
  return true;
}

/**
 * Validate an IRS ITIN (`9XX-XX-XXXX`) where the 4th-5th digits fall in valid IRS ranges.
 * @param {string} raw
 * @returns {boolean}
 */
export function isValidItin(raw) {
  if (typeof raw !== 'string') return false;
  const digits = raw.replace(/[\s.\-\u2010-\u2015]/g, '');
  if (!/^\d{9}$/.test(digits)) return false;
  if (digits[0] !== '9') return false;
  const mid = Number(digits.slice(3, 5));
  const validMid =
    (mid >= 50 && mid <= 65) ||
    (mid >= 70 && mid <= 88) ||
    (mid >= 90 && mid <= 92) ||
    (mid >= 94 && mid <= 99);
  if (!validMid) return false;
  const serial = Number(digits.slice(5, 9));
  return serial > 0;
}

/**
 * Guard helper: returns true if the match looks like a tax form, tax year, or dollar amount.
 * @param {string} raw
 * @param {string} text
 * @param {number} start
 * @returns {boolean}
 */
export function isTaxFalsePositive(raw, text, start) {
  const trimmed = raw.trim();
  // Currency amounts like $1,234.56
  if (/^\$?\d{1,3}(?:,\d{3})*(?:\.\d{2})?$/.test(trimmed)) return true;
  if (start > 0 && text[start - 1] === '$') return true;
  // Tax years 1990-2040 standalone
  if (/^(?:199\d|20[0-4]\d)$/.test(trimmed)) return true;
  // IRS form identifiers like 1040, W-2, 1099-NEC, 1120-S
  if (/^(?:Form\s+)?(?:1040(?:-[A-Z]{1,3})?|W-[249]|109[89](?:-[A-Z]{1,4})?|1120(?:-S)?|1065|8879|K-1)$/i.test(trimmed)) {
    return true;
  }
  return false;
}

/**
 * Non-client phrases that can follow generic headings or salutations.
 */
const NON_NAME_PHRASES = new Set([
  'internal revenue service',
  'social security administration',
  'taxpayer identification number',
  'direct deposit',
  'federal tax',
  'state tax',
  'estimated tax',
  'filing status',
  'married filing jointly',
  'married filing separately',
  'head of household',
  'adjusted gross income',
  'standard deduction',
  'itemized deductions',
  'tax year',
  'form 1040',
  'schedule c',
  'schedule e',
  'schedule k-1',
  'w-2 wage',
  'bank account',
  'routing number',
  'account number',
  'date of birth',
  'mailing address',
  'home address',
  'billing address',
  'email address',
  'phone number',
  'sir or madam',
  'whom it may concern',
  'valued client',
  'tax client',
  'taxpayer',
  'business owner',
  'accounting team',
  'tax team',
  'audit team',
  'client services',
  'customer support',
  'human resources',
  'payroll department',
  'accounts payable',
  'accounts receivable',
  'revenue officer',
  'irs agent',
]);

/**
 * Build a case-insensitive ASCII literal pattern so labels/suffixes match Title Case,
 * ALL-CAPS, and lowercase without forcing `/i` onto case-sensitive Unicode name tokens.
 * @param {string} word
 * @returns {string}
 */
function ciWord(word) {
  return Array.from(word, (ch) => {
    if (/[A-Za-z]/.test(ch)) return `[${ch.toUpperCase()}${ch.toLowerCase()}]`;
    return ch.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }).join('');
}

/**
 * Build a Title-Case or ALL-CAPS pattern for street suffixes so lowercase prose words
 * (e.g., "way", "court", "place") never falsely trigger standalone address matching.
 * @param {string} word
 * @param {boolean} [optionalDot=false]
 * @returns {string}
 */
function titleOrUpper(word, optionalDot = false) {
  const title = word[0].toUpperCase() + word.slice(1).toLowerCase();
  const upper = word.toUpperCase();
  const dot = optionalDot ? '\\.?' : '';
  return title === upper ? `${upper}${dot}` : `(?:${title}|${upper})${dot}`;
}

/**
 * Separator after explicit labels (`SSN`, `EIN`, `Account`, `DOB`, `Routing`):
 * supports optional `:` / `#` / `=` / `-`, horizontal whitespace, and a single newline
 * (common in `.docx` table cells and IRS transcript exports).
 */
const EXPLICIT_LABEL_SEP = '(?:[ \\t]*[:#=-][ \\t]*(?:\\r?\\n[ \\t]*)?|(?:[ \\t]*\\r?\\n|[ \\t]+)[ \\t]*)';

/**
 * Separator after name/address labels requiring an explicit delimiter (`:`, `=`, `-`),
 * with optional single newline for table/form layouts.
 */
const COLON_LABEL_SEP = '[ \\t]*[:=-][ \\t]*(?:\\r?\\n[ \\t]*)?';

const STREET_SUFFIXES = [
  titleOrUpper('Street'),
  titleOrUpper('St', true),
  titleOrUpper('Avenue'),
  titleOrUpper('Ave', true),
  titleOrUpper('Road'),
  titleOrUpper('Rd', true),
  titleOrUpper('Boulevard'),
  titleOrUpper('Blvd', true),
  titleOrUpper('Drive'),
  titleOrUpper('Dr', true),
  titleOrUpper('Lane'),
  titleOrUpper('Ln', true),
  titleOrUpper('Court'),
  titleOrUpper('Ct', true),
  titleOrUpper('Way'),
  titleOrUpper('Place'),
  titleOrUpper('Pl', true),
  titleOrUpper('Parkway'),
  titleOrUpper('Pkwy', true),
  titleOrUpper('Circle'),
  titleOrUpper('Cir', true),
  titleOrUpper('Terrace'),
  titleOrUpper('Ter', true),
  titleOrUpper('Trail'),
  titleOrUpper('Trl', true),
  titleOrUpper('Highway'),
  titleOrUpper('Hwy', true),
].join('|');

const UNIT_DESIGNATORS = [
  ciWord('Apt'),
  ciWord('Suite'),
  ciWord('Ste'),
  ciWord('Unit'),
  ciWord('Bldg'),
  ciWord('Floor'),
  ciWord('Fl'),
].join('|');

const NAME_LABELS = [
  'Taxpayer',
  'Client',
  'Spouse',
  'Dependent',
  'Employee',
  'Employer',
  'Recipient',
  'Payer',
  'Beneficiary',
  'Owner',
  'Partner',
  'Member',
  'Contact',
  'Preparer',
].map(ciWord).join('|');

const NAME_SUFFIXES = [
  `${ciWord('Jr')}\\.?`,
  `${ciWord('Sr')}\\.?`,
  'II',
  'III',
  'IV',
  ciWord('LLC'),
  'L\\.L\\.C\\.',
  'l\\.l\\.c\\.',
  `${ciWord('Inc')}\\.?`,
  `${ciWord('Corp')}\\.?`,
  ciWord('Corporation'),
  ciWord('LLP'),
  'L\\.L\\.P\\.',
  ciWord('PLLC'),
  'P\\.L\\.L\\.C\\.',
  ciWord('PC'),
  'P\\.C\\.',
  `${ciWord('Ltd')}\\.?`,
].join('|');

const ENTITY_SUFFIXES = [
  ciWord('LLC'),
  'L\\.L\\.C\\.',
  `${ciWord('Inc')}\\.?`,
  `${ciWord('Corp')}\\.?`,
  ciWord('Corporation'),
  ciWord('LLP'),
  'L\\.L\\.P\\.',
  ciWord('PLLC'),
  'P\\.L\\.L\\.C\\.',
  ciWord('PC'),
  'P\\.C\\.',
  `${ciWord('Ltd')}\\.?`,
].join('|');

const SALUTATION_WORDS = ['Dear', 'Hi', 'Hello'].map(ciWord).join('|');
const HONORIFIC_WORDS = [
  `${ciWord('Mr')}\\.`,
  `${ciWord('Mrs')}\\.`,
  `${ciWord('Ms')}\\.`,
  `${ciWord('Dr')}\\.`,
  `${ciWord('Mx')}\\.`,
  ciWord('Miss'),
].join('|');

/**
 * Ordered high-precision tax & accounting PII rules.
 * `tokenPrefix` controls reversible placeholder naming (`[SSN_1]`, `[EIN_1]`, `[CLIENT_1]`, etc.).
 * `uiGroup` groups rules cleanly for user-facing toggle checkboxes (zero jargon).
 */
export const TAX_PII_RULES = [
  {
    id: 'PII_SSN',
    label: 'SSN',
    uiGroup: 'tax_ids',
    category: 'pii',
    severity: 'critical',
    tokenPrefix: 'SSN',
    pattern: /\b(?!000|666|9\d\d)\d{3}[-\u2010-\u2015](?!00)\d{2}[-\u2010-\u2015](?!0000)\d{4}\b/g,
    group: 0,
    validate: (raw, text, start) => !isTaxFalsePositive(raw, text, start) && isValidSsn(raw),
  },
  {
    id: 'PII_SSN',
    label: 'SSN',
    uiGroup: 'tax_ids',
    category: 'pii',
    severity: 'critical',
    tokenPrefix: 'SSN',
    pattern: /(?<![\d$.#-(])\b(?!000|666|9\d\d)\d{3}[ \t](?!00)\d{2}[ \t](?!0000)\d{4}\b(?![\d-])/g,
    group: 0,
    validate: (raw, text, start) => {
      if (isTaxFalsePositive(raw, text, start)) return false;
      const before = text.slice(Math.max(0, start - 24), start);
      if (/(?:\+1[ \t]*|Order|Invoice|Ref|Reference|Receipt|Confirmation|Ticket|Tracking|Case|Doc|File|Phone|Tel|Fax)\s*[:#-]?\s*$/i.test(before)) {
        return false;
      }
      return isValidSsn(raw);
    },
  },
  {
    id: 'PII_SSN',
    label: 'SSN',
    uiGroup: 'tax_ids',
    category: 'pii',
    severity: 'critical',
    tokenPrefix: 'SSN',
    pattern: new RegExp(
      `\\b(?:SSN|S\\.S\\.N\\.|Social[ \\t]+Security(?:[ \\t]+(?:No\\.?|Num\\.?|Number|#))?)${EXPLICIT_LABEL_SEP}((?!000|666|9\\d\\d)\\d{3}[- \\t.\\u2010-\\u2015]?(?!00)\\d{2}[- \\t.\\u2010-\\u2015]?(?!0000)\\d{4})\\b`,
      'gi'
    ),
    group: 1,
    validate: (raw, text, start) => !isTaxFalsePositive(raw, text, start) && isValidSsn(raw),
  },
  {
    id: 'PII_SSN',
    label: 'SSN',
    uiGroup: 'tax_ids',
    category: 'pii',
    severity: 'critical',
    tokenPrefix: 'SSN',
    pattern: /(?<![A-Za-z0-9*])(?:XXX|xxx|\*{3})[- \t.\u2010-\u2015](?:XX|xx|\*{2})[- \t.\u2010-\u2015](?!0000)\d{4}\b/g,
    group: 0,
    validate: (raw, text, start) => !isTaxFalsePositive(raw, text, start),
  },
  {
    id: 'PII_SSN',
    label: 'SSN',
    uiGroup: 'tax_ids',
    category: 'pii',
    severity: 'critical',
    tokenPrefix: 'SSN',
    pattern: new RegExp(
      `\\b(?:SSN|S\\.S\\.N\\.|Social[ \\t]+Security(?:[ \\t]+(?:No\\.?|Num\\.?|Number|#))?)${EXPLICIT_LABEL_SEP}((?:XXX|xxx|\\*{3})[- \\t.\\u2010-\\u2015]?(?:XX|xx|\\*{2})[- \\t.\\u2010-\\u2015]?(?!0000)\\d{4})\\b`,
      'gi'
    ),
    group: 1,
    validate: (raw, text, start) => !isTaxFalsePositive(raw, text, start),
  },
  {
    id: 'PII_ITIN',
    label: 'ITIN',
    uiGroup: 'tax_ids',
    category: 'pii',
    severity: 'critical',
    tokenPrefix: 'ITIN',
    pattern: /\b9\d{2}[-\u2010-\u2015](?:[5-8]\d|9[0-24-9])[-\u2010-\u2015]\d{4}\b/g,
    group: 0,
    validate: (raw, text, start) => !isTaxFalsePositive(raw, text, start) && isValidItin(raw),
  },
  {
    id: 'PII_ITIN',
    label: 'ITIN',
    uiGroup: 'tax_ids',
    category: 'pii',
    severity: 'critical',
    tokenPrefix: 'ITIN',
    pattern: new RegExp(
      `\\b(?:ITIN|Individual[ \\t]+Taxpayer[ \\t]+ID(?:[ \\t]+Number)?)${EXPLICIT_LABEL_SEP}(9\\d{2}[- \\t.\\u2010-\\u2015]?(?:[5-8]\\d|9[0-24-9])[- \\t.\\u2010-\\u2015]?\\d{4})\\b`,
      'gi'
    ),
    group: 1,
    validate: (raw, text, start) => !isTaxFalsePositive(raw, text, start) && isValidItin(raw),
  },
  {
    id: 'PII_EIN',
    label: 'EIN',
    uiGroup: 'tax_ids',
    category: 'pii',
    severity: 'critical',
    tokenPrefix: 'EIN',
    pattern: /\b(?:0[1-6]|1[0-6]|2[0-7]|3[0-9]|4[0-8]|5[0-9]|6[0-8]|7[1-7]|8[0-8]|9[0-589])[-\u2010-\u2015]\d{7}\b/g,
    group: 0,
    validate: (raw, text, start) => !isTaxFalsePositive(raw, text, start) && isValidIrsEin(raw),
  },
  {
    id: 'PII_EIN',
    label: 'EIN',
    uiGroup: 'tax_ids',
    category: 'pii',
    severity: 'critical',
    tokenPrefix: 'EIN',
    pattern: new RegExp(
      `\\b(?:(?:Employer|Federal|Business|Company|Payer|Taxpayer)[ \\t]+)?(?:F?EIN|TIN|Tax(?:payer)?[ \\t]+ID(?:[ \\t]+Number)?|Employer[ \\t]+ID(?:[ \\t]+Number)?)${EXPLICIT_LABEL_SEP}((?:0[1-6]|1[0-6]|2[0-7]|3[0-9]|4[0-8]|5[0-9]|6[0-8]|7[1-7]|8[0-8]|9[0-589])[- \\t\\u2010-\\u2015]?\\d{7})\\b`,
      'gi'
    ),
    group: 1,
    validate: (raw, text, start) => !isTaxFalsePositive(raw, text, start) && isValidIrsEin(raw),
  },
  {
    id: 'PII_PTIN',
    label: 'PTIN',
    uiGroup: 'tax_ids',
    category: 'pii',
    severity: 'high',
    tokenPrefix: 'PTIN',
    pattern: /\bP\d{8}\b/g,
    group: 0,
    validate: (raw, text, start) => !isTaxFalsePositive(raw, text, start),
  },
  {
    id: 'PII_ABA_ROUTING',
    label: 'Routing #',
    uiGroup: 'banking',
    category: 'pii',
    severity: 'critical',
    tokenPrefix: 'ROUTING',
    pattern: new RegExp(
      `\\b(?:ABA(?:[ \\t]+Routing)?|Routing(?:[ \\t]+(?:No\\.?|Num\\.?|Number|#|Transit))?|RTN|Transit(?:[ \\t]+Number)?)${EXPLICIT_LABEL_SEP}(\\d{9})\\b`,
      'gi'
    ),
    group: 1,
    validate: (raw, text, start) => !isTaxFalsePositive(raw, text, start) && isValidAbaRouting(raw),
  },
  {
    id: 'PII_ABA_ROUTING',
    label: 'Routing #',
    uiGroup: 'banking',
    category: 'pii',
    severity: 'high',
    tokenPrefix: 'ROUTING',
    pattern: /(?<![\d$.#-])\b((?:0[1-9]|1[0-2]|2[1-9]|3[0-2]|6[1-9]|7[0-2]|80)\d{7})\b(?![\d-])/g,
    group: 1,
    validate: (raw, text, start) => {
      if (isTaxFalsePositive(raw, text, start)) return false;
      const before = text.slice(Math.max(0, start - 24), start);
      if (/(?:Order|Invoice|Ref|Reference|Receipt|Confirmation|Ticket|Tracking|Case|Doc|File)\s*#?\s*$/i.test(before)) {
        return false;
      }
      return isValidAbaRouting(raw);
    },
  },
  {
    id: 'PII_BANK_ACCT',
    label: 'Bank Acct',
    uiGroup: 'banking',
    category: 'pii',
    severity: 'critical',
    tokenPrefix: 'BANK',
    pattern: new RegExp(
      `\\b(?:(?:Bank|Checking|Savings|Direct[ \\t]+Deposit)[ \\t]+)?(?:Account|Acct\\.?)(?:[ \\t]+(?:No\\.?|Num\\.?|Number|#))?${EXPLICIT_LABEL_SEP}([0-9][0-9\\-\\u2010-\\u2015 ]{4,16}[0-9])\\b`,
      'gi'
    ),
    group: 1,
    validate: (raw, text, start) => {
      if (isTaxFalsePositive(raw, text, start)) return false;
      const digitCount = (raw.match(/\d/g) || []).length;
      return digitCount >= 6 && digitCount <= 17;
    },
  },
  {
    id: 'PII_DOB',
    label: 'DOB',
    uiGroup: 'personal',
    category: 'pii',
    severity: 'high',
    tokenPrefix: 'DOB',
    pattern: new RegExp(
      `\\b(?:DOB|D\\.O\\.B\\.|Date[ \\t]+of[ \\t]+Birth|Birth[ \\t]*Date|Born(?:[ \\t]+on)?)${EXPLICIT_LABEL_SEP}((?:\\d{1,2}[\\/\\-\\u2010-\\u2015]\\d{1,2}[\\/\\-\\u2010-\\u2015]\\d{2,4})|(?:\\d{4}[-\\u2010-\\u2015]\\d{2}[-\\u2010-\\u2015]\\d{2})|(?:(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)[a-z]*\\.?[ \\t]+\\d{1,2},?[ \\t]+\\d{4}))\\b`,
      'gi'
    ),
    group: 1,
    validate: (raw, text, start) => !isTaxFalsePositive(raw, text, start),
  },
  {
    id: 'PII_EMAIL',
    label: 'Email',
    uiGroup: 'contact',
    category: 'pii',
    severity: 'medium',
    tokenPrefix: 'EMAIL',
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    group: 0,
  },
  {
    id: 'PII_PHONE',
    label: 'Phone',
    uiGroup: 'contact',
    category: 'pii',
    severity: 'medium',
    tokenPrefix: 'PHONE',
    pattern: /(?<!\d)(?:\+?1[-.\s\u2010-\u2015])?(?:\([2-9]\d{2}\)[-.\s\u2010-\u2015]?|[2-9]\d{2}[-.\s\u2010-\u2015])[2-9]\d{2}[-.\s\u2010-\u2015]\d{4}\b/g,
    group: 0,
    validate: (raw, text, start) => !isTaxFalsePositive(raw, text, start),
  },
  {
    id: 'PII_ADDRESS',
    label: 'Address',
    uiGroup: 'contact',
    category: 'pii',
    severity: 'medium',
    tokenPrefix: 'ADDR',
    pattern: new RegExp(
      `\\b(?:(?:Home|Mailing|Street|Residential|Business|Client|Taxpayer)[ \\t]+)?Address${COLON_LABEL_SEP}((?:\\d{1,6}[ \\t]+|P\\.?[ \\t]*O\\.?[ \\t]+Box[ \\t]+)[^\\n]{4,95})`,
      'gi'
    ),
    group: 1,
    validate: (raw) => /\d/.test(raw) && /[A-Za-z]{2,}/.test(raw),
  },
  {
    id: 'PII_ADDRESS',
    label: 'Address',
    uiGroup: 'contact',
    category: 'pii',
    severity: 'medium',
    tokenPrefix: 'ADDR',
    pattern: /\b((?:P\.?[ \t]*O\.?|Post[ \t]+Office)[ \t]+Box[ \t]+[A-Za-z0-9-]+(?:,[ \t]*[^\n,]{2,40},[ \t]*[A-Z]{2}[ \t]+\d{5}(?:-\d{4})?)?)\b/gi,
    group: 1,
    validate: (raw, text, start) => !isTaxFalsePositive(raw, text, start),
  },
  {
    id: 'PII_ADDRESS',
    label: 'Address',
    uiGroup: 'contact',
    category: 'pii',
    severity: 'medium',
    tokenPrefix: 'ADDR',
    pattern: new RegExp(
      `\\b(\\d{1,6}[ \\t]+(?:(?:[NSEW]\\.?|NE|NW|SE|SW)[ \\t]+)?\\p{Lu}[\\p{L}0-9.'-]+(?:[ \\t]+\\p{Lu}[\\p{L}0-9.'-]+){0,3}[ \\t]+(?:${STREET_SUFFIXES})(?:[ \\t]+(?:NE|NW|SE|SW|[NSEW]\\.?))?(?:,?[ \\t]+(?:(?:${UNIT_DESIGNATORS})\\.?[ \\t]*|#[ \\t]*)[A-Za-z0-9-]+)?(?:,[ \\t]*\\p{Lu}[\\p{L} .'-]+,[ \\t]*[A-Z]{2}[ \\t]+\\d{5}(?:-\\d{4})?)?)(?![\\p{L}0-9])`,
      'gu'
    ),
    group: 1,
    validate: (raw, text, start) => !isTaxFalsePositive(raw, text, start),
  },
  {
    id: 'PII_CLIENT_NAME',
    label: 'Client Name',
    uiGroup: 'names',
    category: 'pii',
    severity: 'high',
    tokenPrefix: 'CLIENT',
    pattern: new RegExp(
      `\\b(?:${NAME_LABELS})(?:[ \\t]+${ciWord('Name')})?${COLON_LABEL_SEP}(\\p{Lu}[\\p{L}'.-]+(?:[ \\t]+(?:\\p{Lu}[\\p{L}'.-]+|\\p{Lu}\\.?(?![\\p{L}])|&|${ciWord('of')}|${ciWord('and')})){1,6}(?:[ \\t]+(?:${NAME_SUFFIXES}))?)(?![\\p{L}0-9])`,
      'gu'
    ),
    group: 1,
    validate: (raw) => !NON_NAME_PHRASES.has(raw.trim().toLowerCase()),
  },
  {
    id: 'PII_CLIENT_NAME',
    label: 'Client Name',
    uiGroup: 'names',
    category: 'pii',
    severity: 'high',
    tokenPrefix: 'CLIENT',
    pattern: new RegExp(
      `\\b(?:${SALUTATION_WORDS})[ \\t]+(?:${HONORIFIC_WORDS})[ \\t]+(\\p{Lu}[\\p{L}'-]+(?:[ \\t]+(?:\\p{Lu}[\\p{L}'-]+|\\p{Lu}\\.?(?![\\p{L}]))){0,2})(?=[,:\\s!]|$)`,
      'gu'
    ),
    group: 1,
    validate: (raw) => !NON_NAME_PHRASES.has(raw.trim().toLowerCase()),
  },
  {
    id: 'PII_CLIENT_NAME',
    label: 'Client Name',
    uiGroup: 'names',
    category: 'pii',
    severity: 'high',
    tokenPrefix: 'CLIENT',
    pattern: new RegExp(
      `\\b(?:${SALUTATION_WORDS})[ \\t]+(\\p{Lu}[\\p{L}'-]+(?:[ \\t]+(?:\\p{Lu}[\\p{L}'-]+|\\p{Lu}\\.?(?![\\p{L}]))){1,2})(?=[,:!\\r\\n]|$)`,
      'gu'
    ),
    group: 1,
    validate: (raw) => !NON_NAME_PHRASES.has(raw.trim().toLowerCase()),
  },
  {
    id: 'PII_CLIENT_NAME',
    label: 'Client Name',
    uiGroup: 'names',
    category: 'pii',
    severity: 'high',
    tokenPrefix: 'CLIENT',
    pattern: new RegExp(
      `\\b(\\p{Lu}[\\p{L}0-9&'.-]+(?:[ \\t]+(?:\\p{Lu}[\\p{L}0-9&'.-]+|[0-9]+[\\p{L}0-9&'.-]*|&|${ciWord('of')}|${ciWord('and')})){0,6}[ \\t]+(?:${ENTITY_SUFFIXES}))(?![\\p{L}0-9])`,
      'gu'
    ),
    group: 1,
    validate: (raw) => {
      const lower = raw.trim().toLowerCase();
      if (NON_NAME_PHRASES.has(lower)) return false;
      if (lower === 'hypnotic assembly llc') return false;
      return true;
    },
  },
];

/**
 * Credential & secret detection rules ported directly from TokenGuard's secretFirewall.mjs
 * so pasted portal keys, DB URLs, or private keys are also redacted locally.
 */
export const PORTED_SECRET_RULES = [
  {
    id: 'PRIVATE_KEY',
    label: 'Private Key',
    uiGroup: 'secrets',
    category: 'secret',
    severity: 'critical',
    tokenPrefix: 'SECRET',
    pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/g,
    group: 0,
  },
  {
    id: 'DATABASE_URL',
    label: 'Database URL',
    uiGroup: 'secrets',
    category: 'secret',
    severity: 'critical',
    tokenPrefix: 'SECRET',
    pattern: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql):\/\/[^:\s"'`<>]+:[^@\s"'`<>]+@[^\s"'`<>]+/gi,
    group: 0,
  },
  {
    id: 'ANTHROPIC_API_KEY',
    label: 'Secret Key',
    uiGroup: 'secrets',
    category: 'secret',
    severity: 'critical',
    tokenPrefix: 'SECRET',
    pattern: /\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b/g,
    group: 0,
  },
  {
    id: 'OPENAI_API_KEY',
    label: 'Secret Key',
    uiGroup: 'secrets',
    category: 'secret',
    severity: 'critical',
    tokenPrefix: 'SECRET',
    pattern: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b/g,
    group: 0,
  },
  {
    id: 'STRIPE_LIVE_KEY',
    label: 'Secret Key',
    uiGroup: 'secrets',
    category: 'secret',
    severity: 'critical',
    tokenPrefix: 'SECRET',
    pattern: /\b[sr]k_live_[0-9a-zA-Z]{16,}\b/g,
    group: 0,
  },
  {
    id: 'AWS_ACCESS_KEY',
    label: 'Secret Key',
    uiGroup: 'secrets',
    category: 'secret',
    severity: 'critical',
    tokenPrefix: 'SECRET',
    pattern: /\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b/g,
    group: 0,
  },
  {
    id: 'GITHUB_TOKEN',
    label: 'Secret Key',
    uiGroup: 'secrets',
    category: 'secret',
    severity: 'critical',
    tokenPrefix: 'SECRET',
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b/g,
    group: 0,
  },
  {
    id: 'JWT_TOKEN',
    label: 'Auth Token',
    uiGroup: 'secrets',
    category: 'secret',
    severity: 'high',
    tokenPrefix: 'SECRET',
    pattern: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
    group: 0,
  },
  {
    id: 'ENV_SECRET',
    label: 'Password/Key',
    uiGroup: 'secrets',
    category: 'secret',
    severity: 'high',
    tokenPrefix: 'SECRET',
    pattern: /\b[A-Z0-9_]*(?:API_KEY|SECRET_KEY|PRIVATE_KEY|ACCESS_TOKEN|AUTH_TOKEN|REFRESH_TOKEN|DB_PASSWORD|DATABASE_PASSWORD|PASSWORD|CLIENT_SECRET|SIGNING_SECRET|WEBHOOK_SECRET|ENCRYPTION_KEY|BEARER_TOKEN)[ \t]*[:=][ \t]*['"]?([^\s'"#,;]{8,})['"]?/gi,
    group: 1,
  },
];
