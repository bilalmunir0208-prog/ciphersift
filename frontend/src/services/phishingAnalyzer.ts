import { RiskClassification, TriggeredRule } from '../types';
import { classifyRiskScore } from '../utils/formatters';

export interface PhishingAnalysisResult {
  riskScore: number;
  classification: RiskClassification;
  inputType: 'URL' | 'Message / Text' | 'Hybrid (Message + Links)';
  extractedUrls: string[];
  suspiciousKeywords: string[];
  urgencyIndicators: string[];
  domainMismatchIndicators: string[];
  triggeredRules: TriggeredRule[];
  summary: string;
  analyzedAt: string;
}

const URGENCY_PATTERNS: Array<{ pattern: RegExp; label: string; weight: number }> = [
  { pattern: /\b(urgent|immediately|action required|act now|right away)\b/i, label: 'High-urgency phrasing', weight: 10 },
  { pattern: /\b(within\s+\d+\s*(hours?|hrs?|minutes?|days?)|expires?\s+(today|soon|in\s+\d+))\b/i, label: 'Artificial deadline / countdown', weight: 12 },
  { pattern: /\b(suspended|locked|deactivated|terminated|restricted|unauthorized access|compromised)\b/i, label: 'Account threat / fear cue', weight: 14 },
  { pattern: /\b(final notice|last warning|legal action|overdue|penalty)\b/i, label: 'Coercive escalation language', weight: 12 },
];

const CREDENTIAL_LURE_PATTERNS: Array<{ pattern: RegExp; label: string; weight: number }> = [
  { pattern: /\b(verify your (account|identity|email|password)|confirm your (account|details|billing))\b/i, label: 'Identity / account verification lure', weight: 15 },
  { pattern: /\b(update (your )?(payment|billing|card|bank)|re-?enter (your )?password|reset password)\b/i, label: 'Credential or payment update prompt', weight: 16 },
  { pattern: /\b(click (here|below|the link)|log ?in (now|here|immediately)|sign ?in to continue)\b/i, label: 'Direct action link lure', weight: 10 },
  { pattern: /\b(wire transfer|gift card|crypto wallet|seed phrase|one-?time (code|passcode)|otp|mfa code)\b/i, label: 'High-value financial / MFA token request', weight: 18 },
  { pattern: /\b(congratulations|you have won|claim your (prize|reward|refund)|tax refund)\b/i, label: 'Reward / refund bait', weight: 12 },
];

const KNOWN_BRANDS: Array<{ brand: string; officialDomains: string[]; exactTokenOnly?: boolean }> = [
  { brand: 'paypal', officialDomains: ['paypal.com', 'paypal.me'] },
  { brand: 'microsoft', officialDomains: ['microsoft.com', 'live.com', 'office.com', 'outlook.com', 'microsoftonline.com'] },
  { brand: 'apple', officialDomains: ['apple.com', 'icloud.com'], exactTokenOnly: true },
  { brand: 'icloud', officialDomains: ['icloud.com', 'apple.com'] },
  { brand: 'google', officialDomains: ['google.com', 'gmail.com', 'accounts.google.com'] },
  { brand: 'amazon', officialDomains: ['amazon.com', 'amazon.co.uk', 'aws.amazon.com'] },
  { brand: 'netflix', officialDomains: ['netflix.com'] },
  { brand: 'bank of america', officialDomains: ['bankofamerica.com'] },
  { brand: 'chase', officialDomains: ['chase.com'], exactTokenOnly: true },
  { brand: 'dhl', officialDomains: ['dhl.com'], exactTokenOnly: true },
  { brand: 'fedex', officialDomains: ['fedex.com'], exactTokenOnly: true },
  { brand: 'meta', officialDomains: ['meta.com', 'facebook.com', 'instagram.com', 'whatsapp.com'], exactTokenOnly: true },
  { brand: 'facebook', officialDomains: ['facebook.com', 'meta.com'] },
  { brand: 'instagram', officialDomains: ['instagram.com', 'meta.com'] },
  { brand: 'whatsapp', officialDomains: ['whatsapp.com', 'meta.com'] },
  { brand: 'dropbox', officialDomains: ['dropbox.com'] },
  { brand: 'linkedin', officialDomains: ['linkedin.com'] },
  { brand: 'stripe', officialDomains: ['stripe.com'] },
  { brand: 'github', officialDomains: ['github.com'] },
];

const RISKY_TLDS = [
  '.xyz', '.top', '.club', '.work', '.click', '.gq', '.ml', '.tk', '.cf', '.ru',
  '.buzz', '.zip', '.mov', '.support', '.security', '.loan', '.icu', '.cam',
  '.cfd', '.sbs', '.quest', '.rest', '.surf', '.monster', '.fit', '.country',
  '.stream',
];

const URL_PHISHING_KEYWORDS = new Set([
  'login', 'signin', 'sign-in', 'verify', 'verification', 'secure',
  'account', 'update', 'banking', 'confirm', 'password', 'credential',
  'wallet', 'suspend', 'suspended', 'unlock', 'billing', 'invoice',
  'sso', 'mfa', 'auth', 'authenticate', 'recover', 'reset', 'security',
  'alert', 'validate',
]);

const BARE_DOMAIN_TLDS = [
  ...RISKY_TLDS.map((t) => t.slice(1)),
  'com', 'net', 'org', 'edu', 'gov', 'mil', 'int', 'io', 'co', 'me',
  'info', 'biz', 'us', 'uk', 'de', 'fr', 'ru', 'cn', 'br', 'in', 'au',
  'ca', 'jp', 'app', 'dev', 'ai', 'online', 'site', 'shop', 'live',
  'cloud', 'link', 'cc', 'ly', 'gd', 'gl', 'be', 'to', 'tv', 'gg',
  'su', 'pw', 'ws', 'vip', 'win', 'bid', 'men', 'date', 'party',
  'trade', 'review', 'accountant', 'science', 'tech', 'store', 'pro',
  'page', 'bio', 'lol', 'fun', 'space', 'website', 'email', 'news',
  'blog', 'wiki', 'fm', 'so', 'sh', 'is', 'at', 'it', 'nl', 'es',
  'se', 'no', 'pl', 'ch', 'cz', 'id', 'ph', 'my', 'sg', 'hk', 'kr',
  'tw', 'mx', 'ar', 'za', 'ae', 'sa', 'pk', 'tr', 'ua', 'mobi', 'name',
  'asia', 'tel', 'coop', 'today', 'world', 'zone', 'life', 'money',
  'pay', 'bank', 'login', 'auth', 'secure', 'verify',
];

const HOMOGLYPH_CHAR_MAP: Record<string, string> = {
  '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p', '\u0441': 'c',
  '\u0443': 'y', '\u0445': 'x', '\u0456': 'i', '\u0458': 'j', '\u0455': 's',
  '\u0501': 'd', '\u0261': 'g', '\u043d': 'h', '\u043a': 'k', '\u043c': 'm',
  '\u0442': 't', '\u0432': 'b', '\u04cf': 'l',
  '\u03b1': 'a', '\u03b5': 'e', '\u03bf': 'o', '\u03c1': 'p', '\u03b9': 'i',
  '\u03bd': 'v', '\u03c4': 't', '\u03c5': 'u', '\u03c9': 'w', '\u03ba': 'k',
};

interface ExtractedUrlCandidate {
  raw: string;
  normalized: string;
  wasMalformed: boolean;
  hadScheme: boolean;
}

const HOST_CHARS = 'a-z0-9\\u0400-\\u04ff\\u0370-\\u03ff\\u0261\\u0501';
const HOST_PATTERN = `(?:(?:\\d{1,3}\\.){3}\\d{1,3}|(?:[${HOST_CHARS}](?:[${HOST_CHARS}\\-]{0,61}[${HOST_CHARS}])?\\.)+(?:[a-z]{2,24}|xn--[a-z0-9\\-]+))`;
const BARE_TLD_SORTED = Array.from(new Set(BARE_DOMAIN_TLDS)).sort((a, b) => b.length - a.length).join('|');
const BARE_DOMAIN_PATTERN = `(?:[${HOST_CHARS}](?:[${HOST_CHARS}\\-]{0,61}[${HOST_CHARS}])?\\.)+(?:${BARE_TLD_SORTED}|xn--[a-z0-9\\-]+)`;

const COMBINED_URL_REGEX = new RegExp(
  [
    `(https?:\\/\\/[^\\s<>"'\`)\\]]+)`,
    `(\\bhttps?:(?:\\/{3,}|\\/|\\\\{1,2})?(?:[^\\s<>"'\`()/\\\\@]+@)?${HOST_PATTERN}(?::\\d{1,5})?(?:[/?#][^\\s<>"'\`)\\]]*)?)`,
    `((?<![a-zA-Z0-9._%+\\-@/\\\\:])www\\.${HOST_PATTERN}(?::\\d{1,5})?(?:[/?#][^\\s<>"'\`)\\]]*)?)`,
    `((?<![a-zA-Z0-9._%+\\-@/\\\\:])${BARE_DOMAIN_PATTERN}(?![a-zA-Z0-9\\-])(?::\\d{1,5})?(?:[/?#][^\\s<>"'\`)\\]]*)?)`,
  ].join('|'),
  'gi'
);

function normalizeUrlCandidate(rawUrl: string): { normalized: string; hadScheme: boolean; wasMalformed: boolean } {
  const cleaned = rawUrl.trim();
  if (/^https?:\/\/(?!\/)/i.test(cleaned)) {
    return { normalized: cleaned, hadScheme: true, wasMalformed: false };
  }
  const malformedMatch = cleaned.match(/^(https?):(?:\/+|\\+)?(.+)$/i);
  if (malformedMatch) {
    const scheme = malformedMatch[1].toLowerCase();
    const rest = malformedMatch[2].replace(/^[/\\]+/, '');
    if (rest) {
      return { normalized: `${scheme}://${rest}`, hadScheme: true, wasMalformed: true };
    }
  }
  if (/^[a-zA-Z][a-zA-Z0-9+\-.]*:\/\//.test(cleaned)) {
    return { normalized: cleaned, hadScheme: true, wasMalformed: false };
  }
  return { normalized: `http://${cleaned}`, hadScheme: false, wasMalformed: false };
}

function extractUrlCandidates(text: string): ExtractedUrlCandidate[] {
  const seen = new Map<string, ExtractedUrlCandidate>();
  COMBINED_URL_REGEX.lastIndex = 0;
  let match: RegExpExecArray | null;

  while ((match = COMBINED_URL_REGEX.exec(text)) !== null) {
    const raw = match[0].replace(/[.,);!?'"]+$/, '');
    if (!raw) continue;
    const isMalformedGroup = Boolean(match[2]);
    const info = normalizeUrlCandidate(raw);
    const wasMalformed = info.wasMalformed || isMalformedGroup;
    const key = info.normalized.toLowerCase();
    const existing = seen.get(key);
    if (existing) {
      if (wasMalformed) existing.wasMalformed = true;
      continue;
    }
    seen.set(key, {
      raw,
      normalized: info.normalized,
      hadScheme: info.hadScheme,
      wasMalformed,
    });
  }

  return Array.from(seen.values()).slice(0, 8);
}

function toHomoglyphVariants(raw: string): string[] {
  const folded = Array.from(raw.toLowerCase())
    .map((ch) => HOMOGLYPH_CHAR_MAP[ch] ?? ch)
    .join('');
  const common = folded
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w')
    .replace(/0/g, 'o')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/6/g, 'g')
    .replace(/7/g, 't')
    .replace(/8/g, 'b')
    .replace(/9/g, 'g')
    .replace(/@/g, 'a')
    .replace(/\$/g, 's')
    .replace(/!/g, 'i');
  const variantL = common.replace(/[1|]/g, 'l');
  const variantI = common.replace(/[1|]/g, 'i');
  return variantL === variantI ? [variantL] : [variantL, variantI];
}

function detectHomoglyphBrands(
  text: string,
  host?: string
): Array<{ token: string; brand: string }> {
  const tokens = text
    .toLowerCase()
    .split(/[^a-z0-9\u0400-\u04ff\u0370-\u03ff\u0261\u0501]+/)
    .filter((t) => t.length >= 3);

  const hits: Array<{ token: string; brand: string }> = [];
  const seen = new Set<string>();

  for (const tok of tokens) {
    const variants = toHomoglyphVariants(tok);
    for (const b of KNOWN_BRANDS) {
      if (host && b.officialDomains.some((d) => host === d || host.endsWith(`.${d}`))) {
        continue;
      }
      if (tok.includes(b.brand)) continue;
      const matched = variants.some((v) =>
        b.exactTokenOnly || b.brand.length < 5 ? v === b.brand : v.includes(b.brand)
      );
      if (matched) {
        const key = `${tok}:${b.brand}`;
        if (!seen.has(key)) {
          seen.add(key);
          hits.push({ token: tok, brand: b.brand });
        }
      }
    }
  }
  return hits;
}

function getBaseDomain(hostname: string): string {
  const parts = hostname.toLowerCase().split('.').filter(Boolean);
  if (parts.length <= 2) return hostname.toLowerCase();
  return parts.slice(-2).join('.');
}

// Brand names used for edit-distance typosquat detection (only brands of length >= 5).
const TYPOSQUAT_BRANDS = [
  'paypal', 'microsoft', 'apple', 'icloud', 'google', 'amazon',
  'netflix', 'chase', 'bankofamerica', 'dropbox', 'linkedin',
  'stripe', 'github',
];

// Query-parameter names commonly abused to silently forward visitors (open redirect).
const OPEN_REDIRECT_PARAMS = new Set([
  'redirect', 'redirect_uri', 'redirect_url', 'redirecturl', 'redir',
  'url', 'next', 'dest', 'destination', 'continue', 'continueurl',
  'return', 'returnurl', 'return_url', 'goto', 'go', 'target', 'targeturl',
  'u', 'r', 'link', 'out', 'callback', 'checkout_url', 'success_url',
  'fallback', 'continue_url',
]);

function levenshtein(a: string, b: string, maxDistance: number): number {
  if (a === b) return 0;
  if (Math.abs(a.length - b.length) > maxDistance) return maxDistance + 1;
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i += 1) {
    const curr: number[] = [i];
    let rowMin = i;
    for (let j = 1; j <= b.length; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      curr[j] = Math.min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost);
      if (curr[j] < rowMin) rowMin = curr[j];
    }
    if (rowMin > maxDistance) return maxDistance + 1;
    prev = curr;
  }
  return prev[b.length];
}

function detectTyposquatBrands(hostname: string): Array<{ token: string; brand: string }> {
  const labels = hostname.split('.').filter(Boolean);
  const candidates: string[] = [];
  labels.forEach((lbl) => {
    candidates.push(lbl);
    lbl.split('-').forEach((part) => {
      if (part) candidates.push(part);
    });
  });
  const hits: Array<{ token: string; brand: string }> = [];
  const seen = new Set<string>();
  for (const rawLabel of candidates) {
    const token = rawLabel.replace(/^-+|-+$/g, '');
    if (!token || /[^\x00-\x7F]/.test(token)) continue;
    for (const brand of TYPOSQUAT_BRANDS) {
      if (token === brand || token.includes(brand) || brand.includes(token)) continue;
      const threshold = brand.length < 6 ? 1 : 2;
      if (levenshtein(token, brand, threshold) <= threshold && !seen.has(brand)) {
        seen.add(brand);
        hits.push({ token, brand });
      }
    }
  }
  return hits;
}

function detectMixedScriptInUrl(rawUrl: string): string[] {
  const hostPart = rawUrl.trim().replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, '');
  const host = hostPart.split(/[/?#]/)[0].split('@').pop() ?? '';
  const findings: string[] = [];
  for (const token of host.split(/[^A-Za-z\u0400-\u04ff\u0370-\u03ff\u0261\u0501]+/)) {
    if (!token) continue;
    const hasLatin = /[a-z]/i.test(token);
    const hasNonLatin = /[\u0400-\u04ff\u0370-\u03ff\u0261\u0501]/.test(token);
    if (hasLatin && hasNonLatin) findings.push(token);
  }
  return findings;
}

function detectOpenRedirect(searchParams: URLSearchParams): string[] {
  const hits: string[] = [];
  searchParams.forEach((value, key) => {
    if (!OPEN_REDIRECT_PARAMS.has(key.toLowerCase())) return;
    let decoded = value;
    try {
      decoded = decodeURIComponent(value);
    } catch {
      decoded = value;
    }
    if (decoded.startsWith('//') || /https?:\/\/|[a-z0-9-]+\.[a-z]{2,}/i.test(decoded)) {
      hits.push(`${key.toLowerCase()}=${value.slice(0, 60)}`);
    }
  });
  return hits;
}

// RFC 3492 Punycode/IDN decoder, used to inspect the decoded form of 'xn--' host labels.
const PUNYCODE_BASE = 36;
const PUNYCODE_TMIN = 1;
const PUNYCODE_TMAX = 26;
const PUNYCODE_SKEW = 38;
const PUNYCODE_DAMP = 700;
const PUNYCODE_INITIAL_BIAS = 72;
const PUNYCODE_INITIAL_N = 128;

function punycodeAdapt(delta: number, numPoints: number, firstTime: boolean): number {
  let d = firstTime ? Math.floor(delta / PUNYCODE_DAMP) : delta >> 1;
  d += Math.floor(d / numPoints);
  let k = 0;
  while (d > ((PUNYCODE_BASE - PUNYCODE_TMIN) * PUNYCODE_TMAX) >> 1) {
    d = Math.floor(d / (PUNYCODE_BASE - PUNYCODE_TMIN));
    k += PUNYCODE_BASE;
  }
  return k + Math.floor(((PUNYCODE_BASE - PUNYCODE_TMIN + 1) * d) / (d + PUNYCODE_SKEW));
}

function decodePunycodeLabel(label: string): string | null {
  const input = label.toLowerCase();
  if (!input.startsWith('xn--')) return null;
  const encoded = input.slice(4);
  const output: number[] = [];
  let n = PUNYCODE_INITIAL_N;
  let i = 0;
  let bias = PUNYCODE_INITIAL_BIAS;
  const basic = encoded.lastIndexOf('-');
  if (basic > 0) {
    for (let j = 0; j < basic; j += 1) {
      const code = encoded.charCodeAt(j);
      if (code >= 0x80) return null;
      output.push(code);
    }
  }
  let index = basic > 0 ? basic + 1 : 0;
  while (index < encoded.length) {
    const oldi = i;
    let w = 1;
    for (let k = PUNYCODE_BASE; ; k += PUNYCODE_BASE) {
      if (index >= encoded.length) return null;
      const code = encoded.charCodeAt(index);
      index += 1;
      let digit: number;
      if (code - 48 < 10) digit = code - 22; // '0'-'9' -> 26..35
      else if (code - 97 < 26) digit = code - 97; // 'a'-'z' -> 0..25
      else if (code - 65 < 26) digit = code - 65; // 'A'-'Z' -> 0..25
      else return null;
      i += digit * w;
      const t = k <= bias ? PUNYCODE_TMIN : k >= bias + PUNYCODE_TMAX ? PUNYCODE_TMAX : k - bias;
      if (digit < t) break;
      w *= PUNYCODE_BASE - t;
    }
    const out = output.length + 1;
    bias = punycodeAdapt(i - oldi, out, oldi === 0);
    n += Math.floor(i / out);
    i %= out;
    output.splice(i, 0, n);
    i += 1;
  }
  try {
    return String.fromCodePoint(...output);
  } catch {
    return null;
  }
}

// Confusable fold that exposes brand lookalikes hidden inside a decoded IDN label (e.g. Cyrillic "аpple").
const IDN_CONFUSABLES: Record<string, string> = {
  '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p', '\u0441': 'c',
  '\u0443': 'y', '\u0445': 'x', '\u0456': 'i', '\u0458': 'j', '\u0455': 's',
  '\u0501': 'd', '\u0261': 'g', '\u043d': 'h', '\u043a': 'k', '\u043c': 'm',
  '\u0442': 't', '\u0432': 'b', '\u04cf': 'l',
  '\u03b1': 'a', '\u03b5': 'e', '\u03bf': 'o', '\u03c1': 'p', '\u03b9': 'i',
  '\u03bd': 'v', '\u03c4': 't', '\u03c5': 'u', '\u03c9': 'w', '\u03ba': 'k',
};

const IDN_DIGIT_FOLD: Record<string, string> = {
  '0': 'o', '3': 'e', '4': 'a', '5': 's', '6': 'g', '7': 't', '8': 'b', '9': 'g',
  '@': 'a', '$': 's', '!': 'i',
};

const IDN_BRANDS = [
  'paypal', 'microsoft', 'apple', 'icloud', 'google', 'amazon', 'netflix',
  'chase', 'bankofamerica', 'dropbox', 'linkedin', 'stripe', 'github',
  'facebook', 'instagram', 'whatsapp', 'dhl', 'fedex', 'meta',
];

function foldIdnToken(token: string): string {
  const folded = Array.from(token.toLowerCase())
    .map((ch) => IDN_CONFUSABLES[ch] ?? ch)
    .join('');
  return folded
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w')
    .replace(/[0-9@$!]/g, (d) => IDN_DIGIT_FOLD[d] ?? d);
}

function detectIdnBrandSpoof(hostname: string): Array<{ decoded: string; token: string; brand: string }> {
  const hits: Array<{ decoded: string; token: string; brand: string }> = [];
  for (const label of hostname.split('.').filter(Boolean)) {
    const decoded = decodePunycodeLabel(label);
    if (!decoded || decoded === label) continue;
    const tokens = foldIdnToken(decoded).split(/[^a-z0-9]+/).filter((t) => t.length >= 3);
    for (const token of tokens) {
      for (const brand of IDN_BRANDS) {
        const threshold = brand.length < 6 ? 1 : 2;
        const lookalike =
          brand.length >= 5
            ? token.includes(brand) || levenshtein(token, brand, threshold) <= threshold
            : token === brand;
        if (lookalike && !hits.some((h) => h.brand === brand)) {
          hits.push({ decoded, token, brand });
        }
      }
    }
  }
  return hits;
}

export function analyzePhishingInput(rawInput: string): PhishingAnalysisResult {
  const input = rawInput.trim();
  const candidates = extractUrlCandidates(input);
  const extractedUrls = candidates.map((c) => c.normalized);
  const looksPureUrl =
    candidates.length === 1 && input.replace(/\s+/g, '') === candidates[0].raw;

  const inputType: PhishingAnalysisResult['inputType'] = looksPureUrl
    ? 'URL'
    : extractedUrls.length > 0
      ? 'Hybrid (Message + Links)'
      : 'Message / Text';

  const triggeredRules: TriggeredRule[] = [];
  const suspiciousKeywords: string[] = [];
  const urgencyIndicators: string[] = [];
  const domainMismatchIndicators: string[] = [];

  // 1. Urgency checks
  URGENCY_PATTERNS.forEach((item, index) => {
    const match = input.match(item.pattern);
    if (match) {
      urgencyIndicators.push(match[0]);
      triggeredRules.push({
        id: `PH-URG-${index + 1}`,
        category: 'Urgency & Coercion',
        title: item.label,
        description: 'Social engineering often applies artificial time pressure to prevent verification.',
        severity: item.weight >= 14 ? 'high' : 'medium',
        weight: item.weight,
        evidence: `Matched phrase: "${match[0]}"`,
      });
    }
  });

  // 2. Credential / social engineering lures
  CREDENTIAL_LURE_PATTERNS.forEach((item, index) => {
    const match = input.match(item.pattern);
    if (match) {
      suspiciousKeywords.push(match[0]);
      triggeredRules.push({
        id: `PH-LURE-${index + 1}`,
        category: 'Social Engineering Lure',
        title: item.label,
        description: 'Language commonly associated with credential harvesting or fraudulent requests.',
        severity: item.weight >= 16 ? 'high' : 'medium',
        weight: item.weight,
        evidence: `Matched phrase: "${match[0]}"`,
      });
    }
  });

  // 3. Generic greeting + exclamation / all-caps pressure
  if (/\b(dear (customer|user|valued member|account holder|client))\b/i.test(input)) {
    suspiciousKeywords.push('Generic greeting');
    triggeredRules.push({
      id: 'PH-GREET-1',
      category: 'Impersonation Pattern',
      title: 'Generic non-personalized salutation',
      description: 'Bulk phishing campaigns frequently omit the recipient name in favor of generic salutations.',
      severity: 'low',
      weight: 6,
      evidence: 'Generic salutation detected ("Dear Customer/User")',
    });
  }

  // 4. Inspect extracted URLs (standard, malformed missing //, www., and bare domains)
  const lowerInput = input.toLowerCase();
  const inputTokens = new Set(lowerInput.split(/[^a-z0-9]+/).filter(Boolean));
  const mentionedBrands = KNOWN_BRANDS.filter((b) =>
    b.exactTokenOnly || b.brand.length < 5
      ? inputTokens.has(b.brand)
      : lowerInput.includes(b.brand)
  );
  const allHomoglyphHits: Array<{ token: string; brand: string }> = [];

  candidates.forEach((cand, idx) => {
    const urlStr = cand.normalized;

    if (cand.wasMalformed) {
      domainMismatchIndicators.push(`Malformed URL missing "//": ${cand.raw}`);
      triggeredRules.push({
        id: `PH-URL-MALFORMED-${idx + 1}`,
        category: 'Deceptive URL',
        title: 'Malformed URL scheme missing "//"',
        description: `URL "${cand.raw}" omits standard "//" slashes and was normalized to "${cand.normalized}".`,
        severity: 'high',
        weight: 16,
        evidence: `${cand.raw} → ${cand.normalized}`,
      });
    }

    try {
      const parsed = new URL(urlStr);
      const host = parsed.hostname.toLowerCase();
      const baseDomain = getBaseDomain(host);

      // Unencrypted HTTP
      if (parsed.protocol === 'http:') {
        triggeredRules.push({
          id: `PH-URL-HTTP-${idx + 1}`,
          category: 'Suspicious Link',
          title: cand.hadScheme ? 'Insecure HTTP link detected' : 'Bare domain link (no HTTPS scheme)',
          description: 'Legitimate login and account portals enforce HTTPS transport encryption.',
          severity: 'medium',
          weight: cand.hadScheme ? 12 : 10,
          evidence: cand.raw,
        });
      }

      // Raw IP host
      if (/^(\d{1,3}\.){3}\d{1,3}$/.test(host) || host.includes(':')) {
        domainMismatchIndicators.push(`Direct IP host used: ${host}`);
        triggeredRules.push({
          id: `PH-URL-IP-${idx + 1}`,
          category: 'Suspicious Link',
          title: 'IP-address hostname instead of domain',
          description: 'Using a raw IP address obscures ownership and is strongly correlated with phishing kits.',
          severity: 'critical',
          weight: 26,
          evidence: host,
        });
      }

      // @ symbol redirection obfuscation
      if (urlStr.includes('@') || parsed.username) {
        domainMismatchIndicators.push(`Embedded '@' credential/redirect trick in URL`);
        triggeredRules.push({
          id: `PH-URL-AT-${idx + 1}`,
          category: 'Deceptive URL',
          title: 'Embedded "@" userinfo obfuscation',
          description: 'Text before "@" in a URL is ignored as userinfo while the browser navigates to the host after "@".',
          severity: 'critical',
          weight: 24,
          evidence: urlStr,
        });
      }

      // Punycode / IDN homograph indicator + decoded-label brand impersonation check
      if (host.includes('xn--')) {
        domainMismatchIndicators.push(`Punycode / IDN domain detected: ${host}`);
        triggeredRules.push({
          id: `PH-URL-IDN-${idx + 1}`,
          category: 'Domain Mismatch',
          title: 'Punycode (IDN) hostname detected',
          description: 'Internationalized domain names can be abused for homograph lookalike attacks.',
          severity: 'high',
          weight: 45,
          evidence: host,
        });

        const idnHits = detectIdnBrandSpoof(host);
        if (idnHits.length > 0) {
          const pairs = idnHits
            .slice(0, 3)
            .map((h) => `"${h.decoded}" → "${h.brand}"`)
            .join(', ');
          domainMismatchIndicators.push(`Punycode domain decodes to a brand lookalike: ${pairs}`);
          triggeredRules.push({
            id: `PH-URL-IDN-BRAND-${idx + 1}`,
            category: 'Domain Mismatch',
            title: 'Punycode domain impersonates a brand',
            description: `The Punycode hostname decodes to "${idnHits[0].decoded}", a lookalike of brand(s): ${pairs}.`,
            severity: 'critical',
            weight: 45,
            evidence: `${host} → ${idnHits[0].decoded}`,
          });
        }
      }

      // Risky TLD — INFORMATIONAL ONLY (never raises the risk score)
      const riskyTld = RISKY_TLDS.find((tld) => host.endsWith(tld));
      if (riskyTld) {
        domainMismatchIndicators.push(`Frequently-abused TLD (informational): ${riskyTld} (${baseDomain})`);
        triggeredRules.push({
          id: `PH-URL-TLD-${idx + 1}`,
          category: 'Suspicious Link',
          title: `Frequently-abused TLD (informational) — ${riskyTld}`,
          description: 'Reported for context only; the TLD alone does not raise the risk score.',
          severity: 'info',
          weight: 0,
          evidence: host,
        });
      }

      // Mixed-script (Latin + Cyrillic/Greek) homograph hostname
      const mixedScriptTokens = detectMixedScriptInUrl(cand.raw);
      if (mixedScriptTokens.length > 0) {
        const tokens = mixedScriptTokens.slice(0, 3).join(', ');
        domainMismatchIndicators.push(`Mixed-script homograph hostname: ${tokens}`);
        triggeredRules.push({
          id: `PH-URL-MIXED-SCRIPT-${idx + 1}`,
          category: 'Domain Mismatch',
          title: 'Mixed-script (homograph) hostname',
          description: `Hostname mixes Latin with Cyrillic/Greek characters (${tokens}) to visually spoof a trusted name.`,
          severity: 'critical',
          weight: 45,
          evidence: tokens,
        });
      }

      // Edit-distance typosquatting of known brands
      const typosquatHits = detectTyposquatBrands(host);
      if (typosquatHits.length > 0) {
        const pairs = typosquatHits
          .slice(0, 4)
          .map((h) => `"${h.token}" ≈ "${h.brand}"`)
          .join(', ');
        domainMismatchIndicators.push(`Typosquat / lookalike domain: ${pairs}`);
        triggeredRules.push({
          id: `PH-URL-TYPOSQUAT-${idx + 1}`,
          category: 'Domain Mismatch',
          title: 'Typosquatting / lookalike domain',
          description: `Registered domain closely misspells known brand(s): ${pairs}.`,
          severity: 'critical',
          weight: 26,
          evidence: pairs,
        });
      }

      // Open-redirect query parameters
      const redirectParams = detectOpenRedirect(parsed.searchParams);
      if (redirectParams.length > 0) {
        const params = redirectParams.slice(0, 3).join(', ');
        domainMismatchIndicators.push(`Open-redirect parameter(s): ${params}`);
        triggeredRules.push({
          id: `PH-URL-REDIRECT-${idx + 1}`,
          category: 'Deceptive URL',
          title: 'Open-redirect parameter',
          description: `URL carries redirect-style parameter(s) that forward visitors to another destination: ${params}.`,
          severity: 'medium',
          weight: 16,
          evidence: params,
        });
      }

      // Excessive hyphenation in hostname
      const hostHyphenCount = (host.match(/-/g) ?? []).length;
      if (hostHyphenCount >= 3) {
        domainMismatchIndicators.push(`Excessive hyphenation in hostname: ${host}`);
        triggeredRules.push({
          id: `PH-URL-HYPHEN-${idx + 1}`,
          category: 'Suspicious Link',
          title: 'Excessive hyphenation in hostname',
          description: 'Heavily hyphenated hostnames are frequently used in lookalike or disposable phishing domains.',
          severity: 'medium',
          weight: 12,
          evidence: host,
        });
      }

      // Lookalike / homoglyph brand detection in hostname
      const hostHomoglyphs = detectHomoglyphBrands(host, host);
      if (hostHomoglyphs.length > 0) {
        hostHomoglyphs.forEach((h) => {
          if (!allHomoglyphHits.some((e) => e.token === h.token && e.brand === h.brand)) {
            allHomoglyphHits.push(h);
          }
        });
        const pairs = hostHomoglyphs.map((h) => `"${h.token}" → "${h.brand}"`).join(', ');
        domainMismatchIndicators.push(`Lookalike brand spoofing: ${pairs}`);
        triggeredRules.push({
          id: `PH-HOMOGLYPH-${idx + 1}`,
          category: 'Domain Mismatch',
          title: 'Lookalike / homoglyph brand spoofing',
          description: `Hostname disguises a known brand using character substitution (${pairs}).`,
          severity: 'critical',
          weight: 45,
          evidence: `${host} (${pairs})`,
        });
      }

      // Phishing keywords anywhere in URL hostname/path/query
      const urlTokens = `${host} ${parsed.pathname} ${parsed.search}`
        .toLowerCase()
        .split(/[^a-z0-9]+/)
        .filter(Boolean);
      const matchedUrlKeywords = Array.from(
        new Set(urlTokens.filter((t) => URL_PHISHING_KEYWORDS.has(t)))
      );
      if (matchedUrlKeywords.length > 0) {
        matchedUrlKeywords.forEach((kw) => suspiciousKeywords.push(kw));
        triggeredRules.push({
          id: `PH-URL-KW-${idx + 1}`,
          category: 'Suspicious Link',
          title: 'Phishing keywords in URL',
          description: 'URL contains sensitive credential, verification, or account-action keywords.',
          severity: matchedUrlKeywords.length >= 2 ? 'high' : 'medium',
          weight: matchedUrlKeywords.length >= 2 ? 22 : 10,
          evidence: matchedUrlKeywords.slice(0, 6).join(', '),
        });
      }

      // Subdomain impersonation & brand mismatch
      mentionedBrands.forEach((b) => {
        const matchesOfficial = b.officialDomains.some(
          (d) => host === d || host.endsWith(`.${d}`)
        );
        if (!matchesOfficial) {
          const msg = `Mentions "${b.brand}" but links to "${baseDomain}"`;
          if (!domainMismatchIndicators.includes(msg)) {
            domainMismatchIndicators.push(msg);
          }
          triggeredRules.push({
            id: `PH-BRAND-${b.brand.replace(/\s+/g, '')}-${idx + 1}`,
            category: 'Domain Mismatch',
            title: `Brand-to-domain mismatch (${b.brand})`,
            description: `Content references "${b.brand}", yet the link points to "${host}", which is not in its official domain list.`,
            severity: 'critical',
            weight: 24,
            evidence: `${b.brand} → ${host}`,
          });
        }
      });

      // Brand keyword in subdomain/path of unrelated domain
      const labels = host.split('.');
      if (labels.length >= 3) {
        const subdomainPart = labels.slice(0, -2).join('.');
        if (/(login|signin|secure|verify|account|update|support|billing|auth)/i.test(subdomainPart)) {
          triggeredRules.push({
            id: `PH-SUB-${idx + 1}`,
            category: 'Deceptive URL',
            title: 'Deceptive security/login terms in subdomain',
            description: 'Attackers prepend trusted terms like "secure-" or "verify-" to subdomains they control.',
            severity: 'high',
            weight: 14,
            evidence: host,
          });
        }
      }
    } catch {
      triggeredRules.push({
        id: `PH-URL-MAL-${idx + 1}`,
        category: 'Suspicious Link',
        title: 'Malformed URL structure',
        description: 'Link syntax failed native URL parsing, which can indicate obfuscation.',
        severity: 'medium',
        weight: 10,
        evidence: urlStr,
      });
    }
  });

  // Also detect homoglyph brands in plain text outside URLs
  const textHomoglyphs = detectHomoglyphBrands(input);
  const newTextHomoglyphs = textHomoglyphs.filter(
    (h) => !allHomoglyphHits.some((e) => e.token === h.token && e.brand === h.brand)
  );
  if (newTextHomoglyphs.length > 0) {
    const pairs = newTextHomoglyphs.map((h) => `"${h.token}" → "${h.brand}"`).join(', ');
    domainMismatchIndicators.push(`Lookalike brand in text: ${pairs}`);
    triggeredRules.push({
      id: 'PH-HOMOGLYPH-TEXT',
      category: 'Impersonation Pattern',
      title: 'Lookalike / homoglyph brand name in text',
      description: `Input contains disguised brand name(s) using character substitution (${pairs}).`,
      severity: 'high',
      weight: 40,
      evidence: pairs,
    });
  }

  // Deduplicate rules by id
  const uniqueRules = Array.from(new Map(triggeredRules.map((r) => [r.id, r])).values());
  const rawScore = uniqueRules.reduce((acc, r) => acc + r.weight, 0);
  let riskScore = Math.min(100, rawScore);
  // Guaranteed floor: a detected homograph attack (mixed-script / homoglyph brand / Punycode
  // domain that decodes to a brand lookalike) must land in the Critical band, and a bare
  // Punycode (xn--) host is held at the same high floor as a mixed-script spoof — never Low.
  const hasHomograph = uniqueRules.some(
    (r) =>
      r.id.startsWith('PH-URL-MIXED-SCRIPT') ||
      r.id.startsWith('PH-HOMOGLYPH') ||
      r.id.startsWith('PH-URL-IDN-BRAND')
  );
  const hasPunycode = uniqueRules.some((r) => r.id.startsWith('PH-URL-IDN'));
  if (hasHomograph) {
    riskScore = Math.max(riskScore, 88);
  } else if (hasPunycode) {
    riskScore = Math.max(riskScore, 85);
  }
  const classification = classifyRiskScore(riskScore);

  const summary =
    uniqueRules.length === 0
      ? 'No phishing heuristic rules were triggered in this local scan. Always verify unknown senders independently.'
      : `${uniqueRules.length} heuristic rule${uniqueRules.length === 1 ? '' : 's'} triggered across ${new Set(uniqueRules.map((r) => r.category)).size} risk categories (Score: ${riskScore}/100 — ${classification}).`;

  return {
    riskScore,
    classification,
    inputType,
    extractedUrls,
    suspiciousKeywords: Array.from(new Set(suspiciousKeywords)),
    urgencyIndicators: Array.from(new Set(urgencyIndicators)),
    domainMismatchIndicators: Array.from(new Set(domainMismatchIndicators)),
    triggeredRules: uniqueRules,
    summary,
    analyzedAt: new Date().toISOString(),
  };
}
