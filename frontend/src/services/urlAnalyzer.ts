import { RiskClassification, SecurityCheckItem } from '../types';
import { classifyRiskScore } from '../utils/formatters';

export interface ParsedUrlComponents {
  normalizedUrl: string;
  protocol: string;
  hostname: string;
  port: string;
  pathname: string;
  search: string;
  hash: string;
  subdomainCount: number;
  queryParamCount: number;
  length: number;
}

export interface UrlAnalysisResult {
  valid: boolean;
  error?: string;
  parsed?: ParsedUrlComponents;
  checks: SecurityCheckItem[];
  riskScore: number;
  classification: RiskClassification;
  summary: string;
  analyzedAt: string;
}

const SUSPICIOUS_SUBDOMAIN_KEYWORDS = [
  'login',
  'signin',
  'verify',
  'secure',
  'account',
  'update',
  'billing',
  'support',
  'confirm',
  'wallet',
  'auth',
  'sso',
  'paypal',
  'microsoft',
  'apple',
  'google',
  'bank',
  'amazon',
];

const HIGH_RISK_TLDS = ['.xyz', '.top', '.gq', '.ml', '.tk', '.cf', '.ru', '.click', '.buzz', '.zip', '.mov', '.work', '.support'];

// Credential/account-action lure keywords scanned across host, path, and query.
const LURE_KEYWORDS = new Set([
  'login', 'signin', 'verify', 'verification', 'secure', 'account',
  'update', 'banking', 'confirm', 'password', 'credential', 'wallet',
  'suspend', 'suspended', 'unlock', 'billing', 'invoice', 'sso', 'mfa',
  'auth', 'authenticate', 'recover', 'reset', 'security', 'alert', 'validate',
]);

function isIpHostname(hostname: string): boolean {
  const clean = hostname.replace(/^\[|\]$/g, '');
  // Standard IPv4
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(clean)) return true;
  // Hex or integer-encoded IPv4 (e.g. 0x7f000001 or 2130706433)
  if (/^0x[0-9a-f]+$/i.test(clean) || /^\d{8,10}$/.test(clean)) return true;
  // IPv6
  if (clean.includes(':')) return true;
  return false;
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

function detectMixedScript(rawUrl: string): string[] {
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

export function analyzeUrlSecurity(
  rawUrl: string,
  shortenerList: string[]
): UrlAnalysisResult {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return {
      valid: false,
      error: 'Please enter a URL to analyze.',
      checks: [],
      riskScore: 0,
      classification: 'Safe',
      summary: 'No URL supplied.',
      analyzedAt: new Date().toISOString(),
    };
  }

  let candidate = trimmed;
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(candidate)) {
    candidate = `https://${candidate}`;
  }

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(candidate);
  } catch {
    return {
      valid: false,
      error: 'Invalid URL format. Include a valid hostname (e.g., https://example.com/path).',
      checks: [],
      riskScore: 0,
      classification: 'Safe',
      summary: 'URL failed native URL API parsing.',
      analyzedAt: new Date().toISOString(),
    };
  }

  if (!parsedUrl.hostname || (!parsedUrl.hostname.includes('.') && parsedUrl.hostname !== 'localhost' && !isIpHostname(parsedUrl.hostname))) {
    return {
      valid: false,
      error: 'Hostname appears incomplete. Enter a fully qualified domain or IP address.',
      checks: [],
      riskScore: 0,
      classification: 'Safe',
      summary: 'Incomplete hostname.',
      analyzedAt: new Date().toISOString(),
    };
  }

  const hostname = parsedUrl.hostname.toLowerCase();
  const hostLabels = hostname.split('.').filter(Boolean);
  const ipHost = isIpHostname(hostname);
  const subdomainCount = ipHost ? 0 : Math.max(0, hostLabels.length - 2);
  const queryParamCount = Array.from(parsedUrl.searchParams.keys()).length;

  const checks: SecurityCheckItem[] = [];

  // 1. HTTPS Protocol Check
  if (parsedUrl.protocol === 'https:') {
    checks.push({
      id: 'https',
      name: 'HTTPS Transport Protocol',
      status: 'PASS',
      detail: 'URL specifies HTTPS encryption in transit (note: TLS certificate validity is not verified offline).',
      impact: 0,
    });
  } else if (parsedUrl.protocol === 'http:') {
    checks.push({
      id: 'https',
      name: 'HTTPS Transport Protocol',
      status: 'FAIL',
      detail: 'Unencrypted HTTP scheme detected. Credentials or session tokens sent over HTTP can be intercepted.',
      impact: 22,
    });
  } else {
    checks.push({
      id: 'https',
      name: 'HTTPS Transport Protocol',
      status: 'FAIL',
      detail: `Non-standard protocol "${parsedUrl.protocol}" detected. Verify whether this scheme is expected.`,
      impact: 25,
    });
  }

  // 2. IP-Based Hostname Check
  if (ipHost) {
    checks.push({
      id: 'ip-host',
      name: 'IP-Based Hostname Detection',
      status: 'FAIL',
      detail: `Direct IP hostname "${hostname}" detected instead of a registered domain name.`,
      impact: 26,
    });
  } else {
    checks.push({
      id: 'ip-host',
      name: 'IP-Based Hostname Detection',
      status: 'PASS',
      detail: 'URL uses a standard domain hostname rather than a raw IP address.',
      impact: 0,
    });
  }

  // 3. URL Shortener Detection (configurable demo list)
  const normalizedShorteners = shortenerList.map((s) => s.trim().toLowerCase()).filter(Boolean);
  const matchedShortener = normalizedShorteners.find(
    (s) => hostname === s || hostname.endsWith(`.${s}`)
  );
  if (matchedShortener) {
    checks.push({
      id: 'shortener',
      name: 'URL Shortener Detection',
      status: 'WARNING',
      detail: `Matches configurable shortener list ("${matchedShortener}"). Shortened links obscure the final destination.`,
      impact: 16,
    });
  } else {
    checks.push({
      id: 'shortener',
      name: 'URL Shortener Detection',
      status: 'PASS',
      detail: `Hostname does not match any of the ${normalizedShorteners.length} configured URL shortener domains.`,
      impact: 0,
    });
  }

  // 4. Excessive Subdomain Detection
  if (subdomainCount >= 3) {
    checks.push({
      id: 'subdomains',
      name: 'Subdomain Depth Analysis',
      status: 'FAIL',
      detail: `Excessive subdomain depth (${subdomainCount} subdomain levels) often used to mimic trusted hierarchies.`,
      impact: 18,
    });
  } else if (subdomainCount === 2) {
    checks.push({
      id: 'subdomains',
      name: 'Subdomain Depth Analysis',
      status: 'WARNING',
      detail: `Elevated subdomain depth (${subdomainCount} levels). Confirm the apex domain is owned by the expected entity.`,
      impact: 8,
    });
  } else {
    checks.push({
      id: 'subdomains',
      name: 'Subdomain Depth Analysis',
      status: 'PASS',
      detail: `Normal domain hierarchy (${subdomainCount} subdomain level${subdomainCount === 1 ? '' : 's'}).`,
      impact: 0,
    });
  }

  // 5. Suspicious Subdomain Patterns
  const subdomainStr = subdomainCount > 0 ? hostLabels.slice(0, -2).join('.') : '';
  const matchedSubKeywords = SUSPICIOUS_SUBDOMAIN_KEYWORDS.filter((kw) =>
    subdomainStr.includes(kw)
  );
  const hyphenCount = (hostname.match(/-/g) ?? []).length;
  if (matchedSubKeywords.length > 0) {
    checks.push({
      id: 'subdomain-pattern',
      name: 'Suspicious Subdomain Patterns',
      status: 'FAIL',
      detail: `Sensitive/brand terms found inside subdomain (${matchedSubKeywords.join(', ')}). Common phishing obfuscation technique.`,
      impact: 20,
    });
  } else if (hyphenCount >= 3) {
    checks.push({
      id: 'subdomain-pattern',
      name: 'Suspicious Subdomain Patterns',
      status: 'WARNING',
      detail: `Hostname contains ${hyphenCount} hyphens, which is frequently seen in lookalike or disposable domains.`,
      impact: 10,
    });
  } else {
    checks.push({
      id: 'subdomain-pattern',
      name: 'Suspicious Subdomain Patterns',
      status: 'PASS',
      detail: 'No deceptive brand/authentication keywords or excessive hyphenation detected in subdomains.',
      impact: 0,
    });
  }

  // 5b. Credential/account-action "login lure" keywords across host, path, and query
  const lureHaystack = `${hostname} ${parsedUrl.pathname} ${parsedUrl.search}`.toLowerCase();
  const lureTokens = new Set(lureHaystack.split(/[^a-z0-9]+/).filter(Boolean));
  const matchedLures = Array.from(LURE_KEYWORDS).filter((kw) => lureTokens.has(kw));
  if (matchedLures.length >= 2) {
    checks.push({
      id: 'login-lure',
      name: 'Credential Login-Lure Keywords',
      status: 'FAIL',
      detail: `Multiple credential/account-action keywords in the host, path, or query (${matchedLures.slice(0, 6).join(', ')}).`,
      impact: 22,
    });
  } else if (matchedLures.length === 1) {
    checks.push({
      id: 'login-lure',
      name: 'Sensitive Action Keyword',
      status: 'WARNING',
      detail: `Contains a credential/account-action keyword (${matchedLures[0]}); verify the domain authenticity.`,
      impact: 7,
    });
  } else {
    checks.push({
      id: 'login-lure',
      name: 'Credential Login-Lure Keywords',
      status: 'PASS',
      detail: 'No credential or account-action keywords detected in the host, path, or query.',
      impact: 0,
    });
  }

  // 6. Suspicious Characters, Punycode, and Encoding
  const encodingIssues: string[] = [];
  if (parsedUrl.username || parsedUrl.password || trimmed.includes('@')) {
    encodingIssues.push('Embedded "@" userinfo credentials/redirect obfuscation');
  }
  if (/%25[0-9a-f]{2}/i.test(parsedUrl.href)) {
    encodingIssues.push('Double percent-encoding ("%25xx") detected');
  }
  const percentMatches = parsedUrl.href.match(/%[0-9a-f]{2}/gi) ?? [];
  if (percentMatches.length >= 6) {
    encodingIssues.push(`Heavy percent-encoding (${percentMatches.length} encoded sequences)`);
  }
  if (/[^\x20-\x7E]/.test(trimmed)) {
    encodingIssues.push('Non-ASCII / Unicode characters present in raw URL');
  }
  if (parsedUrl.pathname.includes('//')) {
    encodingIssues.push('Double slash ("//") inside URL path');
  }

  if (encodingIssues.length > 0) {
    const severe = encodingIssues.some((e) => e.includes('@') || e.includes('Double percent'));
    checks.push({
      id: 'encoding',
      name: 'Character & Encoding Inspection',
      status: severe ? 'FAIL' : 'WARNING',
      detail: encodingIssues.join('; '),
      impact: severe ? 22 : 10,
    });
  } else {
    checks.push({
      id: 'encoding',
      name: 'Character & Encoding Inspection',
      status: 'PASS',
      detail: 'Clean ASCII URL structure without Punycode, "@" tricks, or suspicious encoding.',
      impact: 0,
    });
  }

  // 6a. Punycode / IDN homograph risk (its own high-weight gate) plus decoded-label brand check
  const idnBrandSpoof = hostname.includes('xn--') ? detectIdnBrandSpoof(hostname) : [];
  if (hostname.includes('xn--')) {
    const spoofNote =
      idnBrandSpoof.length > 0
        ? ` Decoded label "${idnBrandSpoof[0].decoded}" impersonates brand(s): ${idnBrandSpoof
            .slice(0, 3)
            .map((h) => h.brand)
            .join(', ')}.`
        : '';
    checks.push({
      id: 'punycode',
      name: 'Punycode (IDN) Homograph Risk',
      status: 'FAIL',
      detail: `Hostname "${hostname}" uses Punycode (xn--), which can disguise lookalike international characters.${spoofNote}`,
      impact: 45,
    });
  } else {
    checks.push({
      id: 'punycode',
      name: 'Punycode (IDN) Homograph Risk',
      status: 'PASS',
      detail: 'No Punycode (xn--) encoding detected in the hostname.',
      impact: 0,
    });
  }

  // 6b. Mixed-script (Latin + Cyrillic/Greek) homograph hostname
  const mixedScriptTokens = detectMixedScript(trimmed);
  if (mixedScriptTokens.length > 0) {
    checks.push({
      id: 'mixed-script',
      name: 'Mixed-Script (Homograph) Hostname',
      status: 'FAIL',
      detail: `Hostname mixes Latin with Cyrillic/Greek characters (${mixedScriptTokens.slice(0, 3).join(', ')}), a homograph spoofing technique.`,
      impact: 45,
    });
  } else {
    checks.push({
      id: 'mixed-script',
      name: 'Mixed-Script (Homograph) Hostname',
      status: 'PASS',
      detail: 'Hostname uses a single writing system without mixed-script homograph substitution.',
      impact: 0,
    });
  }

  // 6c. Edit-distance typosquatting of known brands
  const typosquatHits = ipHost ? [] : detectTyposquatBrands(hostname);
  if (typosquatHits.length > 0) {
    const pairs = typosquatHits.slice(0, 4).map((h) => `"${h.token}" ≈ "${h.brand}"`).join(', ');
    checks.push({
      id: 'typosquat',
      name: 'Typosquatting / Lookalike Domain',
      status: 'FAIL',
      detail: `Registered domain closely misspells known brand(s): ${pairs}.`,
      impact: 26,
    });
  } else {
    checks.push({
      id: 'typosquat',
      name: 'Typosquatting / Lookalike Domain',
      status: 'PASS',
      detail: 'No edit-distance lookalike of common brand names detected in the hostname.',
      impact: 0,
    });
  }

  // 6d. Open-redirect query parameters
  const redirectParams = detectOpenRedirect(parsedUrl.searchParams);
  if (redirectParams.length > 0) {
    checks.push({
      id: 'open-redirect',
      name: 'Open-Redirect Parameter',
      status: 'WARNING',
      detail: `Redirect-style parameter(s) point to another destination: ${redirectParams.slice(0, 3).join(', ')}.`,
      impact: 16,
    });
  } else {
    checks.push({
      id: 'open-redirect',
      name: 'Open-Redirect Parameter',
      status: 'PASS',
      detail: 'No redirect-style query parameters forwarding to an external destination were detected.',
      impact: 0,
    });
  }

  // 7. URL Length Analysis
  const urlLength = parsedUrl.href.length;
  if (urlLength > 140) {
    checks.push({
      id: 'length',
      name: 'URL Length & Complexity',
      status: 'FAIL',
      detail: `Excessive URL length (${urlLength} characters, ${queryParamCount} query params). Long URLs can hide malicious paths or redirect parameters.`,
      impact: 14,
    });
  } else if (urlLength > 80) {
    checks.push({
      id: 'length',
      name: 'URL Length & Complexity',
      status: 'WARNING',
      detail: `Moderately long URL (${urlLength} characters). Inspect query parameters carefully.`,
      impact: 6,
    });
  } else {
    checks.push({
      id: 'length',
      name: 'URL Length & Complexity',
      status: 'PASS',
      detail: `Concise URL length (${urlLength} characters).`,
      impact: 0,
    });
  }

  // 8. Port hygiene. TLD reputation is INFORMATIONAL ONLY and never scored —
  //    risk is driven by URL/domain deception tricks (homoglyph, punycode, typosquat, '@', IP, redirects).
  const riskyTld = HIGH_RISK_TLDS.find((tld) => hostname.endsWith(tld));
  const unusualPort = parsedUrl.port && parsedUrl.port !== '80' && parsedUrl.port !== '443';
  const tldNote = riskyTld ? ` TLD "${riskyTld}" is on a low-reputation watchlist (informational only).` : '';
  if (unusualPort) {
    checks.push({
      id: 'tld-port',
      name: 'Port Hygiene',
      status: 'WARNING',
      detail: `Non-standard port ":${parsedUrl.port}" detected.${tldNote}`,
      impact: 12,
    });
  } else {
    checks.push({
      id: 'tld-port',
      name: 'Port & TLD Hygiene',
      status: 'PASS',
      detail: riskyTld
        ? `Standard web port. TLD "${riskyTld}" is on a low-reputation watchlist but the TLD alone does not raise the risk score.`
        : 'Standard web port and TLD without elevated heuristic flags.',
      impact: 0,
    });
  }

  let riskScore = Math.min(
    100,
    checks.reduce((acc, c) => acc + c.impact, 0)
  );
  // Guaranteed floor: a detected homograph (mixed-script) or a Punycode (xn--) host whose
  // decoded label impersonates a brand must never present as Low. Homograph attacks land in
  // the Critical band; a bare Punycode host is held at the same high floor as mixed-script spoofs.
  const hasHomograph = checks.some((c) => c.id === 'mixed-script' && c.impact > 0) || idnBrandSpoof.length > 0;
  const hasPunycode = checks.some((c) => c.id === 'punycode' && c.impact > 0);
  if (hasHomograph) {
    riskScore = Math.max(riskScore, 88);
  } else if (hasPunycode) {
    riskScore = Math.max(riskScore, 85);
  }
  const classification = classifyRiskScore(riskScore);
  const failCount = checks.filter((c) => c.status === 'FAIL').length;
  const warnCount = checks.filter((c) => c.status === 'WARNING').length;

  const summary =
    failCount === 0 && warnCount === 0
      ? `All ${checks.length} structural URL security checks passed (${riskScore}/100 — ${classification}).`
      : `${failCount} failed and ${warnCount} warning check${warnCount === 1 ? '' : 's'} detected across ${checks.length} structural rules (${riskScore}/100 — ${classification}).`;

  return {
    valid: true,
    parsed: {
      normalizedUrl: parsedUrl.href,
      protocol: parsedUrl.protocol,
      hostname: parsedUrl.hostname,
      port: parsedUrl.port || (parsedUrl.protocol === 'https:' ? '443 (default)' : parsedUrl.protocol === 'http:' ? '80 (default)' : 'n/a'),
      pathname: parsedUrl.pathname || '/',
      search: parsedUrl.search || '(none)',
      hash: parsedUrl.hash || '(none)',
      subdomainCount,
      queryParamCount,
      length: urlLength,
    },
    checks,
    riskScore,
    classification,
    summary,
    analyzedAt: new Date().toISOString(),
  };
}
