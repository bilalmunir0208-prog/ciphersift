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
  '.xyz', '.top', '.club', '.work', '.click', '.gq', '.ml', '.tk', '.cf',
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
  '\u0442': 't', '\u0432': 'b',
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

      // Punycode / IDN homograph indicator
      if (host.includes('xn--')) {
        domainMismatchIndicators.push(`Punycode / IDN domain detected: ${host}`);
        triggeredRules.push({
          id: `PH-URL-IDN-${idx + 1}`,
          category: 'Domain Mismatch',
          title: 'Punycode (IDN) hostname detected',
          description: 'Internationalized domain names can be abused for homograph lookalike attacks.',
          severity: 'high',
          weight: 18,
          evidence: host,
        });
      }

      // Risky TLD
      const riskyTld = RISKY_TLDS.find((tld) => host.endsWith(tld));
      if (riskyTld) {
        domainMismatchIndicators.push(`Suspicious TLD detected: ${riskyTld} (${baseDomain})`);
        triggeredRules.push({
          id: `PH-URL-TLD-${idx + 1}`,
          category: 'Suspicious Link',
          title: `High-abuse TLD detected (${riskyTld})`,
          description: 'Low-cost or frequently abused top-level domains warrant heightened scrutiny.',
          severity: 'medium',
          weight: 16,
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
          weight: 28,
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
          weight: matchedUrlKeywords.length >= 2 ? 18 : 10,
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
      weight: 26,
      evidence: pairs,
    });
  }

  // Deduplicate rules by id
  const uniqueRules = Array.from(new Map(triggeredRules.map((r) => [r.id, r])).values());
  const rawScore = uniqueRules.reduce((acc, r) => acc + r.weight, 0);
  const riskScore = Math.min(100, rawScore);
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
