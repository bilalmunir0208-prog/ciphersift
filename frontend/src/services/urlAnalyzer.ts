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

const HIGH_RISK_TLDS = ['.xyz', '.top', '.gq', '.ml', '.tk', '.cf', '.click', '.buzz', '.zip', '.mov', '.work', '.support'];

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

  // 6. Suspicious Characters, Punycode, and Encoding
  const encodingIssues: string[] = [];
  if (parsedUrl.username || parsedUrl.password || trimmed.includes('@')) {
    encodingIssues.push('Embedded "@" userinfo credentials/redirect obfuscation');
  }
  if (hostname.includes('xn--')) {
    encodingIssues.push('Punycode IDN ("xn--") domain detected (homograph risk)');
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
    const severe = encodingIssues.some((e) => e.includes('@') || e.includes('Punycode') || e.includes('Double percent'));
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

  // 8. TLD & Non-Standard Port Check
  const riskyTld = HIGH_RISK_TLDS.find((tld) => hostname.endsWith(tld));
  const unusualPort = parsedUrl.port && parsedUrl.port !== '80' && parsedUrl.port !== '443';
  if (riskyTld || unusualPort) {
    const reasons: string[] = [];
    if (riskyTld) reasons.push(`High-abuse TLD "${riskyTld}"`);
    if (unusualPort) reasons.push(`Non-standard port ":${parsedUrl.port}"`);
    checks.push({
      id: 'tld-port',
      name: 'TLD & Port Hygiene',
      status: 'WARNING',
      detail: reasons.join(' and ') + ' detected.',
      impact: 12,
    });
  } else {
    checks.push({
      id: 'tld-port',
      name: 'TLD & Port Hygiene',
      status: 'PASS',
      detail: 'Standard web port and TLD without elevated heuristic flags.',
      impact: 0,
    });
  }

  const riskScore = Math.min(
    100,
    checks.reduce((acc, c) => acc + c.impact, 0)
  );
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
