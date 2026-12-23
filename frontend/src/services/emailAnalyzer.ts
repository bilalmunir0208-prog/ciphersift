import { RiskClassification, TriggeredRule } from '../types';
import { classifyRiskScore } from '../utils/formatters';

export interface EmailAnalysisInput {
  sender: string;
  replyTo: string;
  subject: string;
  body: string;
  attachmentNames: string;
  rawHeaders: string;
}

export interface HeaderAuthIndicator {
  protocol: 'SPF' | 'DKIM' | 'DMARC';
  status: 'Observed: Pass' | 'Observed: Fail / Softfail' | 'Observed: Neutral / Present' | 'Not Provided in Headers';
  evidence: string;
}

export interface EmailAnalysisResult {
  riskScore: number;
  classification: RiskClassification;
  senderDomain: string | null;
  replyToDomain: string | null;
  domainMismatch: boolean;
  extractedLinks: Array<{ url: string; suspicious: boolean; reason?: string }>;
  attachmentsAnalyzed: Array<{ filename: string; risk: 'Safe' | 'Warning' | 'High'; reason: string }>;
  headerIndicators: HeaderAuthIndicator[];
  triggeredRules: TriggeredRule[];
  summary: string;
  analyzedAt: string;
}

const FREE_MAIL_DOMAINS = new Set([
  'gmail.com',
  'yahoo.com',
  'outlook.com',
  'hotmail.com',
  'aol.com',
  'proton.me',
  'protonmail.com',
  'icloud.com',
  'mail.com',
  'yandex.com',
]);

const DANGEROUS_EXTENSIONS = new Set([
  'exe', 'scr', 'bat', 'cmd', 'vbs', 'vbe', 'js', 'jse', 'ps1', 'msi', 'com', 'pif', 'hta', 'iso', 'img', 'lnk', 'dll', 'jar',
]);

const MACRO_OR_ARCHIVE_EXTENSIONS = new Set([
  'docm', 'xlsm', 'pptm', 'zip', 'rar', '7z', 'gz', 'html', 'htm', 'svg',
]);

function extractEmailDomain(raw: string): string | null {
  const match = raw.trim().match(/([a-zA-Z0-9._%+-]+)@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
  return match ? match[2].toLowerCase() : null;
}

function getApexDomain(domain: string): string {
  const parts = domain.toLowerCase().split('.').filter(Boolean);
  if (parts.length <= 2) return domain.toLowerCase();
  return parts.slice(-2).join('.');
}

function parseHeaderAuth(rawHeaders: string): HeaderAuthIndicator[] {
  const text = rawHeaders.trim();
  if (!text) {
    return [
      { protocol: 'SPF', status: 'Not Provided in Headers', evidence: 'No raw headers pasted.' },
      { protocol: 'DKIM', status: 'Not Provided in Headers', evidence: 'No raw headers pasted.' },
      { protocol: 'DMARC', status: 'Not Provided in Headers', evidence: 'No raw headers pasted.' },
    ];
  }

  const inspectProtocol = (proto: 'SPF' | 'DKIM' | 'DMARC'): HeaderAuthIndicator => {
    const key = proto.toLowerCase();
    const resultMatch = text.match(new RegExp(`${key}\\s*=\\s*(pass|fail|softfail|neutral|none|temperror|permerror|bestguesspass)`, 'i'));
    if (resultMatch) {
      const verdict = resultMatch[1].toLowerCase();
      if (verdict === 'pass') {
        return {
          protocol: proto,
          status: 'Observed: Pass',
          evidence: `Pasted header text reports "${resultMatch[0]}" (not DNS-verified).`,
        };
      }
      if (verdict === 'fail' || verdict === 'softfail' || verdict === 'permerror') {
        return {
          protocol: proto,
          status: 'Observed: Fail / Softfail',
          evidence: `Pasted header text reports "${resultMatch[0]}" (indicative of failed alignment/auth).`,
        };
      }
      return {
        protocol: proto,
        status: 'Observed: Neutral / Present',
        evidence: `Pasted header text reports "${resultMatch[0]}".`,
      };
    }

    if (proto === 'DKIM' && /^DKIM-Signature:/im.test(text)) {
      return {
        protocol: 'DKIM',
        status: 'Observed: Neutral / Present',
        evidence: 'DKIM-Signature header is present, but cryptographic verification requires DNS public key lookup.',
      };
    }
    if (proto === 'SPF' && /^Received-SPF:/im.test(text)) {
      const line = text.match(/^Received-SPF:[^\r\n]*/im)?.[0] ?? 'Received-SPF header found';
      const failed = /(fail|softfail)/i.test(line);
      const passed = /\bpass\b/i.test(line);
      return {
        protocol: 'SPF',
        status: failed ? 'Observed: Fail / Softfail' : passed ? 'Observed: Pass' : 'Observed: Neutral / Present',
        evidence: line.slice(0, 120),
      };
    }

    return {
      protocol: proto,
      status: 'Not Provided in Headers',
      evidence: `No ${proto} result tokens found in pasted headers.`,
    };
  };

  return [inspectProtocol('SPF'), inspectProtocol('DKIM'), inspectProtocol('DMARC')];
}

export function analyzeEmailThreat(input: EmailAnalysisInput): EmailAnalysisResult {
  const triggeredRules: TriggeredRule[] = [];
  const senderDomain = extractEmailDomain(input.sender);
  const replyToDomain = extractEmailDomain(input.replyTo);

  // 1. Sender & Reply-To mismatch
  let domainMismatch = false;
  if (senderDomain && replyToDomain && getApexDomain(senderDomain) !== getApexDomain(replyToDomain)) {
    domainMismatch = true;
    triggeredRules.push({
      id: 'EM-MISMATCH-1',
      category: 'Header Spoofing',
      title: 'Sender and Reply-To domain mismatch',
      description: 'Replies are routed to a different domain than the visible sender, a classic Business Email Compromise (BEC) tactic.',
      severity: 'high',
      weight: 22,
      evidence: `Sender: ${senderDomain} vs Reply-To: ${replyToDomain}`,
    });
  }

  // 2. Suspicious sender domain heuristics
  const combinedHeaderText = `${input.sender} ${input.subject}`.toLowerCase();
  if (senderDomain) {
    if (senderDomain.includes('xn--')) {
      triggeredRules.push({
        id: 'EM-DOM-IDN',
        category: 'Suspicious Domain',
        title: 'Punycode (IDN) sender domain',
        description: 'Sender domain uses Punycode encoding, potentially disguising lookalike characters.',
        severity: 'high',
        weight: 18,
        evidence: senderDomain,
      });
    }

    if (/\.(xyz|top|click|gq|ml|tk|cf|buzz|work)$/i.test(senderDomain)) {
      triggeredRules.push({
        id: 'EM-DOM-TLD',
        category: 'Suspicious Domain',
        title: 'High-abuse sender TLD',
        description: 'Sender domain uses a top-level domain frequently abused in phishing campaigns.',
        severity: 'medium',
        weight: 12,
        evidence: senderDomain,
      });
    }

    if (
      FREE_MAIL_DOMAINS.has(senderDomain) &&
      /(billing|invoice|payroll|hr department|ceo|cfo|it support|helpdesk|security alert|bank|admin)/i.test(combinedHeaderText)
    ) {
      triggeredRules.push({
        id: 'EM-DOM-FREEMAIL',
        category: 'Impersonation',
        title: 'Corporate/financial role claimed from free webmail',
        description: 'Official billing, executive, or IT alerts rarely originate from consumer webmail providers.',
        severity: 'high',
        weight: 16,
        evidence: `Sender uses ${senderDomain} with organizational/financial cues`,
      });
    }
  }

  // 3. Urgency & Social engineering keywords
  const fullText = `${input.subject}\n${input.body}`;
  const urgencyMatches = fullText.match(
    /\b(urgent|immediately|24 hours|account suspended|final warning|action required|expires today|overdue|wire immediately)\b/gi
  );
  if (urgencyMatches && urgencyMatches.length > 0) {
    const unique = Array.from(new Set(urgencyMatches.map((m) => m.toLowerCase())));
    triggeredRules.push({
      id: 'EM-URG-1',
      category: 'Urgency & Pressure',
      title: `Urgency manipulation indicators (${unique.length})`,
      description: 'Urgent language pressures recipients to bypass verification protocols.',
      severity: unique.length >= 2 ? 'high' : 'medium',
      weight: Math.min(20, 8 + unique.length * 4),
      evidence: unique.slice(0, 5).join(', '),
    });
  }

  const seMatches = fullText.match(
    /\b(verify your (account|password|identity)|reset password|update billing|bank account|wire transfer|gift cards|confidential|do not share|login credentials|invoice attached|remittance|mfa code)\b/gi
  );
  if (seMatches && seMatches.length > 0) {
    const unique = Array.from(new Set(seMatches.map((m) => m.toLowerCase())));
    triggeredRules.push({
      id: 'EM-SE-1',
      category: 'Social Engineering',
      title: `Social engineering / financial lure keywords (${unique.length})`,
      description: 'Content requests sensitive credentials, financial transfers, or urgent document interaction.',
      severity: unique.length >= 2 ? 'high' : 'medium',
      weight: Math.min(22, 10 + unique.length * 4),
      evidence: unique.slice(0, 5).join(', '),
    });
  }

  // 4. Suspicious link extraction
  const urlMatches = fullText.match(/(?:https?:\/\/|www\.)[^\s<>"'`)\]]+/gi) ?? [];
  const uniqueUrls = Array.from(new Set(urlMatches));
  const extractedLinks = uniqueUrls.map((raw) => {
    const normalized = raw.toLowerCase().startsWith('http') ? raw : `http://${raw}`;
    try {
      const parsed = new URL(normalized);
      const reasons: string[] = [];
      if (parsed.protocol === 'http:') reasons.push('Unencrypted HTTP');
      if (/^(\d{1,3}\.){3}\d{1,3}$/.test(parsed.hostname)) reasons.push('Direct IP host');
      if (raw.includes('@')) reasons.push('Contains "@" obfuscation');
      if (parsed.hostname.includes('xn--')) reasons.push('Punycode domain');
      if (senderDomain && getApexDomain(parsed.hostname) !== getApexDomain(senderDomain) && !FREE_MAIL_DOMAINS.has(senderDomain)) {
        reasons.push(`Links outside sender domain (${senderDomain})`);
      }
      return {
        url: raw,
        suspicious: reasons.length > 0,
        reason: reasons.join('; ') || 'No immediate structural anomalies',
      };
    } catch {
      return { url: raw, suspicious: true, reason: 'Malformed URL syntax' };
    }
  });

  const suspiciousLinkCount = extractedLinks.filter((l) => l.suspicious).length;
  if (suspiciousLinkCount > 0) {
    triggeredRules.push({
      id: 'EM-LINKS-1',
      category: 'Suspicious Links',
      title: `${suspiciousLinkCount} suspicious link${suspiciousLinkCount === 1 ? '' : 's'} extracted from body`,
      description: 'Links exhibit HTTP transport, IP hosts, obfuscation, or point away from the sender domain.',
      severity: suspiciousLinkCount >= 2 ? 'high' : 'medium',
      weight: Math.min(20, 10 + suspiciousLinkCount * 5),
      evidence: extractedLinks
        .filter((l) => l.suspicious)
        .map((l) => `${l.url} (${l.reason})`)
        .slice(0, 2)
        .join(' | '),
    });
  }

  // 5. Attachment filename analysis
  const rawAttachments = input.attachmentNames
    .split(/[\n,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);

  const attachmentsAnalyzed = rawAttachments.map((filename) => {
    const parts = filename.toLowerCase().split('.');
    const ext = parts.length > 1 ? parts[parts.length - 1] : '';
    const hasDoubleExtension =
      parts.length >= 3 &&
      ['pdf', 'doc', 'docx', 'xls', 'xlsx', 'jpg', 'png', 'txt'].includes(parts[parts.length - 2]) &&
      DANGEROUS_EXTENSIONS.has(ext);

    if (hasDoubleExtension) {
      return {
        filename,
        risk: 'High' as const,
        reason: `Disguised double extension (.${parts[parts.length - 2]}.${ext}) — classic malware delivery trick.`,
      };
    }
    if (DANGEROUS_EXTENSIONS.has(ext)) {
      return {
        filename,
        risk: 'High' as const,
        reason: `Executable or script extension (.${ext}) capable of running code locally.`,
      };
    }
    if (MACRO_OR_ARCHIVE_EXTENSIONS.has(ext)) {
      return {
        filename,
        risk: 'Warning' as const,
        reason: `Macro-enabled document, archive, or active web file (.${ext}) requires sandboxing before opening.`,
      };
    }
    return {
      filename,
      risk: 'Safe' as const,
      reason: ext ? `Standard non-executable extension (.${ext}).` : 'No extension specified.',
    };
  });

  const highRiskAttachments = attachmentsAnalyzed.filter((a) => a.risk === 'High');
  const warnAttachments = attachmentsAnalyzed.filter((a) => a.risk === 'Warning');

  if (highRiskAttachments.length > 0) {
    triggeredRules.push({
      id: 'EM-ATT-HIGH',
      category: 'Attachment Risk',
      title: 'High-risk executable / disguised attachment filename',
      description: 'Executable or double-extension attachments are heavily used for trojan and ransomware delivery.',
      severity: 'critical',
      weight: 28,
      evidence: highRiskAttachments.map((a) => a.filename).join(', '),
    });
  } else if (warnAttachments.length > 0) {
    triggeredRules.push({
      id: 'EM-ATT-WARN',
      category: 'Attachment Risk',
      title: 'Macro-enabled or archive attachment flagged',
      description: 'Archives and macro documents can conceal payloads from superficial review.',
      severity: 'medium',
      weight: 10,
      evidence: warnAttachments.map((a) => a.filename).join(', '),
    });
  }

  // 6. Header auth indicators (parsed from pasted text only — never DNS-verified)
  const headerIndicators = parseHeaderAuth(input.rawHeaders);
  const failedAuth = headerIndicators.filter((h) => h.status === 'Observed: Fail / Softfail');
  if (failedAuth.length > 0) {
    triggeredRules.push({
      id: 'EM-AUTH-FAIL',
      category: 'Header Evidence',
      title: `Pasted headers indicate failed ${failedAuth.map((f) => f.protocol).join(', ')}`,
      description: 'Authentication failure tokens appear in the pasted email headers (parsed locally without DNS lookup).',
      severity: 'high',
      weight: Math.min(25, failedAuth.length * 12),
      evidence: failedAuth.map((f) => `${f.protocol}: ${f.evidence}`).join(' | '),
    });
  }

  const riskScore = Math.min(
    100,
    triggeredRules.reduce((sum, r) => sum + r.weight, 0)
  );
  const classification = classifyRiskScore(riskScore);

  const summary =
    triggeredRules.length === 0
      ? 'No heuristic email threat indicators triggered locally. Header authentication was not DNS-verified.'
      : `${triggeredRules.length} security finding${triggeredRules.length === 1 ? '' : 's'} identified across sender metadata, content, attachments, or pasted headers (${riskScore}/100 — ${classification}).`;

  return {
    riskScore,
    classification,
    senderDomain,
    replyToDomain,
    domainMismatch,
    extractedLinks,
    attachmentsAnalyzed,
    headerIndicators,
    triggeredRules,
    summary,
    analyzedAt: new Date().toISOString(),
  };
}
