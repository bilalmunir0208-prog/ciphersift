export type CandidateCategory = 'mDNS Obfuscated' | 'Private LAN IP' | 'Public IP' | 'Loopback / Other';

export interface IceCandidateFinding {
  id: string;
  address: string;
  category: CandidateCategory;
  candidateType: string;
  protocol: string;
  port: string;
  rawLine: string;
}

export interface WebRTCInspectionResult {
  supported: boolean;
  browserNote: string;
  candidates: IceCandidateFinding[];
  exposureLevel: 'Protected / Obfuscated' | 'Local LAN Exposed' | 'Public Candidate Observed' | 'No Candidates Gathered';
  riskScore: number;
  durationMs: number;
  cleanedUp: boolean;
  testedAt: string;
}

function classifyIpAddress(address: string): CandidateCategory {
  const clean = address.trim().toLowerCase();

  if (clean.endsWith('.local')) {
    return 'mDNS Obfuscated';
  }

  // Loopback
  if (clean === '127.0.0.1' || clean === '::1' || clean.startsWith('127.')) {
    return 'Loopback / Other';
  }

  // IPv4 RFC1918 & link-local & CGNAT
  if (/^10\./.test(clean)) return 'Private LAN IP';
  if (/^192\.168\./.test(clean)) return 'Private LAN IP';
  if (/^172\.(1[6-9]|2\d|3[0-1])\./.test(clean)) return 'Private LAN IP';
  if (/^169\.254\./.test(clean)) return 'Private LAN IP';
  if (/^100\.(6[4-9]|[7-9]\d|1[0-1]\d|12[0-7])\./.test(clean)) return 'Private LAN IP';

  // IPv6 ULA (fc00::/7) and link-local (fe80::/10)
  if (/^(fc|fd)[0-9a-f]{2}:/i.test(clean) || /^fe[89ab][0-9a-f]:/i.test(clean)) {
    return 'Private LAN IP';
  }

  // Standard IPv4 or IPv6 public candidate
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(clean) || clean.includes(':')) {
    return 'Public IP';
  }

  return 'Loopback / Other';
}

function parseCandidateString(candidateStr: string): Omit<IceCandidateFinding, 'id'> | null {
  // Format: candidate:<foundation> <component> <protocol> <priority> <ip/mdns> <port> typ <type> ...
  const parts = candidateStr.trim().split(/\s+/);
  if (parts.length < 8) return null;

  const protocol = (parts[2] || 'unknown').toUpperCase();
  const address = parts[4];
  const port = parts[5] || '0';
  const typIdx = parts.indexOf('typ');
  const candidateType = typIdx !== -1 && parts[typIdx + 1] ? parts[typIdx + 1] : 'unknown';

  if (!address) return null;

  return {
    address,
    category: classifyIpAddress(address),
    candidateType,
    protocol,
    port,
    rawLine: candidateStr,
  };
}

export function isWebRTCSupported(): boolean {
  return (
    typeof window !== 'undefined' &&
    (typeof window.RTCPeerConnection !== 'undefined' ||
      typeof (window as unknown as { webkitRTCPeerConnection?: unknown }).webkitRTCPeerConnection !==
        'undefined')
  );
}

export async function runLocalWebRTCLeakTest(timeoutMs = 2800): Promise<WebRTCInspectionResult> {
  const startedAt = performance.now();
  const PeerConnectionCtor =
    window.RTCPeerConnection ||
    (window as unknown as { webkitRTCPeerConnection?: typeof RTCPeerConnection })
      .webkitRTCPeerConnection;

  if (!PeerConnectionCtor) {
    return {
      supported: false,
      browserNote:
        'RTCPeerConnection is unavailable or disabled by browser security settings/extensions. This prevents WebRTC IP enumeration.',
      candidates: [],
      exposureLevel: 'Protected / Obfuscated',
      riskScore: 0,
      durationMs: Math.round(performance.now() - startedAt),
      cleanedUp: true,
      testedAt: new Date().toISOString(),
    };
  }

  // Strictly local test: iceServers is empty so NO external STUN/TURN servers are contacted.
  const pc = new PeerConnectionCtor({ iceServers: [] });
  let dc: RTCDataChannel | null = null;
  const discoveredMap = new Map<string, IceCandidateFinding>();
  let cleanedUp = false;

  const cleanup = () => {
    if (cleanedUp) return;
    cleanedUp = true;
    try {
      pc.onicecandidate = null;
      pc.onicegatheringstatechange = null;
      if (dc && dc.readyState !== 'closed') {
        dc.close();
      }
      if (pc.signalingState !== 'closed') {
        pc.close();
      }
    } catch {
      // Ignore already closed errors
    }
  };

  try {
    await new Promise<void>((resolve) => {
      const timer = window.setTimeout(() => {
        resolve();
      }, timeoutMs);

      pc.onicecandidate = (event) => {
        if (!event.candidate) {
          window.clearTimeout(timer);
          resolve();
          return;
        }
        const line = event.candidate.candidate;
        if (line) {
          const parsed = parseCandidateString(line);
          if (parsed) {
            const key = `${parsed.address}:${parsed.protocol}:${parsed.candidateType}`;
            if (!discoveredMap.has(key)) {
              discoveredMap.set(key, {
                ...parsed,
                id: `ice_${discoveredMap.size + 1}`,
              });
            }
          }
        }
      };

      pc.onicegatheringstatechange = () => {
        if (pc.iceGatheringState === 'complete') {
          window.clearTimeout(timer);
          resolve();
        }
      };

      dc = pc.createDataChannel('ciphersift-local-privacy-probe');
      pc.createOffer()
        .then((offer) => pc.setLocalDescription(offer))
        .catch(() => {
          window.clearTimeout(timer);
          resolve();
        });
    });
  } finally {
    cleanup();
  }

  const candidates = Array.from(discoveredMap.values());
  const hasPublic = candidates.some((c) => c.category === 'Public IP');
  const hasPrivate = candidates.some((c) => c.category === 'Private LAN IP');
  const hasMdns = candidates.some((c) => c.category === 'mDNS Obfuscated');

  let exposureLevel: WebRTCInspectionResult['exposureLevel'];
  let riskScore: number;
  let browserNote: string;

  if (hasPublic) {
    exposureLevel = 'Public Candidate Observed';
    riskScore = 76;
    browserNote =
      'A non-private IP candidate was exposed directly by the local WebRTC stack without contacting external STUN servers.';
  } else if (hasPrivate) {
    exposureLevel = 'Local LAN Exposed';
    riskScore = 45;
    browserNote =
      'Your browser exposed a raw private LAN IP address (RFC1918/ULA) to local WebRTC candidate enumeration instead of mDNS obfuscation.';
  } else if (hasMdns) {
    exposureLevel = 'Protected / Obfuscated';
    riskScore = 12;
    browserNote =
      'Your browser replaced local network interfaces with ephemeral mDNS (.local) hostnames, hiding raw LAN IPs from websites.';
  } else {
    exposureLevel = 'No Candidates Gathered';
    riskScore = 5;
    browserNote =
      'No IP candidates were surfaced during local gathering. Browser privacy policies or extensions may be restricting WebRTC ICE enumeration.';
  }

  return {
    supported: true,
    browserNote,
    candidates,
    exposureLevel,
    riskScore,
    durationMs: Math.round(performance.now() - startedAt),
    cleanedUp,
    testedAt: new Date().toISOString(),
  };
}
