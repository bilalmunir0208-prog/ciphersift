import {
  AnalysisModeTag,
  AuthUser,
  CheckStatus,
  ModuleId,
  RiskClassification,
  ScanHistoryEntry,
} from '../types';
import { riskToStatus } from '../utils/formatters';

export const API_BASE_URL =
  (import.meta.env.VITE_API_BASE_URL as string | undefined)?.replace(/\/+$/, '') ||
  'http://localhost:8000';

const AUTH_TOKEN_STORAGE_KEY = 'ciphersift_auth_token_v1';

export function getStoredAuthToken(): string | null {
  try {
    return window.localStorage.getItem(AUTH_TOKEN_STORAGE_KEY);
  } catch {
    return null;
  }
}

export function setStoredAuthToken(token: string | null): void {
  try {
    if (token) {
      window.localStorage.setItem(AUTH_TOKEN_STORAGE_KEY, token);
    } else {
      window.localStorage.removeItem(AUTH_TOKEN_STORAGE_KEY);
    }
  } catch {
    // Ignore storage errors in restricted browser contexts
  }
}

export interface AuthResponse {
  token: string;
  user: AuthUser;
}

export class ApiValidationError extends Error {
  statusCode: number;

  constructor(message: string, statusCode: number) {
    super(message);
    this.name = 'ApiValidationError';
    this.statusCode = statusCode;
  }
}

export interface BackendIndicator {
  id: string;
  name: string;
  status: CheckStatus;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  weight: number;
  detail: string;
}

export interface BackendHealthModule {
  id: string;
  name: string;
  endpoint: string;
  method: string;
  status: string;
}

export interface BackendHealthResponse {
  status: string;
  app: string;
  version: string;
  timestamp: string;
  database: {
    engine: string;
    path: string;
    connected: boolean;
    total_records: number;
  };
  active_modules: BackendHealthModule[];
}

export interface BackendUrlResponse {
  id: number;
  tool_name: string;
  created_at: string;
  url: string;
  normalized_url: string;
  parsed: {
    protocol: string;
    hostname: string;
    registered_domain: string;
    subdomains: string[];
    subdomain_depth: number;
    tld: string;
    port: number | null;
    pathname: string;
    query: string;
  };
  risk_score: number;
  verdict: RiskClassification;
  indicators: BackendIndicator[];
  recommendations: string[];
}

export interface BackendPhishingResponse {
  id: number;
  tool_name: string;
  created_at: string;
  risk_score: number;
  verdict: RiskClassification;
  summary: string;
  extracted_urls: Array<{
    url: string;
    registered_domain: string;
    risk_score: number;
    verdict: RiskClassification;
  }>;
  indicators: BackendIndicator[];
  recommendations: string[];
}

export interface BackendEmailResponse {
  id: number;
  tool_name: string;
  created_at: string;
  sender_domain: string | null;
  reply_to_domain: string | null;
  domain_mismatch: boolean;
  auth_markers: Record<string, { status: string; evidence: string }>;
  flagged_urls: Array<{
    url: string;
    risk_score: number;
    verdict: RiskClassification;
  }>;
  risk_score: number;
  verdict: RiskClassification;
  indicators: BackendIndicator[];
  recommendations: string[];
}

export interface BackendDeepfakeResponse {
  id: number;
  tool_name: string;
  created_at: string;
  filename: string;
  format: string;
  dimensions: { width: number; height: number };
  file_size_bytes: number;
  risk_score: number;
  verdict: RiskClassification;
  metrics: {
    exif_tags_count: number;
    camera_exif_fields: string[];
    ai_metadata_matches: string[];
    editor_metadata_matches: string[];
    ela_mean: number;
    ela_std: number;
    ela_p95: number;
    ela_max: number;
    ela_block_cv: number;
    noise_variance: number;
    noise_std: number;
    noise_block_cv: number;
  };
  indicators: BackendIndicator[];
  recommendations: string[];
  disclaimer: string;
}

export interface BackendHistoryRecord {
  id: number;
  user_id?: number | null;
  tool_name: string;
  target_summary: string;
  risk_score: number;
  verdict: RiskClassification;
  details_json: string;
  details: Record<string, unknown>;
  created_at: string;
}

export interface BackendHistoryResponse {
  count: number;
  scope?: 'user' | 'guest';
  items: BackendHistoryRecord[];
}

async function requestJson<T>(
  path: string,
  init: RequestInit = {},
  timeoutMs = 10000
): Promise<T> {
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), timeoutMs);

  const headers = new Headers(init.headers);
  const token = getStoredAuthToken();
  if (token && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${token}`);
  }

  try {
    const response = await fetch(`${API_BASE_URL}${path}`, {
      ...init,
      headers,
      signal: controller.signal,
    });

    if (!response.ok) {
      let detail = `Request failed with status ${response.status}`;
      try {
        const errBody = (await response.json()) as { detail?: string };
        if (typeof errBody.detail === 'string') {
          detail = errBody.detail;
        }
      } catch {
        // Ignore JSON parse failures on error responses
      }

      if (response.status >= 400 && response.status < 500) {
        throw new ApiValidationError(detail, response.status);
      }
      throw new Error(detail);
    }

    return (await response.json()) as T;
  } finally {
    window.clearTimeout(timer);
  }
}

export async function fetchBackendHealth(): Promise<BackendHealthResponse> {
  return requestJson<BackendHealthResponse>('/api/health', { method: 'GET' }, 3500);
}

export async function registerUser(payload: {
  full_name: string;
  email: string;
  password: string;
}): Promise<AuthResponse> {
  return requestJson<AuthResponse>(
    '/api/auth/register',
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    },
    10000
  );
}

export async function loginUser(payload: {
  email: string;
  password: string;
}): Promise<AuthResponse> {
  return requestJson<AuthResponse>(
    '/api/auth/login',
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    },
    10000
  );
}

export async function logoutUser(): Promise<{ status: string }> {
  return requestJson<{ status: string }>('/api/auth/logout', { method: 'POST' }, 5000);
}

export async function fetchCurrentUser(): Promise<{ user: AuthUser }> {
  return requestJson<{ user: AuthUser }>('/api/auth/me', { method: 'GET' }, 5000);
}

export async function analyzeUrlViaApi(
  url: string,
  customShorteners?: string[]
): Promise<BackendUrlResponse> {
  return requestJson<BackendUrlResponse>(
    '/api/analyze/url',
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        url,
        custom_shorteners: customShorteners,
      }),
    },
    10000
  );
}

export async function analyzePhishingViaApi(
  text: string,
  url?: string
): Promise<BackendPhishingResponse> {
  return requestJson<BackendPhishingResponse>(
    '/api/analyze/phishing',
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        text,
        url: url || null,
      }),
    },
    10000
  );
}

export async function analyzeEmailViaApi(payload: {
  sender?: string;
  reply_to?: string;
  subject?: string;
  headers?: string;
  body?: string;
  attachments?: string[];
}): Promise<BackendEmailResponse> {
  return requestJson<BackendEmailResponse>(
    '/api/analyze/email',
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    },
    10000
  );
}

export async function analyzeDeepfakeViaApi(file: File): Promise<BackendDeepfakeResponse> {
  const formData = new FormData();
  formData.append('file', file);

  return requestJson<BackendDeepfakeResponse>(
    '/api/analyze/deepfake',
    {
      method: 'POST',
      body: formData,
    },
    20000
  );
}

export async function fetchBackendHistory(limit = 100): Promise<BackendHistoryResponse> {
  return requestJson<BackendHistoryResponse>(`/api/history?limit=${limit}`, { method: 'GET' }, 5000);
}

export async function clearBackendHistory(): Promise<{ status: string; deleted_count: number }> {
  return requestJson<{ status: string; deleted_count: number }>(
    '/api/history',
    { method: 'DELETE' },
    5000
  );
}

export async function deleteBackendHistoryRecord(
  recordId: number
): Promise<{ status: string; id: number }> {
  return requestJson<{ status: string; id: number }>(
    `/api/history/${recordId}`,
    { method: 'DELETE' },
    5000
  );
}

const TOOL_MAP: Record<
  string,
  { moduleId: ModuleId; moduleName: string; modeTag: AnalysisModeTag }
> = {
  url_analyzer: {
    moduleId: 'url',
    moduleName: 'URL Security Analyzer',
    modeTag: 'FastAPI Backend',
  },
  phishing_detector: {
    moduleId: 'phishing',
    moduleName: 'Phishing Detector',
    modeTag: 'FastAPI Backend',
  },
  email_analyzer: {
    moduleId: 'email',
    moduleName: 'Email Threat Analyzer',
    modeTag: 'FastAPI Backend',
  },
  deepfake_detector: {
    moduleId: 'deepfake',
    moduleName: 'Deepfake Image Detector',
    modeTag: 'FastAPI Backend',
  },
};

function normalizeVerdict(raw: string): RiskClassification {
  if (raw === 'Safe' || raw === 'Low' || raw === 'Medium' || raw === 'High' || raw === 'Critical') {
    return raw;
  }
  return 'Medium';
}

export function mapBackendHistoryRecord(record: BackendHistoryRecord): ScanHistoryEntry {
  const mapped = TOOL_MAP[record.tool_name] ?? {
    moduleId: 'url' as ModuleId,
    moduleName: record.tool_name,
    modeTag: 'FastAPI Backend' as AnalysisModeTag,
  };

  const classification = normalizeVerdict(record.verdict);
  const details = record.details ?? {};
  const rawIndicators = Array.isArray(details.indicators)
    ? (details.indicators as Array<{ name?: string; status?: string; detail?: string }>)
    : [];

  const findings =
    rawIndicators.length > 0
      ? rawIndicators.map((ind) => `${ind.status ?? 'INFO'}: ${ind.name ?? 'Check'} — ${ind.detail ?? ''}`.trim())
      : [`Persisted in SQLite (verdict: ${classification}, risk score: ${record.risk_score}/100).`];

  const summary =
    typeof details.summary === 'string' && details.summary.trim().length > 0
      ? details.summary
      : `${mapped.moduleName} completed on FastAPI backend (${classification}, ${record.risk_score}/100).`;

  return {
    id: `db_${record.id}`,
    backendId: record.id,
    source: 'backend',
    moduleId: mapped.moduleId,
    moduleName: mapped.moduleName,
    timestamp: record.created_at,
    target: record.target_summary,
    riskScore: record.risk_score,
    classification,
    status: riskToStatus(classification),
    summary,
    findings,
    modeTag: mapped.modeTag,
    isDemo: false,
  };
}
