export type RiskClassification = 'Safe' | 'Low' | 'Medium' | 'High' | 'Critical';

export type CheckStatus = 'PASS' | 'WARNING' | 'FAIL';

export type ModuleId =
  | 'phishing'
  | 'url'
  | 'email'
  | 'steganography'
  | 'deepfake'
  | 'webrtc'
  | 'hash'
  | 'encryption';

export type AnalysisModeTag =
  | 'Heuristic Engine'
  | 'Browser API'
  | 'Canvas LSB'
  | 'Experimental Forensics'
  | 'WebRTC Local Probe'
  | 'Real Web Crypto'
  | 'FastAPI Backend';

export interface TriggeredRule {
  id: string;
  category: string;
  title: string;
  description: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  weight: number;
  evidence?: string;
}

export interface SecurityCheckItem {
  id: string;
  name: string;
  status: CheckStatus;
  detail: string;
  impact: number;
}

export interface ScanHistoryEntry {
  id: string;
  moduleId: ModuleId;
  moduleName: string;
  timestamp: string;
  target: string;
  riskScore: number;
  classification: RiskClassification;
  status: 'Safe' | 'Suspicious' | 'Threat' | 'Completed';
  summary: string;
  findings: string[];
  modeTag: AnalysisModeTag;
  isDemo?: boolean;
  source?: 'backend' | 'local';
  backendId?: number;
}

export type ThemePreset = 'cyber-dark' | 'obsidian-contrast' | 'crimson-slate';

export interface AppSettings {
  theme: ThemePreset;
  saveHistoryAutomatically: boolean;
  showDemoSeedData: boolean;
  compactTables: boolean;
  customShorteners: string[];
}

export interface NotificationItem {
  id: string;
  title: string;
  message: string;
  timestamp: string;
  severity: 'info' | 'success' | 'warning' | 'critical';
  read: boolean;
  route?: string;
}

export interface BrowserCapability {
  id: string;
  name: string;
  supported: boolean;
  detail: string;
  usedBy: string;
}

export interface AuthUser {
  id: number;
  full_name: string;
  email: string;
  created_at: string;
}

export interface ToolMeta {
  id: ModuleId;
  name: string;
  shortName: string;
  route: string;
  description: string;
  modeTag: AnalysisModeTag;
  honestScope: string;
}
