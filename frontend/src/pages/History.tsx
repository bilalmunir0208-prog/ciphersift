import React, { useEffect, useMemo, useState } from 'react';
import {
  Database,
  Eye,
  Filter,
  History as HistoryIcon,
  RefreshCw,
  RotateCcw,
  Search,
  Trash2,
} from 'lucide-react';
import { AlertBanner } from '../components/common/AlertBanner';
import { ModeBadge, PillBadge, RiskBadge } from '../components/common/Badge';
import { Button } from '../components/common/Button';
import { Card } from '../components/common/Card';
import { EmptyState, Modal } from '../components/common/EmptyState';
import { PageHeader } from '../components/common/PageHeader';
import { useAppContext } from '../hooks/useAppContext';
import { useToast } from '../hooks/useToast';
import { ModuleId, RiskClassification, ScanHistoryEntry } from '../types';
import { formatFullDateTime, formatTimestamp, truncateText } from '../utils/formatters';

const MODULE_OPTIONS: Array<{ value: 'all' | ModuleId; label: string }> = [
  { value: 'all', label: 'All Modules' },
  { value: 'phishing', label: 'Phishing Detector' },
  { value: 'url', label: 'URL Security Analyzer' },
  { value: 'email', label: 'Email Threat Analyzer' },
  { value: 'steganography', label: 'Steganography Lab' },
  { value: 'deepfake', label: 'Deepfake Image Detector' },
  { value: 'webrtc', label: 'WebRTC Leak Detector' },
  { value: 'hash', label: 'SHA-256 Hash Generator' },
  { value: 'encryption', label: 'Encryption Lab' },
];

const RISK_OPTIONS: Array<'all' | RiskClassification> = [
  'all',
  'Safe',
  'Low',
  'Medium',
  'High',
  'Critical',
];

export function History() {
  const {
    user,
    openAuthModal,
    history,
    backendHistory,
    backendStatus,
    historyLoading,
    settings,
    refreshBackendHistory,
    refreshBackendHealth,
    deleteScanRecord,
    clearHistory,
    restoreDemoHistory,
  } = useAppContext();
  const { notify } = useToast();

  const [search, setSearch] = useState('');
  const [moduleFilter, setModuleFilter] = useState<'all' | ModuleId>('all');
  const [riskFilter, setRiskFilter] = useState<'all' | RiskClassification>('all');
  const [selectedEntry, setSelectedEntry] = useState<ScanHistoryEntry | null>(null);
  const [confirmClearOpen, setConfirmClearOpen] = useState(false);
  const [clearing, setClearing] = useState(false);

  // Fetch real SQLite records via GET /api/history whenever History opens or active user changes
  useEffect(() => {
    void refreshBackendHistory();
  }, [refreshBackendHistory, user?.id]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return history.filter((item) => {
      if (moduleFilter !== 'all' && item.moduleId !== moduleFilter) return false;
      if (riskFilter !== 'all' && item.classification !== riskFilter) return false;
      if (
        q &&
        !item.target.toLowerCase().includes(q) &&
        !item.moduleName.toLowerCase().includes(q) &&
        !item.summary.toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [history, search, moduleFilter, riskFilter]);

  const handleRefresh = async () => {
    const online = await refreshBackendHealth();
    await refreshBackendHistory();
    notify(
      online ? 'success' : 'warning',
      online ? 'SQLite history synced' : 'Backend offline',
      online
        ? 'Loaded latest scan records from GET /api/history.'
        : 'Showing local browser records while FastAPI backend is unreachable.'
    );
  };

  const handleDelete = async (entry: ScanHistoryEntry) => {
    await deleteScanRecord(entry.id);
    if (selectedEntry?.id === entry.id) setSelectedEntry(null);
    notify(
      'info',
      'Scan record deleted',
      entry.source === 'backend'
        ? 'Removed entry from SQLite database.'
        : 'Removed entry from local browser history.'
    );
  };

  const handleClearAll = async () => {
    setClearing(true);
    try {
      const res = await clearHistory();
      setConfirmClearOpen(false);
      setSelectedEntry(null);
      notify(
        'success',
        'Scan history cleared',
        res.backendCleared
          ? `Purged ${res.backendDeletedCount} SQLite record(s) via DELETE /api/history and cleared local cache.`
          : 'Cleared local browser history (backend currently offline).'
      );
    } finally {
      setClearing(false);
    }
  };

  const handleRestoreDemo = () => {
    restoreDemoHistory();
    notify('info', 'Demo dataset restored', 'Sample entries are visible for live workspace preview alongside active scans.');
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Scan History"
        description="Unified audit log combining real SQLite scan records from FastAPI (GET/DELETE /api/history) with local browser analyses."
        actions={
          <>
            <Button
              variant="secondary"
              size="sm"
              loading={historyLoading}
              onClick={handleRefresh}
              icon={<RefreshCw className="h-3.5 w-3.5" />}
            >
              Sync SQLite
            </Button>
            <Button
              variant="secondary"
              size="sm"
              onClick={handleRestoreDemo}
              icon={<RotateCcw className="h-3.5 w-3.5" />}
            >
              Restore Demo Data
            </Button>
            <Button
              variant="danger"
              size="sm"
              disabled={history.length === 0}
              onClick={() => setConfirmClearOpen(true)}
              icon={<Trash2 className="h-3.5 w-3.5" />}
            >
              Clear All History
            </Button>
          </>
        }
      />

      <AlertBanner
        variant={backendStatus === 'online' ? 'success' : 'info'}
        title={
          backendStatus === 'online'
            ? user
              ? `Account History: ${user.full_name} (${backendHistory.length} SQLite record${backendHistory.length === 1 ? '' : 's'})`
              : `Guest Session History (${backendHistory.length} SQLite guest record${backendHistory.length === 1 ? '' : 's'})`
            : 'Offline Mode — Showing Local Browser History'
        }
      >
        {backendStatus === 'online' ? (
          user ? (
            <>
              Signed in as <strong className="text-white">{user.email}</strong>. Scan history is
              filtered privately to your account in{' '}
              <code className="font-mono text-white">backend/ciphersift.db</code> (SQLite) and your
              scoped local cache.
            </>
          ) : (
            <>
              Viewing anonymous Guest records from{' '}
              <code className="font-mono text-white">GET /api/history</code>.{' '}
              <button
                type="button"
                onClick={() => openAuthModal('login')}
                className="text-[#2dd4bf] hover:underline font-semibold"
              >
                Sign In or Create Account
              </button>{' '}
              to keep your scan history private and separate from Guest sessions.
            </>
          )
        ) : (
          <>
            FastAPI backend is currently unreachable. CipherSift stores sanitized metadata locally
            in <code className="font-mono text-white">localStorage</code> until the backend is
            started on port 8000.
          </>
        )}
      </AlertBanner>

      {/* Filters Bar */}
      <Card padding="sm">
        <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
          <div className="md:col-span-6 relative">
            <Search className="h-4 w-4 text-vyra-muted absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search targets, filenames, modules, or summaries..."
              className="w-full h-9 pl-9 pr-3 rounded-lg bg-vyra-bg border border-vyra-border text-xs text-vyra-text placeholder:text-vyra-muted focus:outline-none focus:border-[#14b8a6]/60"
            />
          </div>

          <div className="md:col-span-3 flex items-center gap-2">
            <Filter className="h-3.5 w-3.5 text-vyra-muted shrink-0" />
            <select
              value={moduleFilter}
              onChange={(e) => setModuleFilter(e.target.value as 'all' | ModuleId)}
              aria-label="Filter by module"
              className="w-full h-9 px-2.5 rounded-lg bg-vyra-bg border border-vyra-border text-xs text-vyra-text focus:outline-none focus:border-[#14b8a6]/60"
            >
              {MODULE_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>

          <div className="md:col-span-3">
            <select
              value={riskFilter}
              onChange={(e) => setRiskFilter(e.target.value as 'all' | RiskClassification)}
              aria-label="Filter by risk level"
              className="w-full h-9 px-2.5 rounded-lg bg-vyra-bg border border-vyra-border text-xs text-vyra-text focus:outline-none focus:border-[#14b8a6]/60"
            >
              {RISK_OPTIONS.map((level) => (
                <option key={level} value={level}>
                  {level === 'all' ? 'All Risk Levels' : `${level} Risk`}
                </option>
              ))}
            </select>
          </div>
        </div>
      </Card>

      {/* Results Table */}
      <Card padding="none" className="overflow-hidden">
        {filtered.length === 0 ? (
          <div className="p-6">
            <EmptyState
              icon={<HistoryIcon className="h-5 w-5" />}
              title="No matching scan records"
              description={
                history.length === 0
                  ? 'Your scan history is empty. Run any CipherSift tool or restore the demonstration dataset.'
                  : 'Try adjusting your search keywords or module/risk filters.'
              }
              action={
                history.length === 0 ? (
                  <Button variant="secondary" size="sm" onClick={handleRestoreDemo}>
                    Load Demo Records
                  </Button>
                ) : (
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => {
                      setSearch('');
                      setModuleFilter('all');
                      setRiskFilter('all');
                    }}
                  >
                    Reset Filters
                  </Button>
                )
              }
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-vyra-border bg-vyra-sidebar/60 text-[11px] uppercase tracking-wider text-vyra-muted">
                  <th className="px-4 py-3 font-medium">Analysis Type</th>
                  <th className="px-4 py-3 font-medium">Target / Filename</th>
                  <th className="px-4 py-3 font-medium">Date & Time</th>
                  <th className="px-4 py-3 font-medium">Risk Score</th>
                  <th className="px-4 py-3 font-medium">Classification</th>
                  <th className="px-4 py-3 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-vyra-border/60 text-xs">
                {filtered.map((entry) => (
                  <tr key={entry.id} className="hover:bg-[#121c27]/60 transition-colors">
                    <td className={`px-4 ${settings.compactTables ? 'py-2' : 'py-3.5'} whitespace-nowrap`}>
                      <div className="flex items-center gap-2">
                        <span className="font-medium text-vyra-text">{entry.moduleName}</span>
                        {entry.source === 'backend' && (
                          <span className="inline-flex items-center gap-1 text-[10px] font-mono px-1.5 py-0.5 rounded bg-[#22C55E]/15 text-[#22C55E] border border-[#22C55E]/30">
                            <Database className="h-2.5 w-2.5" />
                            SQLITE
                          </span>
                        )}
                        {entry.isDemo && (
                          <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-[#1b2634] text-[#A1A1AA]">
                            DEMO
                          </span>
                        )}
                      </div>
                    </td>
                    <td className={`px-4 ${settings.compactTables ? 'py-2' : 'py-3.5'} text-vyra-muted max-w-xs truncate`}>
                      {truncateText(entry.target, 52)}
                    </td>
                    <td className={`px-4 ${settings.compactTables ? 'py-2' : 'py-3.5'} text-vyra-muted whitespace-nowrap font-mono`}>
                      {formatTimestamp(entry.timestamp)}
                    </td>
                    <td className={`px-4 ${settings.compactTables ? 'py-2' : 'py-3.5'} font-mono font-semibold text-vyra-text`}>
                      {entry.riskScore}/100
                    </td>
                    <td className={`px-4 ${settings.compactTables ? 'py-2' : 'py-3.5'}`}>
                      <RiskBadge level={entry.classification} />
                    </td>
                    <td className={`px-4 ${settings.compactTables ? 'py-2' : 'py-3.5'} text-right whitespace-nowrap`}>
                      <div className="inline-flex items-center gap-1.5">
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => setSelectedEntry(entry)}
                          icon={<Eye className="h-3.5 w-3.5" />}
                        >
                          Report
                        </Button>
                        <button
                          type="button"
                          onClick={() => void handleDelete(entry)}
                          aria-label={`Delete record ${entry.id}`}
                          className="p-1.5 rounded-lg text-vyra-muted hover:text-[#EF4444] hover:bg-[#EF4444]/10 transition-colors"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {/* Detailed Report Modal */}
      <Modal
        open={Boolean(selectedEntry)}
        onClose={() => setSelectedEntry(null)}
        title={selectedEntry?.moduleName ?? 'Scan Report'}
        subtitle={
          selectedEntry
            ? `${formatFullDateTime(selectedEntry.timestamp)} · ID: ${selectedEntry.id}`
            : undefined
        }
        footer={
          selectedEntry && (
            <>
              <Button
                variant="danger"
                size="sm"
                onClick={() => void handleDelete(selectedEntry)}
              >
                Delete Record
              </Button>
              <Button variant="secondary" size="sm" onClick={() => setSelectedEntry(null)}>
                Close
              </Button>
            </>
          )
        }
      >
        {selectedEntry && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <RiskBadge level={selectedEntry.classification} />
              <ModeBadge mode={selectedEntry.modeTag} />
              {selectedEntry.source === 'backend' && (
                <PillBadge variant="success">SQLite Persisted</PillBadge>
              )}
              {selectedEntry.isDemo && <PillBadge variant="warning">Demonstration Entry</PillBadge>}
            </div>

            <div className="rounded-xl bg-vyra-bg border border-vyra-border p-3.5 space-y-2 text-xs">
              <div>
                <span className="text-vyra-muted block text-[11px]">Target / Artifact</span>
                <span className="font-mono text-vyra-text break-all">{selectedEntry.target}</span>
              </div>
              <div className="grid grid-cols-2 gap-3 pt-2 border-t border-vyra-border/70">
                <div>
                  <span className="text-vyra-muted block text-[11px]">Risk Score</span>
                  <span className="font-mono font-semibold text-base text-vyra-text">
                    {selectedEntry.riskScore} / 100
                  </span>
                </div>
                <div>
                  <span className="text-vyra-muted block text-[11px]">Status</span>
                  <span className="font-medium text-vyra-text">{selectedEntry.status}</span>
                </div>
              </div>
            </div>

            <div>
              <h4 className="text-xs font-semibold text-vyra-text mb-1.5">Executive Summary</h4>
              <p className="text-xs text-vyra-muted leading-relaxed">{selectedEntry.summary}</p>
            </div>

            <div>
              <h4 className="text-xs font-semibold text-vyra-text mb-2">Recorded Findings</h4>
              <ul className="space-y-1.5">
                {selectedEntry.findings.map((finding, i) => (
                  <li
                    key={i}
                    className="text-xs text-vyra-text bg-vyra-bg/70 border border-vyra-border rounded-lg px-3 py-2"
                  >
                    {finding}
                  </li>
                ))}
              </ul>
            </div>
          </div>
        )}
      </Modal>

      {/* Confirm Clear Modal */}
      <Modal
        open={confirmClearOpen}
        onClose={() => setConfirmClearOpen(false)}
        title="Clear All Scan History?"
        subtitle="This permanently clears SQLite records via DELETE /api/history and purges local browser history."
        footer={
          <>
            <Button variant="secondary" size="sm" onClick={() => setConfirmClearOpen(false)}>
              Cancel
            </Button>
            <Button variant="danger" size="sm" loading={clearing} onClick={() => void handleClearAll()}>
              Yes, Clear History
            </Button>
          </>
        }
      >
        <p className="text-xs text-vyra-muted leading-relaxed">
          All {history.length} currently listed entries ({backendHistory.length} in SQLite) will be
          deleted. You can restore the demonstration dataset at any time from History or Settings.
        </p>
      </Modal>
    </div>
  );
}
