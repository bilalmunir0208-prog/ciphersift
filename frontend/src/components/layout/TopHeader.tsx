import React, { useMemo, useRef, useState, useEffect } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import {
  Bell,
  ChevronRight,
  LogIn,
  LogOut,
  Menu,
  Moon,
  Search,
  Shield,
  User,
  X,
} from 'lucide-react';
import { TOOLS_META } from '../../data/demoData';
import { useAppContext } from '../../hooks/useAppContext';
import { useToast } from '../../hooks/useToast';
import { ThemePreset } from '../../types';
import { formatTimestamp, truncateText } from '../../utils/formatters';

const ROUTE_TITLES: Record<string, { title: string; parent: string }> = {
  '/': { title: 'Dashboard Overview', parent: 'Command Center' },
  '/phishing': { title: 'Phishing Detector', parent: 'Security Modules' },
  '/url-analyzer': { title: 'URL Security Analyzer', parent: 'Security Modules' },
  '/email-analyzer': { title: 'Email Threat Analyzer', parent: 'Security Modules' },
  '/steganography': { title: 'Steganography Lab', parent: 'Security Modules' },
  '/deepfake': { title: 'Deepfake Image Detector', parent: 'Security Modules' },
  '/webrtc': { title: 'WebRTC Leak Detector', parent: 'Security Modules' },
  '/hash-generator': { title: 'SHA-256 Hash Generator', parent: 'Security Modules' },
  '/encryption': { title: 'Encryption & Decryption Lab', parent: 'Security Modules' },
  '/history': { title: 'Scan History', parent: 'Workspace' },
  '/settings': { title: 'Settings & Diagnostics', parent: 'Workspace' },
};

const THEME_LABELS: Record<ThemePreset, string> = {
  'cyber-dark': 'Parrot Obsidian',
  'obsidian-contrast': 'Deep Obsidian',
  'crimson-slate': 'Midnight Slate',
};

export function TopHeader({ onOpenMobile }: { onOpenMobile: () => void }) {
  const location = useLocation();
  const navigate = useNavigate();
  const {
    user,
    openAuthModal,
    logout,
    history,
    backendStatus,
    backendHealth,
    refreshBackendHealth,
    settings,
    updateSettings,
    notifications,
    unreadNotificationCount,
    markAllNotificationsRead,
    clearNotifications,
  } = useAppContext();
  const { notify } = useToast();

  const [query, setQuery] = useState('');
  const [searchFocused, setSearchFocused] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);

  const searchRef = useRef<HTMLDivElement>(null);
  const notifRef = useRef<HTMLDivElement>(null);
  const profileRef = useRef<HTMLDivElement>(null);

  const meta = ROUTE_TITLES[location.pathname] ?? { title: 'CipherSift', parent: 'Platform' };

  useEffect(() => {
    const handleClickOutside = (e: MouseEvent) => {
      if (searchRef.current && !searchRef.current.contains(e.target as Node)) {
        setSearchFocused(false);
      }
      if (notifRef.current && !notifRef.current.contains(e.target as Node)) {
        setNotifOpen(false);
      }
      if (profileRef.current && !profileRef.current.contains(e.target as Node)) {
        setProfileOpen(false);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, []);

  const searchResults = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return { tools: TOOLS_META.slice(0, 4), scans: [] as typeof history };
    const matchedTools = TOOLS_META.filter(
      (t) =>
        t.name.toLowerCase().includes(q) ||
        t.description.toLowerCase().includes(q) ||
        t.modeTag.toLowerCase().includes(q)
    );
    const matchedScans = history
      .filter(
        (h) =>
          h.target.toLowerCase().includes(q) ||
          h.moduleName.toLowerCase().includes(q) ||
          h.summary.toLowerCase().includes(q)
      )
      .slice(0, 4);
    return { tools: matchedTools, scans: matchedScans };
  }, [query, history]);

  const cycleTheme = () => {
    const order: ThemePreset[] = ['cyber-dark', 'obsidian-contrast', 'crimson-slate'];
    const idx = order.indexOf(settings.theme);
    const next = order[(idx + 1) % order.length];
    updateSettings({ theme: next });
  };

  return (
    <header className="sticky top-0 z-30 h-16 bg-vyra-bg/90 backdrop-blur-md border-b border-vyra-border px-4 sm:px-6 flex items-center justify-between gap-4">
      {/* Left: Mobile toggle + Title & Breadcrumb */}
      <div className="flex items-center gap-3 min-w-0">
        <button
          type="button"
          onClick={onOpenMobile}
          aria-label="Open navigation menu"
          className="lg:hidden p-2 rounded-lg bg-vyra-card border border-vyra-border text-vyra-muted hover:text-vyra-text"
        >
          <Menu className="h-4 w-4" />
        </button>

        <div className="min-w-0">
          <div className="hidden sm:flex items-center gap-1.5 text-[11px] text-vyra-muted">
            <Link to="/" className="hover:text-vyra-text transition-colors">
              CipherSift
            </Link>
            <ChevronRight className="h-3 w-3" />
            <span>{meta.parent}</span>
            <ChevronRight className="h-3 w-3" />
            <span className="text-[#2dd4bf] font-medium truncate">{meta.title}</span>
          </div>
          <h2 className="text-sm sm:text-base font-semibold text-vyra-text truncate">
            {meta.title}
          </h2>
        </div>
      </div>

      {/* Right: Global Search + Actions */}
      <div className="flex items-center gap-2 sm:gap-3">
        {/* Global Search */}
        <div ref={searchRef} className="relative hidden md:block w-64 xl:w-80">
          <div className="relative flex items-center">
            <Search className="h-3.5 w-3.5 text-vyra-muted absolute left-3 pointer-events-none" />
            <input
              type="text"
              value={query}
              onFocus={() => setSearchFocused(true)}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search tools, scans, modules..."
              aria-label="Global search"
              className="w-full h-9 pl-9 pr-8 rounded-lg bg-vyra-card border border-vyra-border text-xs text-vyra-text placeholder:text-vyra-muted focus:outline-none focus:border-[#14b8a6]/60 transition-colors"
            />
            {query && (
              <button
                type="button"
                onClick={() => setQuery('')}
                aria-label="Clear search"
                className="absolute right-2.5 text-vyra-muted hover:text-vyra-text"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            )}
          </div>

          {searchFocused && (
            <div className="absolute right-0 mt-2 w-96 rounded-xl bg-[#0d141c] border border-[#1b2634] shadow-2xl overflow-hidden z-50">
              <div className="p-2.5 border-b border-[#1b2634] flex items-center justify-between text-[11px] text-[#A1A1AA]">
                <span>Quick Jump & Local Scan Search</span>
                <span className="font-mono text-[10px]">LOCAL ONLY</span>
              </div>
              <div className="max-h-80 overflow-y-auto p-2 space-y-2">
                {searchResults.tools.length > 0 && (
                  <div>
                    <p className="px-2 py-1 text-[10px] font-semibold uppercase tracking-wider text-[#A1A1AA]">
                      Security Modules
                    </p>
                    {searchResults.tools.map((tool) => (
                      <button
                        key={tool.id}
                        type="button"
                        onClick={() => {
                          navigate(tool.route);
                          setSearchFocused(false);
                          setQuery('');
                        }}
                        className="w-full text-left px-2.5 py-2 rounded-lg hover:bg-[#14202d] transition-colors flex items-center justify-between gap-2"
                      >
                        <div className="min-w-0">
                          <p className="text-xs font-medium text-[#F4F4F5]">{tool.name}</p>
                          <p className="text-[11px] text-[#A1A1AA] truncate">{tool.description}</p>
                        </div>
                        <span className="text-[10px] font-mono text-[#2dd4bf] shrink-0">
                          {tool.modeTag}
                        </span>
                      </button>
                    ))}
                  </div>
                )}

                {searchResults.scans.length > 0 && (
                  <div>
                    <p className="px-2 py-1 text-[10px] font-semibold uppercase tracking-wider text-[#A1A1AA]">
                      Scan History Matches
                    </p>
                    {searchResults.scans.map((scan) => (
                      <button
                        key={scan.id}
                        type="button"
                        onClick={() => {
                          navigate('/history');
                          setSearchFocused(false);
                          setQuery('');
                        }}
                        className="w-full text-left px-2.5 py-2 rounded-lg hover:bg-[#14202d] transition-colors flex items-center justify-between gap-2"
                      >
                        <div className="min-w-0">
                          <p className="text-xs font-medium text-[#F4F4F5] truncate">
                            {truncateText(scan.target, 42)}
                          </p>
                          <p className="text-[11px] text-[#A1A1AA]">
                            {scan.moduleName} · Score {scan.riskScore}/100
                          </p>
                        </div>
                        <span className="text-[10px] text-[#A1A1AA] shrink-0">
                          {scan.classification}
                        </span>
                      </button>
                    ))}
                  </div>
                )}

                {searchResults.tools.length === 0 && searchResults.scans.length === 0 && (
                  <p className="text-xs text-[#A1A1AA] text-center py-6">
                    No matching modules or local scan entries for "{query}".
                  </p>
                )}
              </div>
            </div>
          )}
        </div>

        {/* Live Backend Status Indicator (GET /api/health) */}
        <button
          type="button"
          onClick={() => void refreshBackendHealth()}
          title={
            backendStatus === 'online' && backendHealth
              ? `FastAPI v${backendHealth.version} · ${backendHealth.active_modules.length} modules · SQLite (${backendHealth.database.total_records} records). Click to re-check.`
              : backendStatus === 'offline'
                ? 'FastAPI backend (http://localhost:8000) is offline — running in local fallback mode. Click to retry.'
                : 'Checking FastAPI backend health...'
          }
          className={`inline-flex items-center gap-2 h-9 px-2.5 sm:px-3 rounded-lg border text-xs font-medium transition-colors ${
            backendStatus === 'online'
              ? 'bg-[#22C55E]/10 border-[#22C55E]/30 text-[#22C55E] hover:bg-[#22C55E]/15'
              : backendStatus === 'offline'
                ? 'bg-[#F59E0B]/10 border-[#F59E0B]/30 text-[#F59E0B] hover:bg-[#F59E0B]/15'
                : 'bg-vyra-card border-vyra-border text-vyra-muted'
          }`}
        >
          <span className="relative flex h-2 w-2">
            {backendStatus === 'online' && (
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-[#22C55E] opacity-75" />
            )}
            <span
              className={`relative inline-flex rounded-full h-2 w-2 ${
                backendStatus === 'online'
                  ? 'bg-[#22C55E]'
                  : backendStatus === 'offline'
                    ? 'bg-[#F59E0B]'
                    : 'bg-vyra-muted'
              }`}
            />
          </span>
          <span className="hidden sm:inline whitespace-nowrap">
            {backendStatus === 'online'
              ? 'API Online'
              : backendStatus === 'offline'
                ? 'Local Mode'
                : 'Checking API...'}
          </span>
        </button>

        {/* Theme Indicator */}
        <button
          type="button"
          onClick={cycleTheme}
          title="Switch dark visual preset"
          className="hidden sm:inline-flex items-center gap-1.5 h-9 px-3 rounded-lg bg-vyra-card border border-vyra-border text-xs text-vyra-muted hover:text-vyra-text hover:border-[#14b8a6]/40 transition-colors"
        >
          <Moon className="h-3.5 w-3.5 text-[#2dd4bf]" />
          <span className="hidden xl:inline">{THEME_LABELS[settings.theme]}</span>
        </button>

        {/* Notifications */}
        <div ref={notifRef} className="relative">
          <button
            type="button"
            onClick={() => {
              setNotifOpen((prev) => !prev);
              setProfileOpen(false);
            }}
            aria-label="Open notifications"
            className="relative h-9 w-9 rounded-lg bg-vyra-card border border-vyra-border flex items-center justify-center text-vyra-muted hover:text-vyra-text hover:border-[#14b8a6]/40 transition-colors"
          >
            <Bell className="h-4 w-4" />
            {unreadNotificationCount > 0 && (
              <span className="absolute -top-1 -right-1 h-4 min-w-[16px] px-1 rounded-full bg-[#14b8a6] text-[10px] font-bold text-[#06090e] flex items-center justify-center">
                {unreadNotificationCount}
              </span>
            )}
          </button>

          {notifOpen && (
            <div className="absolute right-0 mt-2 w-80 sm:w-96 rounded-xl bg-[#0d141c] border border-[#1b2634] shadow-2xl overflow-hidden z-50">
              <div className="px-4 py-3 border-b border-[#1b2634] flex items-center justify-between">
                <span className="text-xs font-semibold text-[#F4F4F5]">Platform Alerts</span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={markAllNotificationsRead}
                    className="text-[11px] text-[#2dd4bf] hover:underline"
                  >
                    Mark read
                  </button>
                  <button
                    type="button"
                    onClick={clearNotifications}
                    className="text-[11px] text-[#A1A1AA] hover:text-[#F4F4F5]"
                  >
                    Clear
                  </button>
                </div>
              </div>
              <div className="max-h-80 overflow-y-auto divide-y divide-[#1b2634]/70">
                {notifications.length === 0 ? (
                  <p className="text-xs text-[#A1A1AA] text-center py-8">No active alerts.</p>
                ) : (
                  notifications.map((n) => (
                    <button
                      key={n.id}
                      type="button"
                      onClick={() => {
                        if (n.route) navigate(n.route);
                        setNotifOpen(false);
                      }}
                      className={`w-full text-left px-4 py-3 hover:bg-[#121c27] transition-colors ${
                        !n.read ? 'bg-[#14b8a6]/[0.04]' : ''
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-medium text-[#F4F4F5] flex items-center gap-1.5">
                          {!n.read && <span className="h-1.5 w-1.5 rounded-full bg-[#14b8a6]" />}
                          {n.title}
                        </span>
                        <span className="text-[10px] text-[#A1A1AA] shrink-0">
                          {formatTimestamp(n.timestamp)}
                        </span>
                      </div>
                      <p className="text-[11px] text-[#A1A1AA] mt-1 leading-relaxed">{n.message}</p>
                    </button>
                  ))
                )}
              </div>
            </div>
          )}
        </div>

        {/* User Auth Controls (Guest: Sign In / Sign Up | Authenticated: Name + Logout) */}
        {!user ? (
          <button
            type="button"
            onClick={() => openAuthModal('login')}
            className="inline-flex items-center gap-2 h-9 px-3 sm:px-3.5 rounded-lg bg-[#14b8a6] hover:bg-[#0d9488] text-[#06090e] text-xs font-semibold border border-[#2dd4bf]/40 shadow-sm hover:shadow-vyra-glow transition-all whitespace-nowrap"
          >
            <LogIn className="h-3.5 w-3.5" />
            <span>Sign In / Sign Up</span>
          </button>
        ) : (
          <div className="flex items-center gap-2">
            <div ref={profileRef} className="relative">
              <button
                type="button"
                onClick={() => {
                  setProfileOpen((prev) => !prev);
                  setNotifOpen(false);
                }}
                className="flex items-center gap-2 h-9 pl-2 pr-3 rounded-lg bg-vyra-card border border-[#14b8a6]/35 hover:border-[#2dd4bf]/60 transition-colors"
              >
                <div className="h-6 w-6 rounded-md bg-[#14b8a6]/20 border border-[#14b8a6]/45 flex items-center justify-center text-[#2dd4bf] text-[11px] font-bold">
                  {user.full_name.slice(0, 1).toUpperCase() || <User className="h-3.5 w-3.5" />}
                </div>
                <div className="hidden sm:block text-left leading-tight max-w-[140px]">
                  <p className="text-xs font-semibold text-white truncate">{user.full_name}</p>
                  <p className="text-[10px] text-[#2dd4bf] truncate">Signed In</p>
                </div>
              </button>

              {profileOpen && (
                <div className="absolute right-0 mt-2 w-72 rounded-xl bg-[#0d141c] border border-[#1b2634] shadow-2xl p-4 z-50 space-y-3">
                  <div className="flex items-center gap-3 pb-3 border-b border-[#1b2634]">
                    <div className="h-10 w-10 rounded-xl bg-[#14b8a6]/15 border border-[#14b8a6]/35 flex items-center justify-center text-[#2dd4bf] shrink-0">
                      <Shield className="h-5 w-5" />
                    </div>
                    <div className="min-w-0">
                      <p className="text-sm font-semibold text-white truncate">{user.full_name}</p>
                      <p className="text-xs text-vyra-muted truncate">{user.email}</p>
                    </div>
                  </div>
                  <div className="flex gap-2">
                    <button
                      type="button"
                      onClick={() => {
                        navigate('/history');
                        setProfileOpen(false);
                      }}
                      className="flex-1 py-1.5 px-3 rounded-lg bg-[#14b8a6]/15 hover:bg-[#14b8a6]/25 text-xs font-medium text-[#2dd4bf] transition-colors"
                    >
                      My History
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        navigate('/settings');
                        setProfileOpen(false);
                      }}
                      className="flex-1 py-1.5 px-3 rounded-lg bg-[#14202d] hover:bg-[#1b2b3d] text-xs font-medium text-white transition-colors"
                    >
                      Settings
                    </button>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      setProfileOpen(false);
                      void logout().then(() => {
                        notify('info', 'Signed out', 'Switched back to Guest mode.');
                      });
                    }}
                    className="w-full py-1.5 px-3 rounded-lg bg-[#EF4444]/15 hover:bg-[#EF4444]/25 border border-[#EF4444]/30 text-xs font-medium text-[#EF4444] inline-flex items-center justify-center gap-1.5 transition-colors"
                  >
                    <LogOut className="h-3.5 w-3.5" />
                    Logout
                  </button>
                </div>
              )}
            </div>

            <button
              type="button"
              onClick={() => {
                setProfileOpen(false);
                void logout().then(() => {
                  notify('info', 'Signed out', 'Switched back to Guest mode.');
                });
              }}
              title="Sign out"
              className="inline-flex items-center gap-1.5 h-9 px-2.5 sm:px-3 rounded-lg bg-vyra-card border border-vyra-border hover:border-[#EF4444]/45 hover:bg-[#EF4444]/10 text-xs font-medium text-vyra-muted hover:text-[#EF4444] transition-colors"
            >
              <LogOut className="h-3.5 w-3.5" />
              <span className="hidden md:inline">Logout</span>
            </button>
          </div>
        )}
      </div>
    </header>
  );
}
