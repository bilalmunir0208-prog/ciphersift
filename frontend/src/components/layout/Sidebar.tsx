import React from 'react';
import { NavLink } from 'react-router-dom';
import {
  Activity,
  FileSearch,
  Fingerprint,
  Globe,
  History,
  Image,
  LayoutDashboard,
  Lock,
  MailWarning,
  Radio,
  Server,
  Settings,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import { useAppContext } from '../../hooks/useAppContext';
import { CipherSiftMark } from '../common/CipherSiftMark';

export interface NavItem {
  label: string;
  to: string;
  icon: React.ReactNode;
  section: 'core' | 'modules' | 'system';
}

export const NAV_ITEMS: NavItem[] = [
  { label: 'Overview', to: '/', icon: <LayoutDashboard className="h-4 w-4" />, section: 'core' },
  { label: 'Phishing Detector', to: '/phishing', icon: <ShieldAlert className="h-4 w-4" />, section: 'modules' },
  { label: 'URL Analyzer', to: '/url-analyzer', icon: <Globe className="h-4 w-4" />, section: 'modules' },
  { label: 'Email Analyzer', to: '/email-analyzer', icon: <MailWarning className="h-4 w-4" />, section: 'modules' },
  { label: 'Steganography Lab', to: '/steganography', icon: <Image className="h-4 w-4" />, section: 'modules' },
  { label: 'Deepfake Detector', to: '/deepfake', icon: <FileSearch className="h-4 w-4" />, section: 'modules' },
  { label: 'WebRTC Leak Detector', to: '/webrtc', icon: <Radio className="h-4 w-4" />, section: 'modules' },
  { label: 'Hash Generator', to: '/hash-generator', icon: <Fingerprint className="h-4 w-4" />, section: 'modules' },
  { label: 'Encryption Lab', to: '/encryption', icon: <Lock className="h-4 w-4" />, section: 'modules' },
  { label: 'Scan History', to: '/history', icon: <History className="h-4 w-4" />, section: 'system' },
  { label: 'Settings', to: '/settings', icon: <Settings className="h-4 w-4" />, section: 'system' },
];

export function CipherSiftLogo() {
  return (
    <div className="flex items-center gap-2.5 select-none">
      <CipherSiftMark className="h-9 w-9 shrink-0 drop-shadow-[0_0_10px_rgba(20,184,166,0.35)]" />
      <span className="text-lg font-bold tracking-wide text-white">
        Cipher<span className="text-[#2dd4bf]">Sift</span>
      </span>
    </div>
  );
}

export function Sidebar({
  mobileOpen,
  onCloseMobile,
}: {
  mobileOpen: boolean;
  onCloseMobile: () => void;
}) {
  const { backendStatus, backendHealth } = useAppContext();
  const renderSection = (title: string, section: NavItem['section']) => {
    const items = NAV_ITEMS.filter((i) => i.section === section);
    return (
      <div className="space-y-1">
        <p className="px-3 text-[10px] font-semibold uppercase tracking-widest text-vyra-muted/75 mb-1.5">
          {title}
        </p>
        {items.map((item) => (
          <NavLink
            key={item.to}
            to={item.to}
            end={item.to === '/'}
            onClick={onCloseMobile}
            className={({ isActive }) =>
              `flex items-center gap-3 px-3 py-2 rounded-lg text-sm font-medium transition-all duration-150 ${
                isActive
                  ? 'bg-[#14b8a6]/15 text-[#F4F4F5] border border-[#14b8a6]/35 shadow-sm'
                  : 'text-vyra-muted hover:text-vyra-text hover:bg-vyra-card border border-transparent'
              }`
            }
          >
            {({ isActive }) => (
              <>
                <span className={isActive ? 'text-[#2dd4bf]' : 'text-vyra-muted'}>{item.icon}</span>
                <span className="truncate">{item.label}</span>
                {isActive && (
                  <span className="ml-auto h-1.5 w-1.5 rounded-full bg-[#14b8a6]" />
                )}
              </>
            )}
          </NavLink>
        ))}
      </div>
    );
  };

  const sidebarBody = (
    <div className="flex flex-col h-full bg-vyra-sidebar border-r border-vyra-border w-64">
      <div className="h-16 px-4 flex items-center justify-between border-b border-vyra-border shrink-0">
        <CipherSiftLogo />
        <button
          type="button"
          onClick={onCloseMobile}
          aria-label="Close sidebar"
          className="lg:hidden p-1.5 rounded-lg text-vyra-muted hover:text-vyra-text hover:bg-vyra-card"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-5">
        {renderSection('Command Center', 'core')}
        {renderSection('Security Modules', 'modules')}
        {renderSection('Workspace', 'system')}
      </nav>

      <div className="p-3 border-t border-vyra-border shrink-0">
        <div className="rounded-xl bg-vyra-card border border-vyra-border p-3 space-y-1.5">
          <div className="flex items-center justify-between">
            {backendStatus === 'online' ? (
              <span className="inline-flex items-center gap-1.5 text-[11px] font-medium text-[#22C55E]">
                <Server className="h-3.5 w-3.5" />
                FastAPI + SQLite Live
              </span>
            ) : (
              <span className="inline-flex items-center gap-1.5 text-[11px] font-medium text-[#F59E0B]">
                <ShieldCheck className="h-3.5 w-3.5" />
                Local Fallback Mode
              </span>
            )}
            <Activity
              className={`h-3.5 w-3.5 ${
                backendStatus === 'online' ? 'text-[#22C55E]' : 'text-[#14b8a6]'
              }`}
            />
          </div>
          <p className="text-[11px] text-vyra-muted leading-snug">
            {backendStatus === 'online' && backendHealth
              ? `${backendHealth.active_modules.length} backend modules active · ${backendHealth.database.total_records} SQLite scan(s).`
              : 'Backend offline. CipherSift automatically runs local browser analysis.'}
          </p>
        </div>
      </div>
    </div>
  );

  return (
    <>
      {/* Desktop persistent sidebar */}
      <aside className="hidden lg:block shrink-0 h-screen sticky top-0">{sidebarBody}</aside>

      {/* Mobile / tablet drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-black/70 backdrop-blur-sm"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <div className="relative z-10 h-full">{sidebarBody}</div>
        </div>
      )}
    </>
  );
}
