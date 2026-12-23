import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import {
  DEFAULT_URL_SHORTENERS,
  DEMO_SCAN_HISTORY,
  INITIAL_NOTIFICATIONS,
} from '../data/demoData';
import {
  ApiValidationError,
  BackendHealthResponse,
  clearBackendHistory,
  deleteBackendHistoryRecord,
  fetchBackendHealth,
  fetchBackendHistory,
  fetchCurrentUser,
  getStoredAuthToken,
  loginUser,
  logoutUser,
  mapBackendHistoryRecord,
  registerUser,
  setStoredAuthToken,
} from '../services/api';
import { AppSettings, AuthUser, NotificationItem, ScanHistoryEntry } from '../types';
import { generateId } from '../utils/formatters';

const HISTORY_STORAGE_PREFIX = 'ciphersift_scan_history_v1';
const SETTINGS_STORAGE_KEY = 'ciphersift_settings_v1';

export type BackendStatus = 'checking' | 'online' | 'offline';
export type AuthModalMode = 'login' | 'register';

const DEFAULT_SETTINGS: AppSettings = {
  theme: 'cyber-dark',
  saveHistoryAutomatically: true,
  showDemoSeedData: true,
  compactTables: false,
  customShorteners: DEFAULT_URL_SHORTENERS,
};

interface ClearHistoryResult {
  backendCleared: boolean;
  backendDeletedCount: number;
}

interface AppContextValue {
  user: AuthUser | null;
  authLoading: boolean;
  authModalOpen: boolean;
  authModalMode: AuthModalMode;
  openAuthModal: (mode?: AuthModalMode) => void;
  closeAuthModal: () => void;
  login: (email: string, password: string) => Promise<AuthUser>;
  register: (fullName: string, email: string, password: string) => Promise<AuthUser>;
  logout: () => Promise<void>;
  history: ScanHistoryEntry[];
  allRawHistory: ScanHistoryEntry[];
  backendHistory: ScanHistoryEntry[];
  backendStatus: BackendStatus;
  backendHealth: BackendHealthResponse | null;
  historyLoading: boolean;
  settings: AppSettings;
  notifications: NotificationItem[];
  unreadNotificationCount: number;
  refreshBackendHealth: () => Promise<boolean>;
  refreshBackendHistory: () => Promise<void>;
  addScanRecord: (entry: Omit<ScanHistoryEntry, 'id' | 'timestamp'>) => void;
  deleteScanRecord: (id: string) => Promise<void>;
  clearHistory: () => Promise<ClearHistoryResult>;
  restoreDemoHistory: () => void;
  updateSettings: (patch: Partial<AppSettings>) => void;
  addNotification: (item: Omit<NotificationItem, 'id' | 'timestamp' | 'read'>) => void;
  markAllNotificationsRead: () => void;
  clearNotifications: () => void;
}

const AppContext = createContext<AppContextValue | null>(null);

function getHistoryStorageKey(userId: number | null): string {
  return userId !== null
    ? `${HISTORY_STORAGE_PREFIX}_user_${userId}`
    : `${HISTORY_STORAGE_PREFIX}_guest`;
}

function loadInitialSettings(): AppSettings {
  try {
    const raw = window.localStorage.getItem(SETTINGS_STORAGE_KEY);
    if (!raw) return DEFAULT_SETTINGS;
    const parsed = JSON.parse(raw) as Partial<AppSettings>;
    return {
      ...DEFAULT_SETTINGS,
      ...parsed,
      customShorteners:
        Array.isArray(parsed.customShorteners) && parsed.customShorteners.length > 0
          ? parsed.customShorteners
          : DEFAULT_URL_SHORTENERS,
    };
  } catch {
    return DEFAULT_SETTINGS;
  }
}

function loadScopedLocalHistory(userId: number | null): ScanHistoryEntry[] {
  const key = getHistoryStorageKey(userId);
  try {
    const raw = window.localStorage.getItem(key);
    if (raw) {
      const parsed = JSON.parse(raw) as ScanHistoryEntry[];
      return Array.isArray(parsed) ? parsed : [];
    }
    // Fall back to legacy guest key if present for Guest sessions
    if (userId === null) {
      const legacy = window.localStorage.getItem(HISTORY_STORAGE_PREFIX);
      if (legacy) {
        const parsedLegacy = JSON.parse(legacy) as ScanHistoryEntry[];
        if (Array.isArray(parsedLegacy)) return parsedLegacy;
      }
      return DEMO_SCAN_HISTORY;
    }
    // Logged-in accounts start with a clean personal history (no fake demo records mixed in by default)
    return [];
  } catch {
    return userId === null ? DEMO_SCAN_HISTORY : [];
  }
}

export function AppProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [authLoading, setAuthLoading] = useState<boolean>(() => Boolean(getStoredAuthToken()));
  const [authModalOpen, setAuthModalOpen] = useState(false);
  const [authModalMode, setAuthModalMode] = useState<AuthModalMode>('login');

  const [settings, setSettings] = useState<AppSettings>(loadInitialSettings);
  const [localHistory, setLocalHistory] = useState<ScanHistoryEntry[]>(() =>
    loadScopedLocalHistory(null)
  );
  const [backendHistory, setBackendHistory] = useState<ScanHistoryEntry[]>([]);
  const [backendStatus, setBackendStatus] = useState<BackendStatus>('checking');
  const [backendHealth, setBackendHealth] = useState<BackendHealthResponse | null>(null);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [notifications, setNotifications] = useState<NotificationItem[]>(INITIAL_NOTIFICATIONS);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', settings.theme);
    try {
      window.localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify(settings));
    } catch {
      // Ignore quota/storage errors in restricted contexts
    }
  }, [settings]);

  // Persist local history scoped to the current user (or Guest)
  useEffect(() => {
    try {
      const key = getHistoryStorageKey(user?.id ?? null);
      window.localStorage.setItem(key, JSON.stringify(localHistory));
    } catch {
      // Ignore storage failures
    }
  }, [localHistory, user?.id]);

  const refreshBackendHistory = useCallback(async () => {
    setHistoryLoading(true);
    try {
      const data = await fetchBackendHistory(150);
      setBackendHistory(data.items.map(mapBackendHistoryRecord));
    } catch {
      // Keep local fallback if backend is offline
    } finally {
      setHistoryLoading(false);
    }
  }, []);

  const refreshBackendHealth = useCallback(async (): Promise<boolean> => {
    try {
      const health = await fetchBackendHealth();
      setBackendHealth(health);
      setBackendStatus('online');
      return true;
    } catch {
      setBackendHealth(null);
      setBackendStatus('offline');
      return false;
    }
  }, []);

  // Restore session from stored Bearer token + check backend health on startup
  useEffect(() => {
    let active = true;
    const bootstrap = async () => {
      const online = await refreshBackendHealth();
      const token = getStoredAuthToken();

      if (online && token) {
        try {
          const { user: activeUser } = await fetchCurrentUser();
          if (active) {
            setUser(activeUser);
            setLocalHistory(loadScopedLocalHistory(activeUser.id));
          }
        } catch (err) {
          if (err instanceof ApiValidationError && err.statusCode === 401) {
            setStoredAuthToken(null);
          }
          if (active) {
            setUser(null);
            setLocalHistory(loadScopedLocalHistory(null));
          }
        }
      }

      if (active) {
        setAuthLoading(false);
        if (online) {
          await refreshBackendHistory();
        }
      }
    };

    void bootstrap();
    const interval = window.setInterval(() => {
      void refreshBackendHealth();
    }, 20000);

    return () => {
      active = false;
      window.clearInterval(interval);
    };
  }, [refreshBackendHealth, refreshBackendHistory]);

  const openAuthModal = useCallback((mode: AuthModalMode = 'login') => {
    setAuthModalMode(mode);
    setAuthModalOpen(true);
  }, []);

  const closeAuthModal = useCallback(() => {
    setAuthModalOpen(false);
  }, []);

  const login = useCallback(
    async (email: string, password: string): Promise<AuthUser> => {
      const res = await loginUser({ email, password });
      setStoredAuthToken(res.token);
      setUser(res.user);
      setLocalHistory(loadScopedLocalHistory(res.user.id));
      setBackendHistory([]);
      setAuthModalOpen(false);
      await refreshBackendHistory();
      void refreshBackendHealth();
      return res.user;
    },
    [refreshBackendHistory, refreshBackendHealth]
  );

  const register = useCallback(
    async (fullName: string, email: string, password: string): Promise<AuthUser> => {
      const res = await registerUser({ full_name: fullName, email, password });
      setStoredAuthToken(res.token);
      setUser(res.user);
      setLocalHistory(loadScopedLocalHistory(res.user.id));
      setBackendHistory([]);
      setAuthModalOpen(false);
      await refreshBackendHistory();
      void refreshBackendHealth();
      return res.user;
    },
    [refreshBackendHistory, refreshBackendHealth]
  );

  const logout = useCallback(async () => {
    try {
      if (getStoredAuthToken()) {
        await logoutUser();
      }
    } catch {
      // Clear local session even if backend is unreachable
    } finally {
      setStoredAuthToken(null);
      setUser(null);
      setLocalHistory(loadScopedLocalHistory(null));
      setBackendHistory([]);
      await refreshBackendHistory();
      void refreshBackendHealth();
    }
  }, [refreshBackendHistory, refreshBackendHealth]);

  const allRawHistory = useMemo(() => {
    const combined = [...backendHistory, ...localHistory];
    return combined.sort(
      (a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()
    );
  }, [backendHistory, localHistory]);

  const history = useMemo(() => {
    if (settings.showDemoSeedData) return allRawHistory;
    return allRawHistory.filter((item) => !item.isDemo);
  }, [allRawHistory, settings.showDemoSeedData]);

  const addNotification = useCallback(
    (item: Omit<NotificationItem, 'id' | 'timestamp' | 'read'>) => {
      const next: NotificationItem = {
        ...item,
        id: generateId('notif'),
        timestamp: new Date().toISOString(),
        read: false,
      };
      setNotifications((prev) => [next, ...prev].slice(0, 20));
    },
    []
  );

  const addScanRecord = useCallback(
    (entry: Omit<ScanHistoryEntry, 'id' | 'timestamp'>) => {
      if (!settings.saveHistoryAutomatically) return;
      const record: ScanHistoryEntry = {
        ...entry,
        id: generateId('scan'),
        timestamp: new Date().toISOString(),
        source: entry.source ?? 'local',
        isDemo: false,
      };
      setLocalHistory((prev) => [record, ...prev].slice(0, 150));

      if (record.classification === 'High' || record.classification === 'Critical') {
        addNotification({
          title: `${record.classification} Risk in ${record.moduleName}`,
          message: `${record.target} scored ${record.riskScore}/100.`,
          severity: record.classification === 'Critical' ? 'critical' : 'warning',
          route: '/history',
        });
      }
    },
    [settings.saveHistoryAutomatically, addNotification]
  );

  const deleteScanRecord = useCallback(
    async (id: string) => {
      const targetBackend = backendHistory.find((item) => item.id === id);
      if (targetBackend && targetBackend.backendId !== undefined) {
        try {
          await deleteBackendHistoryRecord(targetBackend.backendId);
          setBackendHistory((prev) => prev.filter((item) => item.id !== id));
          void refreshBackendHealth();
          return;
        } catch {
          // Fall through and remove locally if unreachable
        }
      }
      setLocalHistory((prev) => prev.filter((item) => item.id !== id));
    },
    [backendHistory, refreshBackendHealth]
  );

  const clearHistory = useCallback(async (): Promise<ClearHistoryResult> => {
    let backendCleared = false;
    let backendDeletedCount = 0;

    try {
      const res = await clearBackendHistory();
      backendCleared = true;
      backendDeletedCount = res.deleted_count;
      setBackendHistory([]);
      void refreshBackendHealth();
    } catch {
      backendCleared = false;
    }

    setLocalHistory([]);
    return { backendCleared, backendDeletedCount };
  }, [refreshBackendHealth]);

  const restoreDemoHistory = useCallback(() => {
    setLocalHistory((prev) => {
      const nonDemo = prev.filter((item) => !item.isDemo);
      return [...nonDemo, ...DEMO_SCAN_HISTORY];
    });
    setSettings((prev) => ({ ...prev, showDemoSeedData: true }));
  }, []);

  const updateSettings = useCallback((patch: Partial<AppSettings>) => {
    setSettings((prev) => ({ ...prev, ...patch }));
  }, []);

  const markAllNotificationsRead = useCallback(() => {
    setNotifications((prev) => prev.map((n) => ({ ...n, read: true })));
  }, []);

  const clearNotifications = useCallback(() => {
    setNotifications([]);
  }, []);

  const unreadNotificationCount = useMemo(
    () => notifications.filter((n) => !n.read).length,
    [notifications]
  );

  const value: AppContextValue = {
    user,
    authLoading,
    authModalOpen,
    authModalMode,
    openAuthModal,
    closeAuthModal,
    login,
    register,
    logout,
    history,
    allRawHistory,
    backendHistory,
    backendStatus,
    backendHealth,
    historyLoading,
    settings,
    notifications,
    unreadNotificationCount,
    refreshBackendHealth,
    refreshBackendHistory,
    addScanRecord,
    deleteScanRecord,
    clearHistory,
    restoreDemoHistory,
    updateSettings,
    addNotification,
    markAllNotificationsRead,
    clearNotifications,
  };

  return <AppContext.Provider value={value}>{children}</AppContext.Provider>;
}

export function useAppContext(): AppContextValue {
  const ctx = useContext(AppContext);
  if (!ctx) {
    throw new Error('useAppContext must be used within AppProvider');
  }
  return ctx;
}
