import { contextBridge, ipcRenderer } from 'electron';

export interface EngineEventPayload {
  event: string;
  data: unknown;
}

export const QUICK_ALLOWED_METHODS = new Set([
  'quick_snapshot',
  'quick_copy',
  'unlock_biometric',
]);

export const quickApi = {
  invoke: <T = unknown>(method: string, params: Record<string, unknown> = {}): Promise<T> => {
    if (!QUICK_ALLOWED_METHODS.has(method)) {
      return Promise.reject(new Error(`Unsupported Quick Access action: ${method}`));
    }
    return ipcRenderer.invoke('engine:call', method, params);
  },

  onEngineEvent: (listener: (payload: EngineEventPayload) => void): (() => void) => {
    const handler = (_event: Electron.IpcRendererEvent, payload: EngineEventPayload) =>
      listener(payload);
    ipcRenderer.on('engine:event', handler);
    return () => ipcRenderer.removeListener('engine:event', handler);
  },

  onSystemThemeChange: (listener: (isDark: boolean) => void): (() => void) => {
    const handler = (_event: Electron.IpcRendererEvent, isDark: boolean) => listener(isDark);
    ipcRenderer.on('system:theme-changed', handler);
    return () => ipcRenderer.removeListener('system:theme-changed', handler);
  },

  onThemePrefChange: (
    listener: (payload: { pref: 'system' | 'dark' | 'light'; isDark: boolean }) => void,
  ): (() => void) => {
    const handler = (
      _event: Electron.IpcRendererEvent,
      payload: { pref: 'system' | 'dark' | 'light'; isDark: boolean },
    ) => listener(payload);
    ipcRenderer.on('system:theme-pref-changed', handler);
    return () => ipcRenderer.removeListener('system:theme-pref-changed', handler);
  },

  onLanguageChange: (
    listener: (payload: { pref: string; locale: string }) => void,
  ): (() => void) => {
    const handler = (
      _event: Electron.IpcRendererEvent,
      payload: { pref: string; locale: string },
    ) => listener(payload);
    ipcRenderer.on('system:language-changed', handler);
    return () => ipcRenderer.removeListener('system:language-changed', handler);
  },

  onOpenQuickAccess: (listener: () => void): (() => void) => {
    const handler = () => listener();
    ipcRenderer.on('ui:focus-quick-access', handler);
    return () => ipcRenderer.removeListener('ui:focus-quick-access', handler);
  },

  getSystemTheme: (): Promise<boolean> => ipcRenderer.invoke('system:get-theme'),

  getAppPrefs: (): Promise<{
    autoLaunch: boolean;
    autoLockMins: number;
    clipboardClearSecs: number;
    closeToTray: boolean;
    lockOnSleep: boolean;
    hardwareAcceleration: boolean;
    globalHotkey: string;
    language: string;
    resolvedLocale: string;
    theme: 'system' | 'dark' | 'light';
    autoCheckUpdates: boolean;
    skippedUpdateVersion: string;
    approvalSound: 'soft_chime' | 'water_drop' | 'subtle_tap' | 'off';
    showFavicons: boolean;
  }> => ipcRenderer.invoke('system:get-prefs'),

  hideQuickAccess: (): Promise<void> => ipcRenderer.invoke('quick-access:hide'),
  showMainWindow: (selectItemId?: string): Promise<void> =>
    ipcRenderer.invoke('main-window:show', selectItemId),

  onSelectItem: (listener: (itemId: string) => void): (() => void) => {
    const handler = (_ev: Electron.IpcRendererEvent, itemId: string) => listener(itemId);
    ipcRenderer.on('ui:select-item', handler);
    return () => ipcRenderer.removeListener('ui:select-item', handler);
  },
};

contextBridge.exposeInMainWorld('asterwarden', quickApi);
