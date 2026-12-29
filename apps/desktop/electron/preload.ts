import { contextBridge, ipcRenderer } from 'electron';

export interface EngineEventPayload {
  event: string;
  data: unknown;
}

const api = {
  invoke: <T = unknown>(method: string, params: Record<string, unknown> = {}): Promise<T> =>
    ipcRenderer.invoke('engine:call', method, params),

  inspectUnconfirmedCreate: (seq: number): Promise<unknown> =>
    ipcRenderer.invoke('vault:inspect-unconfirmed-create', seq),

  resolveUnconfirmedOp: (
    seq: number,
    discard: boolean,
    options?: {
      matchedRemoteId?: string;
      matchedRemoteRevision?: string;
      expectedAttempts?: number;
      expectedDecisionToken?: string;
    },
  ): Promise<unknown> => ipcRenderer.invoke('vault:resolve-unconfirmed-op', seq, discard, options),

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

  onApprovalSoundChange: (
    listener: (preset: 'soft_chime' | 'water_drop' | 'subtle_tap' | 'off') => void,
  ): (() => void) => {
    const handler = (
      _ev: Electron.IpcRendererEvent,
      preset: 'soft_chime' | 'water_drop' | 'subtle_tap' | 'off',
    ) => listener(preset);
    ipcRenderer.on('system:approval-sound-changed', handler);
    return () => ipcRenderer.removeListener('system:approval-sound-changed', handler);
  },

  getSystemTheme: (): Promise<boolean> => ipcRenderer.invoke('system:get-theme'),
  setWindowTheme: (mode: 'system' | 'dark' | 'light'): Promise<boolean> =>
    ipcRenderer.invoke('system:set-theme', mode),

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

  setAppPrefs: (prefs: {
    autoLaunch?: boolean;
    autoLockMins?: number;
    clipboardClearSecs?: number;
    closeToTray?: boolean;
    lockOnSleep?: boolean;
    hardwareAcceleration?: boolean;
    globalHotkey?: string;
    language?: string;
    theme?: 'system' | 'dark' | 'light';
    autoCheckUpdates?: boolean;
    skippedUpdateVersion?: string;
    approvalSound?: 'soft_chime' | 'water_drop' | 'subtle_tap' | 'off';
    showFavicons?: boolean;
  }): Promise<{ ok: boolean; error?: string; resolvedLocale?: string }> =>
    ipcRenderer.invoke('system:set-prefs', prefs),

  relaunchApp: (): Promise<void> => ipcRenderer.invoke('system:relaunch'),

  platform: process.platform,
  windowMinimize: (): Promise<void> => ipcRenderer.invoke('window:minimize'),
  windowToggleMaximize: (): Promise<boolean> => ipcRenderer.invoke('window:toggle-maximize'),
  windowClose: (): Promise<void> => ipcRenderer.invoke('window:close'),
  windowIsMaximized: (): Promise<boolean> => ipcRenderer.invoke('window:is-maximized'),
  onWindowMaximizedChange: (listener: (maximized: boolean) => void): (() => void) => {
    const handler = (_ev: Electron.IpcRendererEvent, maximized: boolean) => listener(maximized);
    ipcRenderer.on('window:maximized-changed', handler);
    return () => ipcRenderer.removeListener('window:maximized-changed', handler);
  },

  getCliStatus: (): Promise<{
    available: boolean;
    binaryPath: string;
    installedInPath: boolean;
    installTarget: string;
    platform: string;
  }> => ipcRenderer.invoke('cli:status'),
  installCli: (): Promise<{
    ok: boolean;
    status: {
      available: boolean;
      binaryPath: string;
      installedInPath: boolean;
      installTarget: string;
      platform: string;
    };
    error?: string;
  }> => ipcRenderer.invoke('cli:install'),
  uninstallCli: (): Promise<{
    ok: boolean;
    status: {
      available: boolean;
      binaryPath: string;
      installedInPath: boolean;
      installTarget: string;
      platform: string;
    };
    error?: string;
  }> => ipcRenderer.invoke('cli:uninstall'),

  getVersionInfo: (): Promise<{
    appVersion: string;
    coreVersion: string;
    protocolSupport: string;
    platform: string;
    arch: string;
  }> => ipcRenderer.invoke('system:version-info'),
  getUpdateState: (): Promise<unknown> => ipcRenderer.invoke('update:get-state'),
  checkForUpdates: (): Promise<unknown> => ipcRenderer.invoke('update:check'),
  downloadAndInstallUpdate: (): Promise<{ ok: boolean; state: unknown; error?: string }> =>
    ipcRenderer.invoke('update:download-install'),
  skipUpdateVersion: (version: string): Promise<unknown> => ipcRenderer.invoke('update:skip', version),
  onUpdateState: (listener: (state: unknown) => void): (() => void) => {
    const handler = (_ev: Electron.IpcRendererEvent, state: unknown) => listener(state);
    ipcRenderer.on('update:state', handler);
    return () => ipcRenderer.removeListener('update:state', handler);
  },

  pickFile: (options?: { title?: string; filters?: { name: string; extensions: string[] }[] }): Promise<string | null> =>
    ipcRenderer.invoke('dialog:pick-file', options),

  pickSaveFile: (options?: { title?: string; defaultPath?: string }): Promise<string | null> =>
    ipcRenderer.invoke('dialog:pick-save', options),

  saveSshPublicKey: (
    defaultFilename: string,
    content: string,
  ): Promise<{ path: string } | null> =>
    ipcRenderer.invoke('ssh:save-public-key', defaultFilename, content),

  openExternal: (url: string): Promise<void> => ipcRenderer.invoke('system:open-external', url),

  hideQuickAccess: (): Promise<void> => ipcRenderer.invoke('quick-access:hide'),
  showMainWindow: (selectItemId?: string): Promise<void> =>
    ipcRenderer.invoke('main-window:show', selectItemId),
  onSelectItem: (listener: (itemId: string) => void): (() => void) => {
    const handler = (_ev: Electron.IpcRendererEvent, itemId: string) => listener(itemId);
    ipcRenderer.on('ui:select-item', handler);
    return () => ipcRenderer.removeListener('ui:select-item', handler);
  },
};

contextBridge.exposeInMainWorld('asterwarden', api);
