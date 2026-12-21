const { contextBridge, ipcRenderer } = require('electron');

function onEvent(channel, handler) {
  const wrapped = (_ev, payload) => handler(payload);
  ipcRenderer.on(channel, wrapped);
  return () => ipcRenderer.removeListener(channel, wrapped);
}

contextBridge.exposeInMainWorld('bridgeBrowser', {
  // Window controls
  minimize: () => ipcRenderer.invoke('window:minimize'),
  toggleMaximize: () => ipcRenderer.invoke('window:maximize-toggle'),
  closeWindow: () => ipcRenderer.invoke('window:close'),

  // Metadata & browser settings
  getMeta: () => ipcRenderer.invoke('app:get-meta'),
  updateSettings: (patch) => ipcRenderer.invoke('settings:update', patch),

  // Viewport & modal layering
  setViewportBounds: (bounds) => ipcRenderer.invoke('viewport:set-bounds', bounds),
  setOverlayOpen: (open) => ipcRenderer.invoke('viewport:set-overlay', open),

  // Tabs & Navigation
  listTabs: () => ipcRenderer.invoke('tabs:list'),
  newTab: (url) => ipcRenderer.invoke('tabs:new', url),
  selectTab: (id) => ipcRenderer.invoke('tabs:select', id),
  closeTab: (id) => ipcRenderer.invoke('tabs:close', id),
  navigate: (id, url) => ipcRenderer.invoke('tabs:navigate', id, url),
  goBack: (id) => ipcRenderer.invoke('tabs:back', id),
  goForward: (id) => ipcRenderer.invoke('tabs:forward', id),
  reload: (id) => ipcRenderer.invoke('tabs:reload', id),
  toggleDevTools: (id) => ipcRenderer.invoke('tabs:devtools', id),

  // Built-in CDP helpers
  snapshotTab: (id) => ipcRenderer.invoke('tabs:snapshot', id),
  clickTab: (id, target) => ipcRenderer.invoke('tabs:click', id, target),
  detachAllDebuggers: () => ipcRenderer.invoke('debugger:detach-all'),
  reconnectDaemon: () => ipcRenderer.invoke('daemon:reconnect'),

  // Bookmarks & Utilities
  toggleBookmark: (url, title) => ipcRenderer.invoke('bookmarks:toggle', url, title),
  removeBookmark: (id) => ipcRenderer.invoke('bookmarks:remove', id),
  copyText: (text) => ipcRenderer.invoke('clipboard:write', text),
  openExternal: (url) => ipcRenderer.invoke('shell:open-external', url),

  // Live Main -> Renderer subscriptions
  onTabsUpdated: (cb) => onEvent('browser:tabs-updated', cb),
  onDaemonState: (cb) => onEvent('browser:daemon-state', cb),
  onBookmarksUpdated: (cb) => onEvent('browser:bookmarks-updated', cb),
  onHistoryUpdated: (cb) => onEvent('browser:history-updated', cb),
  onDownloadsUpdated: (cb) => onEvent('browser:downloads-updated', cb),
  onKillSwitchTriggered: (cb) => onEvent('browser:kill-switch-triggered', cb),
  onWindowState: (cb) => onEvent('window:state', cb),
});
