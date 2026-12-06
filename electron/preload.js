// Lo único que la página puede pedir a la app de escritorio: que el usuario elija una carpeta, leer el HTML de una web,
// dónde está el comprobador para el editor y el historial de análisis (SQLite, electron/history.js).
const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('reposhieldDesktop', {
  pickFolder: (defaultPath, lang) => ipcRenderer.invoke('pick-folder', defaultPath, lang),
  readSite: (url) => ipcRenderer.invoke('read-site', url),
  checkerPaths: () => ipcRenderer.invoke('checker-paths'),
  history: {
    add: (entry, report) => ipcRenderer.invoke('history', 'add', entry, report),
    list: () => ipcRenderer.invoke('history', 'list'),
    get: (id) => ipcRenderer.invoke('history', 'get', id),
    remove: (id) => ipcRenderer.invoke('history', 'remove', id),
    clear: () => ipcRenderer.invoke('history', 'clear'),
  },
});
