'use strict';
const { app, BrowserWindow, dialog, Menu, session, shell } = require('electron');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const entry = pathToFileURL(path.join(__dirname, '..', 'dist', 'index.html')).href;
const allowedFiles = new Set(['index.html','app.js','style.css','graph-builder.js','diagnostic-export.js','nhi-scanner.js'].map(file => pathToFileURL(path.join(__dirname,'..','dist',file)).href));
const externalLinks = new Set([
  'https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference',
  'https://learn.microsoft.com/en-us/entra/identity-platform/optional-claims-reference',
  'https://learn.microsoft.com/en-us/entra/identity-platform/reference-claims-customization',
  'https://learn.microsoft.com/en-us/entra/identity-platform/saml-claims-customization',
  'https://learn.microsoft.com/en-us/graph/api/resources/onpremisesextensionattributes?view=graph-rest-1.0',
  'https://learn.microsoft.com/en-us/graph/api/resources/user?view=graph-rest-1.0',
  'https://learn.microsoft.com/en-us/graph/api/user-list?view=graph-rest-1.0',
  'https://learn.microsoft.com/en-us/graph/errors',
  'https://learn.microsoft.com/en-us/graph/paging',
  'https://learn.microsoft.com/en-us/graph/throttling',

  'https://learn.microsoft.com/en-us/graph/api/user-list-manager?view=graph-rest-1.0',
  'https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference',
  'https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf',
  'https://learn.microsoft.com/en-us/graph/api/user-get?view=graph-rest-1.0',
  'https://learn.microsoft.com/en-us/graph/api/user-update?view=graph-rest-1.0'
]);
// Updates come only from this repository's GitHub Releases (see build.publish in package.json).
// The updater runs in the main process on its own session, so the renderer's offline request
// policy below is unaffected. Set IDENTITY_WORKBENCH_DISABLE_UPDATES=1 to turn it off entirely.
let updater = null;
function updatesEnabled() {
  return Boolean(app.isPackaged) && process.env.IDENTITY_WORKBENCH_DISABLE_UPDATES !== '1' &&
    // Portable Windows builds and non-AppImage Linux runs cannot self-update.
    !process.env.PORTABLE_EXECUTABLE_DIR && (process.platform !== 'linux' || Boolean(process.env.APPIMAGE));
}
function initUpdater() {
  if (!updatesEnabled()) return null;
  try {
    ({ autoUpdater: updater } = require('electron-updater'));
  } catch (error) {
    console.error('Auto-update unavailable:', error);
    return null;
  }
  updater.autoDownload = true;
  updater.autoInstallOnAppQuit = true;
  updater.allowPrerelease = false;
  updater.on('error', error => console.error('Update check failed:', error == null ? 'unknown' : (error.message || error)));
  updater.on('update-downloaded', info => {
    void dialog.showMessageBox({
      type: 'info', buttons: ['Restart now', 'Later'], defaultId: 0, cancelId: 1,
      title: 'Update ready', message: `Identity Workbench ${info.version} has been downloaded.`,
      detail: 'It will be installed the next time the app quits, or you can restart now.'
    }).then(({ response }) => { if (response === 0) updater.quitAndInstall(); });
  });
  return updater;
}
async function checkForUpdatesManually() {
  if (!updater) {
    void dialog.showMessageBox({ type: 'info', message: 'Automatic updates are not available for this build.',
      detail: 'Download the latest version from https://github.com/Jmiller47904/identity-workbench/releases' });
    return;
  }
  try {
    const result = await updater.checkForUpdates();
    const latest = result && result.updateInfo ? result.updateInfo.version : app.getVersion();
    if (!result || !result.isUpdateAvailable) {
      void dialog.showMessageBox({ type: 'info', message: `Identity Workbench ${app.getVersion()} is up to date.` });
    } else {
      void dialog.showMessageBox({ type: 'info', message: `Downloading Identity Workbench ${latest}…`,
        detail: 'You will be prompted to restart when the download finishes.' });
    }
  } catch (error) {
    void dialog.showMessageBox({ type: 'error', message: 'Could not check for updates.', detail: String(error && error.message || error) });
  }
}
function openWindow() {
  const win = new BrowserWindow({
    width: 1420, height: 960, minWidth: 420, minHeight: 540,
    backgroundColor: '#0b1015', title: 'Identity Workbench',
    webPreferences: {
      nodeIntegration: false, contextIsolation: true, sandbox: true,
      webSecurity: true, partition: 'identity-workbench', devTools: false,
      spellcheck: false
    }
  });
  win.webContents.setWindowOpenHandler(({url}) => {
    if (externalLinks.has(url)) void shell.openExternal(url);
    return {action:'deny'};
  });
  win.webContents.on('will-navigate', (event,url) => {
    if (url !== entry) event.preventDefault();
  });
  win.webContents.on('will-attach-webview', event => event.preventDefault());
  void win.loadURL(entry);
}
app.whenReady().then(() => {
  const local = session.fromPartition('identity-workbench');
  local.setPermissionRequestHandler((_wc,_permission,callback) => callback(false));
  local.setPermissionCheckHandler(() => false);
  local.webRequest.onBeforeRequest((details,callback) => callback({cancel:!allowedFiles.has(details.url)}));
  Menu.setApplicationMenu(Menu.buildFromTemplate([
    ...(process.platform === 'darwin' ? [{role:'appMenu'}] : []),
    {label:'Edit',submenu:[{role:'undo'},{role:'redo'},{type:'separator'},{role:'cut'},{role:'copy'},{role:'paste'},{role:'selectAll'}]},
    {label:'View',submenu:[{role:'resetZoom'},{role:'zoomIn'},{role:'zoomOut'},{type:'separator'},{role:'togglefullscreen'}]},
    {label:'Window',submenu:[{role:'minimize'},{role:'close'}]},
    {label:'Help',submenu:[{label:'Check for Updates…',click:() => void checkForUpdatesManually()}]}
  ]));
  openWindow();
  if (initUpdater()) void updater.checkForUpdates().catch(() => {});
  app.on('activate', () => {if (!BrowserWindow.getAllWindows().length) openWindow();});
});
app.on('window-all-closed', () => {if(process.platform !== 'darwin') app.quit();});
