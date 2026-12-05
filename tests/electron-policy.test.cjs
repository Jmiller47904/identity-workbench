const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { pathToFileURL } = require('node:url');
const test = require('node:test');

test('desktop request policy allows bundled page assets and blocks all other requests', async () => {
  let filter;
  const root = path.resolve(__dirname, '..');
  const local = {
    setPermissionRequestHandler() {}, setPermissionCheckHandler() {},
    webRequest: { onBeforeRequest(handler) { filter = handler; } }
  };
  class BrowserWindow {
    constructor() { this.webContents = { setWindowOpenHandler() {}, on() {} }; }
    loadURL() { return Promise.resolve(); }
  }
  const electron = {
    app: { whenReady: () => Promise.resolve(), on() {} }, BrowserWindow,
    session: { fromPartition: () => local },
    Menu: { buildFromTemplate: x => x, setApplicationMenu() {} }, shell: {}
  };
  vm.runInNewContext(fs.readFileSync(path.join(root, 'electron/main.cjs'), 'utf8'), {
    require: name => name === 'electron' ? electron : require(name),
    __dirname: path.join(root, 'electron'), process: { platform: 'linux' }
  });
  await Promise.resolve();
  assert.equal(typeof filter, 'function');
  const allowed = url => { let result; filter({ url }, x => { result = x; }); return !result.cancel; };
  const html = fs.readFileSync(path.join(root, 'dist/index.html'), 'utf8');
  const assets = [...html.matchAll(/(?:src|href)="([^" ]+\.(?:js|css))"/g)].map(x => x[1]);
  assert.ok(assets.includes('diagnostic-export.js'));
  assert.ok(assets.includes('nhi-scanner.js'));
  for (const asset of ['index.html', ...assets]) {
    assert.ok(allowed(pathToFileURL(path.join(root, 'dist', asset)).href), asset);
  }
  for (const url of ['https://graph.microsoft.com/v1.0/me', 'https://example.com/collect',
    pathToFileURL(path.join(root, 'package.json')).href,
    pathToFileURL(path.join(root, 'dist', 'unlisted.js')).href]) {
    assert.equal(allowed(url), false, url);
  }
});

test('desktop package disables Node-escape fuses and enforces asar integrity', () => {
  const { build } = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8'));
  assert.deepEqual(build.electronFuses, {
    runAsNode: false, enableCookieEncryption: true, enableNodeOptionsEnvironmentVariable: false,
    enableNodeCliInspectArguments: false, enableEmbeddedAsarIntegrityValidation: true, onlyLoadAppFromAsar: true
  });
});

function loadMain({ isPackaged, env = {}, platform = 'win32' }) {
  const root = path.resolve(__dirname, '..');
  const calls = { required: 0, checks: 0, menu: null };
  const local = { setPermissionRequestHandler() {}, setPermissionCheckHandler() {}, webRequest: { onBeforeRequest() {} } };
  class BrowserWindow {
    constructor() { this.webContents = { setWindowOpenHandler() {}, on() {} }; }
    loadURL() { return Promise.resolve(); }
    static getAllWindows() { return []; }
  }
  const autoUpdater = { on() {}, checkForUpdates() { calls.checks++; return Promise.resolve(null); } };
  const electron = {
    app: { isPackaged, whenReady: () => Promise.resolve(), on() {}, getVersion: () => '0.0.0' }, BrowserWindow,
    dialog: { showMessageBox: () => Promise.resolve({ response: 1 }) },
    session: { fromPartition: () => local },
    Menu: { buildFromTemplate: x => x, setApplicationMenu(menu) { calls.menu = menu; } }, shell: {}
  };
  const fakeRequire = name => {
    if (name === 'electron') return electron;
    if (name === 'electron-updater') { calls.required++; return { autoUpdater }; }
    return require(name);
  };
  vm.runInNewContext(fs.readFileSync(path.join(root, 'electron/main.cjs'), 'utf8'), {
    require: fakeRequire, console, __dirname: path.join(root, 'electron'), process: { platform, env }
  });
  return { calls, autoUpdater };
}

test('auto-update stays off in development and when disabled by the user', async () => {
  for (const options of [{ isPackaged: false }, { isPackaged: true, env: { IDENTITY_WORKBENCH_DISABLE_UPDATES: '1' } },
    { isPackaged: true, env: { PORTABLE_EXECUTABLE_DIR: 'C:\\tools' } }, { isPackaged: true, platform: 'linux' }]) {
    const { calls } = loadMain(options);
    await new Promise(setImmediate);
    assert.equal(calls.required, 0, JSON.stringify(options));
    assert.equal(calls.checks, 0, JSON.stringify(options));
    assert.ok(calls.menu.some(item => item.label === 'Help'));
  }
});

test('packaged builds check GitHub Releases for updates on launch', async () => {
  const { calls, autoUpdater } = loadMain({ isPackaged: true });
  await new Promise(setImmediate);
  assert.equal(calls.required, 1);
  assert.equal(calls.checks, 1);
  assert.equal(autoUpdater.allowPrerelease, false);
  const { build } = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8'));
  assert.deepEqual(build.publish, [{ provider: 'github', owner: 'Jmiller47904', repo: 'identity-workbench', releaseType: 'release' }]);
  assert.ok(build.mac.target.includes('zip'), 'macOS updates require a zip target');
});
