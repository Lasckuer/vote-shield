const path = require('node:path');
const crypto = require('node:crypto');
const { pathToFileURL } = require('node:url');
const { app, BrowserWindow, ipcMain, Menu, shell } = require('electron');

let mainWindow = null;
let serverHandle = null;
let serverUrl = '';

async function bootBackend(desktopToken) {
  const serverModuleUrl = pathToFileURL(path.join(__dirname, '..', 'src', 'server.js')).href;
  const { startServer } = await import(serverModuleUrl);

  const preferredPort = Number(process.env.PORT || 3456);
  try {
    return await startServer({ port: preferredPort, autoAdminToken: desktopToken });
  } catch (err) {
    if (err && err.code === 'EADDRINUSE') {
      // Fall back to an ephemeral port while sharing the same WAL SQLite database
      return await startServer({ port: 0, autoAdminToken: desktopToken });
    }
    throw err;
  }
}

function createWindow(url, desktopToken) {
  mainWindow = new BrowserWindow({
    width: 1320,
    height: 860,
    minWidth: 900,
    minHeight: 620,
    title: 'VoteShield Admin',
    backgroundColor: '#090e1a',
    webPreferences: {
      preload: path.join(__dirname, 'preload.cjs'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      additionalArguments: [`--vs-desktop-token=${desktopToken}`],
    },
  });

  mainWindow.loadURL(`${url}/admin`);

  const menu = Menu.buildFromTemplate([
    {
      label: 'VoteShield',
      submenu: [
        {
          label: 'Открыть страницу голосования в браузере',
          click: () => shell.openExternal(url),
        },
        {
          label: 'Перезагрузить панель',
          accelerator: 'CmdOrCtrl+R',
          click: () => mainWindow?.reload(),
        },
        { type: 'separator' },
        {
          label: 'Инструменты разработчика',
          accelerator: 'F12',
          click: () => mainWindow?.webContents.toggleDevTools(),
        },
        { type: 'separator' },
        { role: 'quit', label: 'Выход' },
      ],
    },
  ]);
  Menu.setApplicationMenu(menu);

  mainWindow.on('closed', () => {
    mainWindow = null;
  });
}

ipcMain.handle('vs:open-voting-page', () => {
  if (serverUrl) shell.openExternal(serverUrl);
});

app.whenReady().then(async () => {
  const desktopToken = crypto.randomBytes(24).toString('hex');
  try {
    serverHandle = await bootBackend(desktopToken);
    serverUrl = serverHandle.url;
    createWindow(serverUrl, desktopToken);
  } catch (err) {
    console.error('[VoteShield Desktop] Failed to start backend:', err);
    app.quit();
  }
});

app.on('window-all-closed', () => {
  if (serverHandle) {
    try {
      serverHandle.server.close();
      serverHandle.repo.close();
    } catch {
      // ignore cleanup errors
    }
    serverHandle = null;
  }
  if (process.platform !== 'darwin') {
    app.quit();
  }
});
