const { app, BrowserWindow } = require('electron');
const { spawn } = require('child_process');
const path = require('path');
const net = require('net');

let mainWindow;
let backendProcess;

// Path to the PyInstaller-built executable
const isPackaged = app.isPackaged;
const BACKEND_EXE = isPackaged
    ? path.join(process.resourcesPath, 'backend', 'AICyberCore.exe')
    : path.join(__dirname, '..', 'dist', 'AICyberCore.exe');
const BACKEND_URL = 'http://127.0.0.1:5000';

function waitForServer(url, timeout = 15000) {
    return new Promise((resolve, reject) => {
        const start = Date.now();
        const check = () => {
            const client = new net.Socket();
            client.connect(5000, '127.0.0.1', () => {
                client.destroy();
                resolve();
            });
            client.on('error', () => {
                client.destroy();
                if (Date.now() - start > timeout) {
                    reject(new Error('Backend server did not start in time.'));
                } else {
                    setTimeout(check, 500);
                }
            });
        };
        check();
    });
}

function startBackend() {
    console.log('[Electron] Launching backend:', BACKEND_EXE);
    backendProcess = spawn(BACKEND_EXE, [], {
        stdio: 'pipe',
        windowsHide: true
    });

    backendProcess.stdout.on('data', (data) => {
        console.log(`[Backend] ${data}`);
    });

    backendProcess.stderr.on('data', (data) => {
        console.error(`[Backend ERR] ${data}`);
    });

    backendProcess.on('close', (code) => {
        console.log(`[Backend] Process exited with code ${code}`);
    });
}

function createWindow() {
    mainWindow = new BrowserWindow({
        width: 1440,
        height: 900,
        minWidth: 1024,
        minHeight: 700,
        title: 'AI Cyber Threat Intelligence',
        icon: path.join(__dirname, 'icon.ico'),
        backgroundColor: '#09090B',
        autoHideMenuBar: true,
        webPreferences: {
            nodeIntegration: false,
            contextIsolation: true
        }
    });

    mainWindow.loadURL(BACKEND_URL);

    mainWindow.on('closed', () => {
        mainWindow = null;
    });
}

app.whenReady().then(async () => {
    startBackend();

    try {
        await waitForServer(BACKEND_URL);
        console.log('[Electron] Backend is alive. Opening window...');
    } catch (e) {
        console.error('[Electron]', e.message);
    }

    createWindow();
});

app.on('window-all-closed', () => {
    // Kill the backend when the window closes
    if (backendProcess) {
        backendProcess.kill();
    }
    app.quit();
});

app.on('before-quit', () => {
    if (backendProcess) {
        backendProcess.kill();
    }
});
