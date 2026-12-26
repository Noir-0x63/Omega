#!/usr/bin/env node
const crypto = require('crypto');
const fs = require('fs');
const { spawn } = require('child_process');
const path = require('path');
const esbuild = require('esbuild');
const { computeAdminPath } = require('./src/admin-path');

const THEME = {
    GREEN: '\x1b[32m',
    WHITE: '\x1b[37m',
    GRAY: '\x1b[90m',
    BOLD: '\x1b[1m',
    RESET: '\x1b[0m',
    CYAN: '\x1b[36m'
};

const PROG = '[OMEGA]';
const ROOT_DIR = __dirname;
const DATA_DIR = process.env.OMEGA_DATA_DIR || ROOT_DIR;
const dataPath = (name) => path.join(DATA_DIR, name);
const rootPath = (...parts) => path.join(ROOT_DIR, ...parts);

function log(...args) { console.log(PROG, ...args); }
function error(...args) { console.error(PROG, ...args); }

function resolveSecretsPath() {
    const jsonPath = dataPath('server_secrets.json');
    if (fs.existsSync(jsonPath)) return jsonPath;
    const legacyPath = dataPath('server_secrets.enc');
    if (fs.existsSync(legacyPath)) return legacyPath;
    return jsonPath;
}

function hasIdentity() {
    return fs.existsSync(dataPath('master_public.pem'))
        && fs.existsSync(dataPath('master_private.enc'))
        && (fs.existsSync(dataPath('server_secrets.json')) || fs.existsSync(dataPath('server_secrets.enc')));
}

let pipedLines = [];
let pipedIndex = 0;
let pipedReady = false;
let pipedWaiters = [];

function preparePipedInput() {
    if (pipedReady || process.stdin.isTTY) return;
    process.stdin.setEncoding('utf8');
    let buf = '';
    process.stdin.on('data', (chunk) => {
        buf += chunk;
        let idx;
        while ((idx = buf.indexOf('\n')) !== -1) {
            pipedLines.push(buf.slice(0, idx).replace(/\r$/, ''));
            buf = buf.slice(idx + 1);
        }
    });
    process.stdin.on('end', () => {
        if (buf.length) pipedLines.push(buf.replace(/\r$/, ''));
        pipedReady = true;
        while (pipedWaiters.length) pipedWaiters.shift()();
    });
}

function nextPipedLine() {
    if (pipedIndex < pipedLines.length) return Promise.resolve(pipedLines[pipedIndex++]);
    return new Promise((resolve) => {
        pipedWaiters.push(() => resolve(pipedLines[pipedIndex++] || ''));
    });
}

function askPassphrase(prompt) {
    if (process.stdin.isTTY) {
        return new Promise((resolve) => {
            const stdin = process.stdin;
            const wasRaw = stdin.isRaw;
            process.stdout.write(prompt);
            stdin.setRawMode(true);
            stdin.resume();
            stdin.setEncoding('utf8');
            let value = '';
            const cleanup = () => {
                stdin.removeListener('data', onData);
                stdin.setRawMode(Boolean(wasRaw));
                stdin.pause();
            };
            const onData = (ch) => {
                for (const c of ch) {
                    if (c === '\r' || c === '\n') {
                        cleanup();
                        process.stdout.write('\n');
                        resolve(value);
                        return;
                    }
                    if (c === '\u0003') {
                        cleanup();
                        process.stdout.write('\n');
                        process.exit(130);
                    }
                    if (c === '\u0004') {
                        cleanup();
                        process.stdout.write('\n');
                        resolve(value);
                        return;
                    }
                    if (c === '\u007f' || c === '\b') {
                        value = value.slice(0, -1);
                    } else if (c >= ' ') {
                        value += c;
                    }
                }
            };
            stdin.on('data', onData);
        });
    }

    process.stdout.write(prompt);
    return nextPipedLine();
}

function encryptPrivateKey(pemString, passphrase) {
    const salt = crypto.randomBytes(32);
    const iterations = 600000;
    const key = crypto.pbkdf2Sync(passphrase, salt, iterations, 32, 'sha256');
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const encrypted = Buffer.concat([cipher.update(pemString, 'utf8'), cipher.final()]);
    const authTag = cipher.getAuthTag();
    const envelope = {
        version: 1,
        kdf: 'pbkdf2',
        kdfParams: { iterations: iterations, hash: 'SHA-256' },
        salt: salt.toString('hex'),
        iv: iv.toString('hex'),
        authTag: authTag.toString('hex'),
        ciphertext: encrypted.toString('hex')
    };
    return JSON.stringify(envelope, null, 2);
}

async function cmdKeygen() {
    log('RSA-4096 key generation + encrypted-at-rest');
    if (hasIdentity()) {
        error('Identity already exists. Refusing to overwrite.');
        process.exit(1);
    }

    preparePipedInput();
    const passphrase = await askPassphrase('[KEYGEN] Enter master passphrase to encrypt private key: ');
    if (!passphrase || passphrase.length < 12) {
        error('Passphrase must be at least 12 characters.');
        process.exit(1);
    }
    const confirm = await askPassphrase('[KEYGEN] Confirm passphrase: ');
    if (passphrase !== confirm) {
        error('Passphrases do not match.');
        process.exit(1);
    }

    log('Generating RSA-4096 keypair...');
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
        modulusLength: 4096,
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });

    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(dataPath('master_public.pem'), publicKey);

    log('Encrypting private key with PBKDF2 (600k) + AES-256-GCM...');
    fs.writeFileSync(dataPath('master_private.enc'), encryptPrivateKey(privateKey, passphrase), { mode: 0o600 });

    const adminSalt = crypto.randomBytes(32);
    const adminSecret = crypto.scryptSync(passphrase, Buffer.concat([adminSalt, Buffer.from('omega:admin:hmac')]), 32, { N: 131072, r: 8, p: 1, maxmem: 256 * 1024 * 1024 });
    const serverNonce = crypto.randomBytes(32);
    const secretsEnvelope = {
        version: 1,
        adminSalt: adminSalt.toString('hex'),
        adminSecret: adminSecret.toString('hex'),
        serverNonce: serverNonce.toString('hex')
    };
    fs.writeFileSync(dataPath('server_secrets.json'), JSON.stringify(secretsEnvelope, null, 2), { mode: 0o600 });

    console.log('');
    log('master_public.pem    - Public key (safe to distribute)');
    log('master_private.enc   - Encrypted private key (AES-256-GCM + PBKDF2)');
    log('server_secrets.json  - Derived server secrets (0600)');
    log('WARNING: Memorize your passphrase. There is no recovery without it.');
}

function bundleJS(entryPath, replacements = {}) {
    const result = esbuild.buildSync({
        entryPoints: [entryPath],
        bundle: true,
        minify: true,
        format: 'iife',
        target: 'es2022',
        write: false
    });
    let code = result.outputFiles[0].text;
    for (const [k, v] of Object.entries(replacements)) {
        code = code.replace(k, v);
    }
    return code;
}

function loadSecrets() {
    const secrets = JSON.parse(fs.readFileSync(resolveSecretsPath(), 'utf8'));
    return { adminToken: secrets.adminSecret, serverNonce: secrets.serverNonce };
}

function cmdBuild() {
    const { adminToken, serverNonce } = loadSecrets();
    const nowMs = Date.now();
    const todayAdminPath = computeAdminPath(adminToken, serverNonce, nowMs);
    const minutesLeft = Math.ceil((3600000 - (nowMs % 3600000)) / 60000);

    const masterPublicPem = fs.readFileSync(dataPath('master_public.pem'), 'utf8').trim();
    const pemContents = masterPublicPem
        .replace('-----BEGIN PUBLIC KEY-----', '')
        .replace('-----END PUBLIC KEY-----', '')
        .trim();

    const workerMinified = bundleJS(rootPath('src', 'omega-worker.js'));
    const goldHash = crypto.createHash('sha512').update(workerMinified).digest('hex');

    const clientMinified = bundleJS(rootPath('src', 'client.js'), {
        INJECT_MASTER_PUBLIC_KEY: pemContents,
        INJECT_EXPECTED_HASH: goldHash
    });

    const adminClientMinified = bundleJS(rootPath('src', 'admin-client.js'));

    fs.mkdirSync(rootPath('public'), { recursive: true });
    fs.writeFileSync(rootPath('public', 'omega-worker.js'), workerMinified);
    fs.writeFileSync(rootPath('public', 'client.js'), clientMinified);
    fs.copyFileSync(rootPath('src', 'index.html'), rootPath('public', 'index.html'));

    const adminClientHash = crypto.createHash('sha512').update(adminClientMinified).digest('hex');
    const adminClientSri = crypto.createHash('sha512').update(adminClientMinified).digest('base64');

    const adminHtmlRaw = fs.readFileSync(rootPath('src', 'admin.html'), 'utf8');
    const adminHtmlBuilt = adminHtmlRaw.replace('__HASH_ADMIN_CLIENT__', adminClientSri);
    const adminHtmlHash = crypto.createHash('sha512').update(adminHtmlBuilt).digest('hex');
    const adminHtmlSri = crypto.createHash('sha512').update(adminHtmlBuilt).digest('base64');

    const adminSwCode = `const PINNED = {
      'admin.html': '${adminHtmlHash}',
      'admin-client.js': '${adminClientHash}'
    };
    self.addEventListener('install', e => e.skipWaiting());
    self.addEventListener('activate', e => self.clients.claim());
    self.addEventListener('fetch', e => {
      if (e.request.method !== 'GET') return;
      const url = new URL(e.request.url);
      const name = url.pathname.split('/').pop();
      const targetKey = (e.request.mode === 'navigate' && url.pathname !== '/') ? 'admin.html' : name;
      if (PINNED[targetKey]) {
        e.respondWith((async () => {
          const resp = await fetch(e.request);
          const buf = await resp.arrayBuffer();
          const digest = await crypto.subtle.digest('SHA-512', buf);
          const hex = Array.from(new Uint8Array(digest)).map(b => b.toString(16).padStart(2,'0')).join('');
          if (hex !== PINNED[targetKey]) {
            return new Response('INTEGRITY FAILURE', { status: 500 });
          }
          return new Response(buf, resp);
        })());
      }
    });
    `;

    fs.mkdirSync(rootPath('admin'), { recursive: true });
    fs.writeFileSync(rootPath('admin', 'admin-client.js'), adminClientMinified);
    fs.writeFileSync(rootPath('admin', 'admin.html'), adminHtmlBuilt);
    fs.writeFileSync(rootPath('admin', 'admin-sw.js'), adminSwCode);

    console.log('');
    log('Build complete');
    log(`Admin route: /${todayAdminPath}`);
    log(`Expires in ${minutesLeft} min`);
    log('SRI admin-client.js: sha512-' + adminClientSri);
    log('SRI admin.html: sha512-' + adminHtmlSri);
    log('SW Pin hashes embedded.');
    console.log('');
}

function clearLine() {
    process.stdout.write('\r\x1b[K');
}

function drawProgressBar(percent, status = '') {
    const width = 30;
    const completed = Math.floor((percent / 100) * width);
    const remaining = width - completed;
    const bar = THEME.GREEN + '█'.repeat(completed) + THEME.GRAY + '░'.repeat(remaining) + THEME.RESET;
    clearLine();
    process.stdout.write(`${THEME.BOLD}[${bar}] ${percent}%${THEME.RESET} ${THEME.GRAY}${status}${THEME.RESET}`);
}

function rotateOnionIdentity() {
    const torOnionDir = path.join(__dirname, 'Tor', 'onion_service');
    if (fs.existsSync(torOnionDir)) {
        log('Rotating identity for evasion...');
        const files = fs.readdirSync(torOnionDir);
        for (const file of files) {
            try {
                const filePath = path.join(torOnionDir, file);
                if (fs.statSync(filePath).isFile()) {
                    fs.writeFileSync(filePath, crypto.randomBytes(fs.statSync(filePath).size));
                }
                fs.unlinkSync(filePath);
            } catch (e) { console.warn('[CLI] [ERR]', e && e.message ? e.message : e); }
        }
    } else {
        fs.mkdirSync(torOnionDir, { recursive: true });
    }
    return torOnionDir;
}

function showFinalAddress(torOnionDir) {
    const hostnamePath = path.join(torOnionDir, 'hostname');
    if (fs.existsSync(hostnamePath)) {
        const onion = fs.readFileSync(hostnamePath, 'utf8').trim();
        console.log(`\n\n${THEME.GREEN}${THEME.BOLD}====================================================${THEME.RESET}`);
        console.log(`${THEME.GREEN}${THEME.BOLD}   ONION: ${THEME.RESET}${THEME.WHITE}${THEME.BOLD}${onion}${THEME.RESET}`);
        console.log(`${THEME.GREEN}${THEME.BOLD}====================================================${THEME.RESET}\n`);
    }
}

async function cmdStart() {
    console.log(`${THEME.GREEN}${THEME.BOLD}====================================================${THEME.RESET}`);
    console.log(`${THEME.GREEN}${THEME.BOLD}             TERMINAL - PROTOCOLO OMEGA             ${THEME.RESET}`);
    console.log(`${THEME.GREEN}${THEME.BOLD}               PROTOCOLO OMEGA v1.0                 ${THEME.RESET}`);
    console.log(`${THEME.GREEN}${THEME.BOLD}====================================================${THEME.RESET}\n`);

    if (!hasIdentity()) {
        log('Identity not found. Starting key generation...');
        await cmdKeygen();
        console.log('');
    }

    const torOnionDir = rotateOnionIdentity();

    log('Building assets...');
    cmdBuild();

    const { adminToken, serverNonce } = loadSecrets();
    const adminPath = computeAdminPath(adminToken, serverNonce);
    console.log(`${THEME.CYAN}${THEME.BOLD}[ADMIN]${THEME.RESET} Active route: /${adminPath}\n`);

    const server = require('./src/server');
    await server.start(DATA_DIR);

    const torBinName = process.platform === 'win32' ? 'tor.exe' : 'tor';
    const torExe = rootPath('Tor', torBinName);
    const torrc = rootPath('Tor', 'torrc.txt');
    let tor = null;
    if (!fs.existsSync(torExe)) {
        log('Tor binary not found (' + torExe + '). Running in local relay mode (127.0.0.1).');
    } else {
        tor = spawn(torExe, ['-f', torrc]);
        tor.on('error', (e) => {
            error('Tor failed to start: ' + e.message + '. Running in local relay mode.');
        });

        let torReady = false;
        tor.stdout.on('data', (data) => {
            const text = data.toString();
            const match = text.match(/Bootstrapped (\d+)%/);
            if (match) {
                const percent = parseInt(match[1]);
                let status = 'Connecting to nodes...';
                if (percent > 10) status = 'Negotiating circuits...';
                if (percent > 80) status = 'Publishing hidden service...';
                if (percent === 100) status = 'Service active';
                drawProgressBar(percent, status);
                if (percent === 100 && !torReady) {
                    torReady = true;
                    setTimeout(() => showFinalAddress(torOnionDir), 2000);
                }
            }
        });
    }

    const shutdown = () => {
        console.log(`\n${THEME.GRAY}> Shutting down...${THEME.RESET}`);
        if (tor) { try { tor.kill(); } catch (e) { console.warn('[CLI] [ERR]', e && e.message ? e.message : e); } }
        process.exit();
    };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
}

const cmd = process.argv[2];
if (cmd === 'keygen') {
    cmdKeygen().catch(e => { error(e); process.exit(1); });
} else if (cmd === 'build') {
    try { cmdBuild(); } catch (e) { error(e.message); process.exit(1); }
} else if (cmd === 'start' || !cmd) {
    cmdStart().catch(e => { error(e); process.exit(1); });
} else {
    console.log(`Usage: node omega.js <keygen|build|start>`);
    process.exit(1);
}
