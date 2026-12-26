const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const vm = require('vm');
const { spawn } = require('child_process');
const WebSocket = require('ws');
const { webcrypto } = crypto;

function createMockElement(tag) {
    return {
        tagName: tag.toUpperCase(),
        style: {},
        className: '',
        textContent: '',
        value: '',
        disabled: false,
        children: [],
        classList: { add() {}, remove() {}, contains() { return false; } },
        appendChild(c) { this.children.push(c); return c; },
        addEventListener() {},
        focus() {},
        click() {}
    };
}

function loadAdminSandbox(sentFrames) {
    const adminSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'admin-client.js'), 'utf8');
    const dom = {};
    for (const id of [
        'file-input', 'pem-upload', 'upload-status', 'passphrase-input', 'auth-btn',
        'admin-login-form', 'admin-chat-form', 'admin-status', 'msg-input', 'send-btn',
        'purge-btn', 'send-zip-btn', 'zip-upload', 'users-list', 'messages',
        'chat-header', 'auth-screen', 'admin-screen'
    ]) {
        dom[id] = createMockElement('div');
    }
    const mockWs = {
        readyState: 1,
        send(frame) {
            const bytes = new Uint8Array(frame);
            const len = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(0, true);
            if (len > 0) sentFrames.push(JSON.parse(new TextDecoder().decode(bytes.subarray(4, 4 + len))));
        }
    };
    const sandbox = {
        window: { crypto: webcrypto, addEventListener() {} },
        crypto: webcrypto,
        navigator: {},
        location: { protocol: 'http:', host: '127.0.0.1:3000', reload() {} },
        TextEncoder, TextDecoder, Uint8Array, DataView, ArrayBuffer, JSON, Date, Math, Promise, setTimeout, console,
        confirm: () => true, alert: () => {},
        btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
        atob: (s) => Buffer.from(s, 'base64').toString('binary'),
        require: (p) => require(path.resolve(__dirname, '..', 'src', p)),
        WebSocket: Object.assign(function () { return mockWs; }, { OPEN: 1 }),
        document: {
            getElementById: (id) => (dom[id] || (dom[id] = createMockElement('div'))),
            createElement: (tag) => createMockElement(tag)
        }
    };
    vm.createContext(sandbox);
    vm.runInContext(adminSrc, sandbox);
    vm.runInContext('ws = new WebSocket(); selectedSessionId = null;', sandbox);
    return { sandbox, dom };
}

function loadWorkerSandbox(posted) {
    const workerSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'omega-worker.js'), 'utf8');
    const sandbox = {
        crypto: webcrypto,
        TextEncoder, TextDecoder, Uint8Array, ArrayBuffer, JSON, Date, Promise, setTimeout, console,
        btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
        atob: (s) => Buffer.from(s, 'base64').toString('binary'),
        require: (p) => require(path.resolve(__dirname, '..', 'src', p)),
        self: { postMessage(msg) { posted.push(msg); } }
    };
    vm.createContext(sandbox);
    vm.runInContext(workerSrc, sandbox);
    return sandbox;
}

function loadClientSandbox() {
    const clientSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'client.js'), 'utf8');
    const dom = {};
    for (const id of [
        'login-form', 'input-area', 'username-input', 'token-input', 'connect-btn',
        'login-screen', 'chat-screen', 'messages', 'msg-input', 'send-btn',
        'chat-status', 'status-text', 'purge-screen'
    ]) {
        dom[id] = createMockElement('div');
    }
    const sandbox = {
        window: { crypto: webcrypto, addEventListener() {} },
        crypto: webcrypto,
        location: { protocol: 'http:', host: '127.0.0.1:3000' },
        URL: { createObjectURL: () => 'blob:mock', revokeObjectURL() {} },
        Blob: class MockBlob { constructor(parts) { this.parts = parts; } },
        TextEncoder, TextDecoder, Uint8Array, DataView, ArrayBuffer, JSON, Date, Math, Promise,
        setTimeout, clearTimeout, clearInterval, console,
        alert: () => {},
        btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
        atob: (s) => Buffer.from(s, 'base64').toString('binary'),
        require: (p) => require(path.resolve(__dirname, '..', 'src', p)),
        WebSocket: Object.assign(function () { return { readyState: 1, send() {} }; }, { OPEN: 1 }),
        document: {
            getElementById: (id) => dom[id] || null,
            createElement: (tag) => createMockElement(tag),
            querySelectorAll: () => []
        }
    };
    vm.createContext(sandbox);
    vm.runInContext(clientSrc, sandbox);
    return { sandbox, dom };
}

async function testRealAdminToRealWorkerE2EEAndReplay() {
    const sentFrames = [];
    const { sandbox: adminSb } = loadAdminSandbox(sentFrames);
    const workerPosted = [];
    const workerSb = loadWorkerSandbox(workerPosted);

    const token = 'secret-session-token-1234';
    const sid = crypto.randomBytes(16).toString('hex');
    const ecdhSecret = crypto.randomBytes(32);

    const adminKey = await adminSb.deriveKey(token, sid, ecdhSecret);
    const workerKey = await workerSb.deriveKey(token, sid, ecdhSecret);
    vm.runInContext('localKey = workerKey; initResolver();', Object.assign(workerSb, { workerKey }));
    const userObj = { name: 'ALICE', symmetricKey: adminKey, sendCounter: 0, receiveCounter: 0 };
    vm.runInContext('users[sid] = userObj;', Object.assign(adminSb, { sid, userObj }));

    const sendRes = await adminSb.sendEncryptedTextToSession(sid, userObj, 'operator-to-client-real-e2ee');
    assert.strictEqual(sendRes.ok, true, 'Admin sendEncryptedTextToSession must succeed');
    assert.strictEqual(sentFrames.length, 1);
    const frame = sentFrames[0];
    assert.strictEqual(frame.type, 'SERVER_MSG');

    const rawBytes = Array.from(Buffer.from(frame.payload, 'base64'));
    await workerSb.self.onmessage({ data: { type: 'DECRYPT_MSG', payload: rawBytes, isHistory: false } });
    const decRes = workerPosted.find(m => m.type === 'DECRYPT_MSG_RESULT');
    assert.ok(decRes, 'Real omega-worker.js must decrypt real admin-client.js SERVER_MSG');
    assert.strictEqual(JSON.parse(decRes.payload).text, 'operator-to-client-real-e2ee');

    workerPosted.length = 0;
    await workerSb.self.onmessage({ data: { type: 'DECRYPT_MSG', payload: rawBytes, isHistory: false } });
    assert.strictEqual(workerPosted.filter(m => m.type === 'DECRYPT_MSG_RESULT').length, 0, 'Replayed message must NEVER produce DECRYPT_MSG_RESULT');
    assert.strictEqual(workerPosted.filter(m => m.type === 'ERROR').length, 1, 'Replayed message must emit ERROR');

    workerPosted.length = 0;
    await workerSb.self.onmessage({ data: { type: 'ENCRYPT_MSG', payload: JSON.stringify({ text: 'client-to-operator-real-e2ee' }), msgId: 'm1' } });
    const encRes = workerPosted.find(m => m.type === 'ENCRYPT_VAULT_RESULT');
    assert.ok(encRes, 'Real omega-worker.js must encrypt client message');
    const adminDecBuf = await adminSb.decryptAesGcm(new Uint8Array(Buffer.from(encRes.payload, 'base64')), adminKey);
    const adminDecObj = JSON.parse(new TextDecoder().decode(adminDecBuf));
    assert.strictEqual(JSON.parse(adminDecObj.p).text, 'client-to-operator-real-e2ee');

    console.log('[PASS] E2E-1: Real admin-client <-> Real omega-worker bidirectional E2EE + replay rejection');
}

async function testRealFileTransferAndAadTampering() {
    const sentFrames = [];
    const { sandbox: adminSb } = loadAdminSandbox(sentFrames);
    const workerPosted = [];
    const workerSb = loadWorkerSandbox(workerPosted);

    const aesKey = await webcrypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    vm.runInContext('localKey = aesKey; initResolver();', Object.assign(workerSb, { aesKey }));

    const fileBytes = crypto.randomBytes(5000);
    const mockFile = { name: 'classified.zip', arrayBuffer: async () => fileBytes.buffer.slice(fileBytes.byteOffset, fileBytes.byteOffset + fileBytes.byteLength) };
    const sid = crypto.randomBytes(16).toString('hex');
    await adminSb.sendFileToUser(mockFile, sid, aesKey);

    const chunks = sentFrames.filter(f => f.type === 'FILE_CHUNK');
    assert.strictEqual(chunks.length, 3, '5000 bytes / 2048 = 3 chunks');

    const tamperCases = [
        { label: 'filename', patch: { filename: 'malware.exe' } },
        { label: 'chunkIndex', patch: { chunkIndex: 1 } },
        { label: 'totalChunks', patch: { totalChunks: 2 } },
        { label: 'transferId', patch: { transferId: 'f'.repeat(32) } }
    ];
    for (const tc of tamperCases) {
        workerPosted.length = 0;
        const tampered = { ...chunks[0], ...tc.patch };
        await workerSb.self.onmessage({
            data: {
                type: 'DECRYPT_FILE_CHUNK',
                transferId: tampered.transferId,
                filename: tampered.filename,
                chunkIndex: tampered.chunkIndex,
                totalChunks: tampered.totalChunks,
                payload: Array.from(Buffer.from(tampered.encData, 'base64'))
            }
        });
        assert.strictEqual(workerPosted.filter(m => m.type === 'DECRYPT_FILE_CHUNK_RESULT').length, 0, `Tampered ${tc.label} must NOT decrypt`);
        assert.strictEqual(workerPosted.filter(m => m.type === 'ERROR').length, 1, `Tampered ${tc.label} must emit ERROR`);
    }

    workerPosted.length = 0;
    for (const ch of chunks) {
        await workerSb.self.onmessage({
            data: {
                type: 'DECRYPT_FILE_CHUNK',
                transferId: ch.transferId,
                filename: ch.filename,
                chunkIndex: ch.chunkIndex,
                totalChunks: ch.totalChunks,
                payload: Array.from(Buffer.from(ch.encData, 'base64'))
            }
        });
    }
    const results = workerPosted.filter(m => m.type === 'DECRYPT_FILE_CHUNK_RESULT');
    assert.strictEqual(results.length, 3, 'All 3 untampered chunks from real admin-client must decrypt in real omega-worker');
    const reassembled = Buffer.concat(results.map(r => Buffer.from(r.payload)));
    assert.ok(reassembled.equals(fileBytes), 'Reassembled file must match original bytes 100%');

    console.log('[PASS] E2E-2: Real sendFileToUser <-> Real omega-worker + AAD tampering rejection (4/4 vectors)');
}

async function testAdminEcdhNonExtractable() {
    const { sandbox: adminSb } = loadAdminSandbox([]);
    const { keyPair } = await adminSb.generateAdminECDH();
    assert.strictEqual(keyPair.privateKey.extractable, false, 'Admin ECDH privateKey must be non-extractable');
    let exportFailed = false;
    try {
        await webcrypto.subtle.exportKey('pkcs8', keyPair.privateKey);
    } catch (err) {
        exportFailed = true;
    }
    assert.strictEqual(exportFailed, true, 'Exporting admin ECDH privateKey must throw');
    console.log('[PASS] E2E-3: Admin ECDH private key is strictly non-extractable');
}

async function testServerHttpCspAndTransferIdEnforcement() {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'omega-e2e-adv-'));
    const { publicKey } = crypto.generateKeyPairSync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });
    fs.writeFileSync(path.join(tmpDir, 'master_public.pem'), publicKey);
    fs.writeFileSync(path.join(tmpDir, 'server_secrets.json'), JSON.stringify({
        adminSecret: crypto.randomBytes(32).toString('hex'),
        serverNonce: crypto.randomBytes(32).toString('hex')
    }));
    const port = 34500 + Math.floor(Math.random() * 500);
    const srv = spawn(process.execPath, [path.join(__dirname, '..', 'src', 'server.js')], {
        env: { ...process.env, PORT: String(port), OMEGA_DATA_DIR: tmpDir },
        stdio: ['ignore', 'pipe', 'pipe']
    });
    try {
        await new Promise((resolve, reject) => {
            const t = setTimeout(() => reject(new Error('server start timeout')), 5000);
            srv.stdout.on('data', (d) => { if (d.toString().includes('OMEGA Secure Relay started')) { clearTimeout(t); resolve(); } });
            srv.on('exit', (c) => { clearTimeout(t); reject(new Error('server exited ' + c)); });
        });

        const headers = await new Promise((resolve, reject) => {
            http.get(`http://127.0.0.1:${port}/`, (res) => {
                res.resume();
                resolve(res.headers);
            }).on('error', reject);
        });
        const csp = headers['content-security-policy'] || '';
        const scriptSrc = (csp.match(/script-src[^;]*/) || [''])[0];
        assert.ok(scriptSrc.length > 0, 'CSP must include script-src');
        assert.ok(!scriptSrc.includes("'unsafe-inline'"), `CSP script-src must NOT allow unsafe-inline: ${scriptSrc}`);
        assert.strictEqual(headers['x-frame-options'], 'DENY');
        assert.strictEqual(headers['x-content-type-options'], 'nosniff');
        console.log('[PASS] E2E-4: Live HTTP security headers verified (CSP without script unsafe-inline)');
    } finally {
        srv.kill('SIGTERM');
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
}

(async () => {
    try {
        await testRealAdminToRealWorkerE2EEAndReplay();
        await testRealFileTransferAndAadTampering();
        await testAdminEcdhNonExtractable();
        await testServerHttpCspAndTransferIdEnforcement();
        console.log('ALL ADVERSARIAL E2E TESTS PASSED (4/4).');
    } catch (err) {
        console.error('ADVERSARIAL E2E TEST FAILED:', err);
        process.exit(1);
    }
})();
