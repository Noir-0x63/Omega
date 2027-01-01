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
    const ecdhSecretAdmin = new Uint8Array(crypto.randomBytes(32));
    const ecdhSecretWorker = new Uint8Array(ecdhSecretAdmin);

    const adminKeys = await adminSb.deriveKeys(token, sid, ecdhSecretAdmin);
    assert.ok(ecdhSecretAdmin.every(b => b === 0), 'AUD-06: deriveSessionKeys must zero raw ECDH secret bytes');
    const workerKeys = await workerSb.deriveKeys(token, sid, ecdhSecretWorker);
    assert.ok(ecdhSecretWorker.every(b => b === 0), 'AUD-06: worker deriveSessionKeys must zero raw ECDH secret bytes');

    vm.runInContext('currentSessionId = sid; sessionKeys = workerKeys; initResolver();', Object.assign(workerSb, { sid, workerKeys }));
    const userObj = { name: 'ALICE', keys: adminKeys, sendCounter: 0, receiveCounter: 0 };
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

    // AUD-01: Reflection attack — feeding client's own c2a ciphertext back into DECRYPT_MSG MUST FAIL
    workerPosted.length = 0;
    await workerSb.self.onmessage({ data: { type: 'DECRYPT_MSG', payload: Array.from(Buffer.from(encRes.payload, 'base64')), isHistory: false } });
    assert.strictEqual(workerPosted.filter(m => m.type === 'DECRYPT_MSG_RESULT').length, 0, 'AUD-01: Reflected c2a ciphertext must NOT decrypt as a2c');
    assert.strictEqual(workerPosted.filter(m => m.type === 'ERROR').length, 1, 'AUD-01: Reflected ciphertext must emit ERROR');

    const c2aAad = new TextEncoder().encode(`${sid}:c2a:ASYNC_MSG`);
    const adminDecBuf = await adminSb.decryptAesGcm(new Uint8Array(Buffer.from(encRes.payload, 'base64')), adminKeys.c2aKey, c2aAad);
    const adminDecObj = JSON.parse(new TextDecoder().decode(adminDecBuf));
    assert.strictEqual(JSON.parse(adminDecObj.p).text, 'client-to-operator-real-e2ee');

    console.log('[PASS] E2E-1: Real admin-client <-> Real omega-worker directional E2EE + reflection/replay/zeroize');
}

async function testRealFileTransferAndAadTampering() {
    const sentFrames = [];
    const { sandbox: adminSb } = loadAdminSandbox(sentFrames);
    const workerPosted = [];
    const workerSb = loadWorkerSandbox(workerPosted);

    const aesKey = await webcrypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    vm.runInContext('currentSessionId = "sid-file"; sessionKeys = { c2aKey: aesKey, a2cKey: aesKey, fileKey: aesKey }; initResolver();', Object.assign(workerSb, { aesKey }));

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

    // AUD-02: Replaying chunk 0 of an already-completed transferId MUST be rejected with TRANSFER_REPLAY
    workerPosted.length = 0;
    await workerSb.self.onmessage({
        data: {
            type: 'DECRYPT_FILE_CHUNK',
            transferId: chunks[0].transferId,
            filename: chunks[0].filename,
            chunkIndex: chunks[0].chunkIndex,
            totalChunks: chunks[0].totalChunks,
            payload: Array.from(Buffer.from(chunks[0].encData, 'base64'))
        }
    });
    assert.strictEqual(workerPosted.filter(m => m.type === 'DECRYPT_FILE_CHUNK_RESULT').length, 0, 'AUD-02: Completed transfer replay must NOT decrypt');
    assert.strictEqual(workerPosted.find(m => m.type === 'ERROR')?.error, 'TRANSFER_REPLAY', 'AUD-02: Must emit TRANSFER_REPLAY');

    console.log('[PASS] E2E-2: Real sendFileToUser <-> Real omega-worker + AAD tampering + transfer replay rejection');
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
        assert.strictEqual(headers['strict-transport-security'], undefined, 'AUD-10: HSTS must not be sent over plain local HTTP');

        // AUD-08: Root admin assets must return 404 without rotating token
        for (const p of ['/admin-client.js', '/admin-sw.js']) {
            const code = await new Promise((resolve, reject) => {
                http.get(`http://127.0.0.1:${port}${p}`, (res) => { res.resume(); resolve(res.statusCode); }).on('error', reject);
            });
            assert.strictEqual(code, 404, `AUD-08: ${p} must return 404 without token`);
        }

        // AUD-03: Foreign Origin header on WebSocket upgrade must be rejected with 403
        const foreignRejected = await new Promise((resolve) => {
            const ws = new WebSocket(`ws://127.0.0.1:${port}/`, { headers: { Origin: 'http://evil.example' } });
            ws.on('unexpected-response', (_req, res) => { res.resume(); resolve(res.statusCode === 403); });
            ws.on('open', () => { ws.close(); resolve(false); });
            ws.on('error', () => {});
        });
        assert.strictEqual(foreignRejected, true, 'AUD-03: Foreign Origin upgrade must be rejected with 403');

        // AUD-07: Fail-fast when server_secrets.json is missing
        const emptyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'omega-empty-'));
        const failFastExit = await new Promise((resolve) => {
            const s2 = spawn(process.execPath, [path.join(__dirname, '..', 'src', 'server.js')], {
                env: { ...process.env, PORT: String(port + 1), OMEGA_DATA_DIR: emptyDir },
                stdio: 'ignore'
            });
            s2.on('exit', (code) => resolve(code));
        });
        fs.rmSync(emptyDir, { recursive: true, force: true });
        assert.notStrictEqual(failFastExit, 0, 'AUD-07: server.js must exit non-zero when server_secrets.json is missing');

        console.log('[PASS] E2E-4: Live HTTP CSP, root admin-asset 404, Origin 403, and fail-fast verified');
    } finally {
        srv.kill('SIGTERM');
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
}

async function testOm01InitWindowAndOm02EcdhRateLimit() {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'omega-om0102-'));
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
    const port = 35100 + Math.floor(Math.random() * 500);
    const srv = spawn(process.execPath, [path.join(__dirname, '..', 'src', 'server.js')], {
        env: { ...process.env, PORT: String(port), OMEGA_DATA_DIR: tmpDir, OMEGA_INIT_WINDOW_MS: '400', OMEGA_ECDH_GLOBAL_LIMIT: '3' },
        stdio: ['ignore', 'pipe', 'pipe']
    });
    const sendFrame = (ws, obj) => {
        const b = Buffer.from(JSON.stringify(obj), 'utf8');
        const f = Buffer.alloc(4096);
        f.writeUInt32LE(b.length, 0);
        b.copy(f, 4);
        ws.send(f);
    };
    try {
        await new Promise((resolve, reject) => {
            const t = setTimeout(() => reject(new Error('server start timeout')), 5000);
            srv.stdout.on('data', (d) => { if (d.toString().includes('OMEGA Secure Relay started')) { clearTimeout(t); resolve(); } });
            srv.on('exit', (c) => { clearTimeout(t); reject(new Error('server exited ' + c)); });
        });

        // OM-01: HANDSHAKE + ECDH_EXCHANGE without INIT must close with 1008 NO_INIT
        const om01Close = await new Promise((resolve, reject) => {
            const ws = new WebSocket(`ws://127.0.0.1:${port}/`);
            const t = setTimeout(() => reject(new Error('OM-01 timeout')), 3000);
            ws.on('open', () => {
                sendFrame(ws, { type: 'HANDSHAKE', sessionId: crypto.randomBytes(16).toString('hex') });
            });
            ws.once('message', () => {
                sendFrame(ws, { type: 'ECDH_EXCHANGE', publicKey: crypto.randomBytes(32).toString('hex') });
            });
            ws.on('close', (code, reason) => { clearTimeout(t); resolve({ code, reason: reason.toString() }); });
        });
        assert.strictEqual(om01Close.code, 1008);
        assert.strictEqual(om01Close.reason, 'NO_INIT', `OM-01: expected NO_INIT, got ${om01Close.reason}`);

        // OM-02: Flooding ECDH_EXCHANGE across fresh sessionIds must trigger 1008 ECDH_RATE_LIMIT
        let gotRateLimit = false;
        for (let i = 0; i < 4; i++) {
            const res = await new Promise((resolve) => {
                const ws = new WebSocket(`ws://127.0.0.1:${port}/`);
                ws.on('open', () => sendFrame(ws, { type: 'HANDSHAKE', sessionId: crypto.randomBytes(16).toString('hex') }));
                ws.once('message', () => sendFrame(ws, { type: 'ECDH_EXCHANGE', publicKey: crypto.randomBytes(32).toString('hex') }));
                ws.on('close', (code, reason) => resolve({ code, reason: reason.toString() }));
            });
            if (res.code === 1008 && res.reason === 'ECDH_RATE_LIMIT') { gotRateLimit = true; break; }
        }
        assert.strictEqual(gotRateLimit, true, 'OM-02: ECDH_EXCHANGE flood must hit 1008 ECDH_RATE_LIMIT');
        console.log('[PASS] E2E-5: OM-01 (NO_INIT timeout) and OM-02 (ECDH_RATE_LIMIT) verified');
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
        await testOm01InitWindowAndOm02EcdhRateLimit();
        console.log('ALL ADVERSARIAL E2E TESTS PASSED (5/5).');
    } catch (err) {
        console.error('ADVERSARIAL E2E TEST FAILED:', err);
        process.exit(1);
    }
})();
