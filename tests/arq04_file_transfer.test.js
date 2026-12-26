'use strict';
const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const vm = require('vm');
const { spawn } = require('child_process');
const WebSocket = require('ws');
const { webcrypto } = crypto;

function makeStrictFrame(obj) {
    const bytes = Buffer.from(JSON.stringify(obj), 'utf8');
    const frame = Buffer.alloc(4096);
    crypto.randomFillSync(frame);
    frame.writeUInt32LE(bytes.length, 0);
    bytes.copy(frame, 4);
    return frame;
}
function parseStrictFrame(buf) {
    const len = buf.readUInt32LE(0);
    if (len === 0) return null;
    return JSON.parse(buf.subarray(4, 4 + len).toString('utf8'));
}
function solvePoW(challenge, difficulty) {
    let nonce = 0;
    while (true) {
        const hex = nonce.toString(16);
        const hash = crypto.createHash('sha256').update(hex + challenge).digest();
        let zeroBits = 0;
        for (const byte of hash) {
            if (byte === 0) zeroBits += 8;
            else { let b = byte; while ((b & 0x80) === 0) { zeroBits++; b <<= 1; } break; }
            if (zeroBits >= difficulty) break;
        }
        if (zeroBits >= difficulty) return hex;
        nonce++;
    }
}

function connectWs(port) {
    return new Promise((resolve, reject) => {
        const ws = new WebSocket(`ws://127.0.0.1:${port}`);
        const queue = [];
        const waiters = [];
        ws.on('message', (data) => {
            const msg = parseStrictFrame(Buffer.from(data));
            if (!msg) return;
            if (waiters.length) waiters.shift()(msg);
            else queue.push(msg);
        });
        ws.nextMsg = (timeoutMs = 5000) => {
            if (queue.length) return Promise.resolve(queue.shift());
            return new Promise((res, rej) => {
                const t = setTimeout(() => {
                    const idx = waiters.indexOf(onMsg);
                    if (idx !== -1) waiters.splice(idx, 1);
                    rej(new Error(`Timeout waiting for WS message (${timeoutMs}ms)`));
                }, timeoutMs);
                const onMsg = (m) => { clearTimeout(t); res(m); };
                waiters.push(onMsg);
            });
        };
        ws.sendObj = (o) => ws.send(makeStrictFrame(o));
        ws.once('open', () => resolve(ws));
        ws.once('error', reject);
    });
}

async function authAdmin(port, privateKeyPem) {
    const ws = await connectWs(port);
    ws.sendObj({ type: 'HANDSHAKE', sessionId: crypto.randomBytes(16).toString('hex') });
    assert.strictEqual((await ws.nextMsg()).type, 'HANDSHAKE_ACK');
    ws.sendObj({ type: 'REQ_POW' });
    const pow = await ws.nextMsg();
    ws.sendObj({ type: 'REQ_CHALLENGE', powNonce: solvePoW(pow.challenge, pow.difficulty) });
    const chal = await ws.nextMsg();
    const sig = crypto.sign('sha256', Buffer.from('OMEGA_ADMIN_AUTH:' + chal.nonce), {
        key: privateKeyPem, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32
    }).toString('base64');
    ws.sendObj({ type: 'ADMIN_AUTH', signature: sig });
    return ws;
}

async function testWorkerTransferIdAndCleanup() {
    const workerSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'omega-worker.js'), 'utf8');
    const posted = [];
    const sandbox = {
        console,
        crypto: webcrypto,
        TextEncoder,
        TextDecoder,
        Uint8Array,
        ArrayBuffer,
        JSON,
        Date,
        Promise,
        setTimeout,
        btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
        atob: (s) => Buffer.from(s, 'base64').toString('binary'),
        require: (p) => require(path.resolve(__dirname, '..', 'src', p)),
        self: { postMessage(msg) { posted.push(msg); } }
    };
    vm.createContext(sandbox);
    vm.runInContext(workerSrc, sandbox);

    const aesKey = await webcrypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    vm.runInContext(`currentSessionId = 'sid-arq04'; sessionKeys = { c2aKey: aesKey, a2cKey: aesKey, fileKey: aesKey }; initResolver();`, Object.assign(sandbox, { aesKey }));

    async function makeChunkPayload(buf, transferId, chunkIndex, totalChunks, filename) {
        const iv = crypto.randomBytes(12);
        const additionalData = new TextEncoder().encode(`${transferId}:${chunkIndex}:${totalChunks}:${filename}`);
        const ct = new Uint8Array(await webcrypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData }, aesKey, buf));
        return Array.from(Buffer.concat([iv, Buffer.from(ct)]));
    }

    const t1 = crypto.randomBytes(16).toString('hex');
    await sandbox.self.onmessage({ data: { type: 'DECRYPT_FILE_CHUNK', transferId: t1, filename: 'report.zip', chunkIndex: 0, totalChunks: 2, payload: await makeChunkPayload(Buffer.from('AAA'), t1, 0, 2, 'report.zip') } });
    await sandbox.self.onmessage({ data: { type: 'DECRYPT_FILE_CHUNK', transferId: t1, filename: 'report.zip', chunkIndex: 1, totalChunks: 2, payload: await makeChunkPayload(Buffer.from('BBB'), t1, 1, 2, 'report.zip') } });

    const t2 = crypto.randomBytes(16).toString('hex');
    await sandbox.self.onmessage({ data: { type: 'DECRYPT_FILE_CHUNK', transferId: t2, filename: 'report.zip', chunkIndex: 0, totalChunks: 2, payload: await makeChunkPayload(Buffer.from('CCC'), t2, 0, 2, 'report.zip') } });
    await sandbox.self.onmessage({ data: { type: 'DECRYPT_FILE_CHUNK', transferId: t2, filename: 'report.zip', chunkIndex: 1, totalChunks: 2, payload: await makeChunkPayload(Buffer.from('DDD'), t2, 1, 2, 'report.zip') } });

    const results = posted.filter(m => m.type === 'DECRYPT_FILE_CHUNK_RESULT');
    assert.strictEqual(results.length, 4, 'All 4 chunks across both transfers of report.zip must succeed');
    assert.strictEqual(posted.filter(m => m.type === 'ERROR').length, 0, 'Zero CHUNK_REPLAY errors expected');
    assert.strictEqual(Object.keys(vm.runInContext('fileChunkCounters', sandbox)).length, 0, 'fileChunkCounters must clean up after final chunk');

    const ivMsg = crypto.randomBytes(12);
    const plainMsg = Buffer.from(JSON.stringify({ p: JSON.stringify({ text: 'hello operator' }), c: 1, t: Date.now() }));
    const msgAad = new TextEncoder().encode('sid-arq04:a2c:SERVER_MSG');
    const ctMsg = new Uint8Array(await webcrypto.subtle.encrypt({ name: 'AES-GCM', iv: ivMsg, additionalData: msgAad }, aesKey, plainMsg));
    await sandbox.self.onmessage({ data: { type: 'DECRYPT_MSG', payload: Array.from(Buffer.concat([ivMsg, Buffer.from(ctMsg)])), isHistory: false } });
    const msgRes = posted.find(m => m.type === 'DECRYPT_MSG_RESULT');
    assert.ok(msgRes && JSON.parse(msgRes.payload).text === 'hello operator', 'DECRYPT_MSG must decrypt operator text without file AAD');

    console.log('[PASS] Test 1: Same filename re-sent twice with distinct transferIds succeeds and cleans up counters');
}

function testStripExifAndUiContracts() {
    const adminHtml = fs.readFileSync(path.join(__dirname, '..', 'src', 'admin.html'), 'utf8');
    const adminSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'admin-client.js'), 'utf8');
    const clientSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'client.js'), 'utf8');

    assert.ok(adminHtml.includes('accept=".zip,.jpg,.jpeg"'), 'admin.html must accept .zip,.jpg,.jpeg');
    assert.ok(adminHtml.includes('id="send-zip-btn" disabled'), '#send-zip-btn must start disabled in Broadcast mode');
    assert.ok(!clientSrc.includes('a.click();\n        URL.revokeObjectURL(url);'), 'handleFileDownload must NOT revoke Blob URL synchronously on click');
    assert.ok(clientSrc.includes("appendSystemMessage('CRYPTO/TRANSFER ERROR: ' + data.error)"), 'client.js must surface post-init Worker errors in UI');

    const match = adminSrc.match(/function stripExifData\(arrayBuffer\) \{[\s\S]*?\n\}/);
    assert.ok(match, 'stripExifData must exist');
    const sandbox = { DataView, Uint8Array };
    vm.createContext(sandbox);
    vm.runInContext(match[0], sandbox);

    const badJpeg = new Uint8Array([0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x00, 0xFF, 0xD9]).buffer;
    const out = sandbox.stripExifData(badJpeg);
    assert.ok(out instanceof ArrayBuffer, 'stripExifData must terminate cleanly on malformed JPEG segLen=0');
    console.log('[PASS] Test 2: UI contracts, deferred Blob revocation, Worker error surfacing & malformed JPEG guard verified');
}

async function testLargeFileTransferAndRateLimits() {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'omega-arq04-'));
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });
    fs.writeFileSync(path.join(tmpDir, 'master_public.pem'), publicKey);
    fs.writeFileSync(path.join(tmpDir, 'server_secrets.json'), JSON.stringify({
        version: 1,
        adminSalt: crypto.randomBytes(32).toString('hex'),
        adminSecret: crypto.randomBytes(32).toString('hex'),
        serverNonce: crypto.randomBytes(32).toString('hex')
    }));

    const PORT = 3494;
    const srv = spawn(process.execPath, [path.join(__dirname, '..', 'src', 'server.js')], {
        env: { ...process.env, PORT: String(PORT), OMEGA_DATA_DIR: tmpDir },
        stdio: ['ignore', 'pipe', 'pipe']
    });
    await new Promise((resolve, reject) => {
        const t = setTimeout(() => reject(new Error('Server start timeout')), 5000);
        srv.stdout.on('data', (d) => { if (d.toString().includes('OMEGA Secure Relay started')) { clearTimeout(t); resolve(); } });
        srv.on('exit', (code) => { clearTimeout(t); reject(new Error('Server exited early: ' + code)); });
    });

    try {
        const admin = await authAdmin(PORT, privateKey);
        const clientSid = crypto.randomBytes(16).toString('hex');
        const client = await connectWs(PORT);
        client.sendObj({ type: 'HANDSHAKE', sessionId: clientSid });
        assert.strictEqual((await client.nextMsg()).type, 'HANDSHAKE_ACK');
        client.sendObj({ type: 'ECDH_EXCHANGE', publicKey: crypto.randomBytes(65).toString('hex') });
        await admin.nextMsg();

        const CHUNK_SIZE = 2048;
        const original = crypto.randomBytes(512 * 1024);
        const expectedSha = crypto.createHash('sha256').update(original).digest('hex');
        const totalChunks = original.length / CHUNK_SIZE;
        const transferId = crypto.randomBytes(16).toString('hex');

        let adminClosed = false;
        admin.on('close', () => { adminClosed = true; });

        const receivedChunks = new Array(totalChunks);
        let receivedCount = 0;
        const recvDone = new Promise((resolve, reject) => {
            const t = setTimeout(() => reject(new Error(`Only received ${receivedCount}/${totalChunks} chunks`)), 8000);
            const pump = async () => {
                while (receivedCount < totalChunks) {
                    const msg = await client.nextMsg(5000);
                    if (msg.type === 'NEW_MESSAGE' && msg.data?.content?.type === 'FILE_CHUNK') {
                        const c = msg.data.content;
                        assert.strictEqual(c.transferId, transferId);
                        receivedChunks[c.chunkIndex] = Buffer.from(c.encData, 'base64');
                        receivedCount++;
                    }
                }
                clearTimeout(t);
                resolve();
            };
            pump().catch(reject);
        });

        admin.sendObj({ type: 'FILE_META', transferId, targetSession: clientSid, filename: 'big.zip', totalChunks, fileSize: original.length });
        for (let i = 0; i < totalChunks; i++) {
            const slice = original.subarray(i * CHUNK_SIZE, (i + 1) * CHUNK_SIZE);
            admin.sendObj({ type: 'FILE_CHUNK', transferId, targetSession: clientSid, filename: 'big.zip', chunkIndex: i, totalChunks, encData: slice.toString('base64') });
        }

        await recvDone;
        assert.strictEqual(adminClosed, false, 'Admin must NOT be disconnected during 512KB (256-chunk) transfer');
        const rebuilt = Buffer.concat(receivedChunks);
        const actualSha = crypto.createHash('sha256').update(rebuilt).digest('hex');
        assert.strictEqual(actualSha, expectedSha, 'Reconstructed 512KB file SHA-256 must match 100%');
        console.log(`[PASS] Test 3: 512KB (256 chunks) transferred with 100% SHA-256 integrity and admin stayed OPEN`);

        const spammer = await connectWs(PORT);
        const spamClose = new Promise((resolve, reject) => {
            const t = setTimeout(() => reject(new Error('Non-admin spammer was not rate-limited')), 3000);
            spammer.once('close', (code) => { clearTimeout(t); resolve(code); });
        });
        spammer.sendObj({ type: 'HANDSHAKE', sessionId: crypto.randomBytes(16).toString('hex') });
        for (let i = 0; i < 55; i++) {
            if (spammer.readyState === WebSocket.OPEN) spammer.sendObj({ type: 'REQ_POW' });
        }
        const closeCode = await spamClose;
        assert.strictEqual(closeCode, 1008, 'Non-admin exceeding 50 frames must still be closed with 1008');
        console.log('[PASS] Test 4: Non-admin MSG_RATE_LIMIT (50/10s) remains strictly enforced');

        client.close();
        admin.close();
    } finally {
        srv.kill('SIGTERM');
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
}

(async () => {
    await testWorkerTransferIdAndCleanup();
    testStripExifAndUiContracts();
    await testLargeFileTransferAndRateLimits();
    console.log('ALL ARQ-04 TESTS PASSED (4/4).');
})().catch((err) => {
    console.error('ARQ-04 TEST FAILED:', err);
    process.exit(1);
});
