'use strict';
const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const WebSocket = require('ws');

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
            else {
                let b = byte;
                while ((b & 0x80) === 0) { zeroBits++; b <<= 1; }
                break;
            }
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
    const sid = crypto.randomBytes(16).toString('hex');
    ws.sendObj({ type: 'HANDSHAKE', sessionId: sid });
    const ack = await ws.nextMsg();
    assert.strictEqual(ack.type, 'HANDSHAKE_ACK');
    ws.sendObj({ type: 'REQ_POW' });
    const pow = await ws.nextMsg();
    assert.strictEqual(pow.type, 'POW_CHALLENGE');
    const nonce = solvePoW(pow.challenge, pow.difficulty);
    ws.sendObj({ type: 'REQ_CHALLENGE', powNonce: nonce });
    const authChal = await ws.nextMsg();
    assert.strictEqual(authChal.type, 'AUTH_CHALLENGE');
    const sig = crypto.sign(
        'sha256',
        Buffer.from('OMEGA_ADMIN_AUTH:' + authChal.nonce),
        { key: privateKeyPem, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }
    ).toString('base64');
    ws.sendObj({ type: 'ADMIN_AUTH', signature: sig });
    return ws;
}

async function run() {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'omega-arq01-'));
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });
    fs.writeFileSync(path.join(tmpDir, 'master_public.pem'), publicKey);
    fs.writeFileSync(path.join(tmpDir, 'server_secrets.enc'), JSON.stringify({
        version: 1,
        adminSalt: crypto.randomBytes(32).toString('hex'),
        adminSecret: crypto.randomBytes(32).toString('hex'),
        serverNonce: crypto.randomBytes(32).toString('hex')
    }));

    const PORT = 3491;
    const ECDH_WIN = 800;
    const srv = spawn(process.execPath, [path.join(__dirname, '..', 'src', 'server.js')], {
        env: { ...process.env, PORT: String(PORT), OMEGA_DATA_DIR: tmpDir, OMEGA_ECDH_WINDOW_MS: String(ECDH_WIN) },
        stdio: ['ignore', 'pipe', 'pipe']
    });

    await new Promise((resolve, reject) => {
        const t = setTimeout(() => reject(new Error('Server start timeout')), 5000);
        srv.stdout.on('data', (d) => {
            if (d.toString().includes('OMEGA Secure Relay started')) { clearTimeout(t); resolve(); }
        });
        srv.on('exit', (code) => { clearTimeout(t); reject(new Error('Server exited early: ' + code)); });
    });

    try {
        // Test 1: Admin survives > 3x ECDH_WINDOW_MS without NO_ECDH close
        const admin1 = await authAdmin(PORT, privateKey);
        let admin1Closed = false;
        admin1.on('close', () => { admin1Closed = true; });
        await new Promise(r => setTimeout(r, ECDH_WIN * 3 + 200));
        assert.strictEqual(admin1Closed, false, 'Admin socket must NOT close after 3x ECDH_WINDOW_MS');
        assert.strictEqual(admin1.readyState, WebSocket.OPEN);
        console.log('[PASS] Test 1: Admin survives > 3x ECDH_WINDOW_MS');

        // Test 2: Regression — idle non-admin client without ECDH is still closed with 1008 NO_ECDH
        const idleClient = await connectWs(PORT);
        idleClient.sendObj({ type: 'HANDSHAKE', sessionId: crypto.randomBytes(16).toString('hex') });
        await idleClient.nextMsg(); // HANDSHAKE_ACK
        const idleClose = await new Promise((resolve, reject) => {
            const t = setTimeout(() => reject(new Error('Idle client was not closed')), ECDH_WIN + 1200);
            idleClient.once('close', (code, reason) => { clearTimeout(t); resolve({ code, reason: reason.toString() }); });
        });
        assert.strictEqual(idleClose.code, 1008);
        assert.strictEqual(idleClose.reason, 'NO_ECDH');
        console.log('[PASS] Test 2: Non-admin client without ECDH still closed with 1008 NO_ECDH');

        // Test 3: Client disconnect emits SESSION_CLOSED to admin in < 500ms
        const clientSid = crypto.randomBytes(16).toString('hex');
        const c1 = await connectWs(PORT);
        c1.sendObj({ type: 'HANDSHAKE', sessionId: clientSid });
        assert.strictEqual((await c1.nextMsg()).type, 'HANDSHAKE_ACK');
        const fakePub = crypto.randomBytes(65).toString('hex');
        c1.sendObj({ type: 'ECDH_EXCHANGE', publicKey: fakePub });
        const relayed = await admin1.nextMsg();
        assert.strictEqual(relayed.type, 'ECDH_EXCHANGE');
        assert.strictEqual(relayed.sessionId, clientSid);

        const t0 = Date.now();
        c1.close();
        const closedEvt = await admin1.nextMsg(500);
        const elapsed = Date.now() - t0;
        assert.strictEqual(closedEvt.type, 'SESSION_CLOSED');
        assert.strictEqual(closedEvt.sessionId, clientSid);
        assert.strictEqual(closedEvt.reason, 'DISCONNECTED');
        assert.ok(elapsed < 500, `Expected < 500ms, got ${elapsed}ms`);
        console.log(`[PASS] Test 3: Single-socket client close emits SESSION_CLOSED in ${elapsed}ms`);

        // Test 4: Edge case MAX_CONN_PER_ID = 2 — closing 1st socket does NOT emit SESSION_CLOSED; closing 2nd DOES
        const multiSid = crypto.randomBytes(16).toString('hex');
        const m1 = await connectWs(PORT);
        m1.sendObj({ type: 'HANDSHAKE', sessionId: multiSid });
        await m1.nextMsg();
        const mPub = crypto.randomBytes(65).toString('hex');
        m1.sendObj({ type: 'ECDH_EXCHANGE', publicKey: mPub });
        await admin1.nextMsg(); // ECDH_EXCHANGE

        const m2 = await connectWs(PORT);
        m2.sendObj({ type: 'HANDSHAKE', sessionId: multiSid });
        await m2.nextMsg();

        m1.close();
        let prematureClosed = false;
        try {
            const msg = await admin1.nextMsg(300);
            if (msg.type === 'SESSION_CLOSED') prematureClosed = true;
        } catch (_) { /* expected timeout: no SESSION_CLOSED yet */ }
        assert.strictEqual(prematureClosed, false, 'Closing 1 of 2 sockets must NOT emit SESSION_CLOSED');

        m2.close();
        const multiClosedEvt = await admin1.nextMsg(500);
        assert.strictEqual(multiClosedEvt.type, 'SESSION_CLOSED');
        assert.strictEqual(multiClosedEvt.sessionId, multiSid);
        console.log('[PASS] Test 4: Multi-socket session only emits SESSION_CLOSED when last socket closes');

        // Test 5: Admin displacement closes previous admin cleanly with 1000 and new admin stays open
        const admin1ClosePromise = new Promise(res => admin1.once('close', (code) => res(code)));
        const admin2 = await authAdmin(PORT, privateKey);
        const displacedCode = await admin1ClosePromise;
        assert.strictEqual(displacedCode, 1000);
        await new Promise(r => setTimeout(r, ECDH_WIN * 2 + 100));
        assert.strictEqual(admin2.readyState, WebSocket.OPEN);
        admin2.close();
        console.log('[PASS] Test 5: Admin displacement closes old admin with 1000 and new admin stays open');
    } finally {
        srv.kill('SIGTERM');
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
}

run().then(() => {
    console.log('ALL ARQ-01 TESTS PASSED (5/5).');
    process.exit(0);
}).catch((err) => {
    console.error('ARQ-01 TEST FAILED:', err);
    process.exit(1);
});
