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

async function run() {
    // Static invariant: zero vault.json / messageVault references in src/server.js, SYSTEM_NOTICE handled in admin-client.js
    const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    const adminSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'admin-client.js'), 'utf8');
    assert.ok(!serverSrc.includes('vault.json'), 'src/server.js must not reference vault.json');
    assert.ok(!serverSrc.includes('messageVault'), 'src/server.js must not reference messageVault');
    assert.ok(adminSrc.includes("frame.type === 'SYSTEM_NOTICE'"), 'src/admin-client.js must handle SYSTEM_NOTICE');
    console.log('[PASS] Test 1: Static invariant — zero vault.json/messageVault and SYSTEM_NOTICE handler present');

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'omega-arq03-'));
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

    const PORT = 3493;
    const srv = spawn(process.execPath, [path.join(__dirname, '..', 'src', 'server.js')], {
        env: { ...process.env, PORT: String(PORT), OMEGA_DATA_DIR: tmpDir, OMEGA_PURGE_INTERVAL_MS: '400' },
        stdio: ['ignore', 'pipe', 'pipe']
    });
    await new Promise((resolve, reject) => {
        const t = setTimeout(() => reject(new Error('Server start timeout')), 5000);
        srv.stdout.on('data', (d) => { if (d.toString().includes('OMEGA Secure Relay started')) { clearTimeout(t); resolve(); } });
        srv.on('exit', (code) => { clearTimeout(t); reject(new Error('Server exited early: ' + code)); });
    });

    try {
        const admin = await authAdmin(PORT, privateKey);

        // Test 2: Periodic sweep emits SYSTEM_NOTICE to adminSocket (no HISTORY, no vault.json)
        let notice = null;
        for (let i = 0; i < 5; i++) {
            const msg = await admin.nextMsg(2000);
            assert.notStrictEqual(msg.type, 'HISTORY', 'Server must NEVER emit HISTORY');
            if (msg.type === 'SYSTEM_NOTICE') { notice = msg; break; }
        }
        assert.ok(notice, 'Expected SYSTEM_NOTICE from periodic sweep');
        assert.strictEqual(notice.code, 'EPHEMERAL_PURGE_COMPLETE');
        console.log('[PASS] Test 2: Periodic sweep emits SYSTEM_NOTICE (EPHEMERAL_PURGE_COMPLETE)');

        // Test 3: Client sends ASYNC_MSG -> relayed to admin, zero vault.json created on disk
        const sid = crypto.randomBytes(16).toString('hex');
        const client = await connectWs(PORT);
        client.sendObj({ type: 'HANDSHAKE', sessionId: sid });
        assert.strictEqual((await client.nextMsg()).type, 'HANDSHAKE_ACK');
        client.sendObj({ type: 'ECDH_EXCHANGE', publicKey: crypto.randomBytes(65).toString('hex') });

        const attest = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256', publicKeyEncoding: { type: 'spki', format: 'der' } });
        client.sendObj({ type: 'REQ_POW' });
        const pow1 = await client.nextMsg();
        client.sendObj({ type: 'INIT', user: 'bob', data: 'opaque', attestKey: attest.publicKey.toString('base64'), powNonce: solvePoW(pow1.challenge, pow1.difficulty) });

        client.sendObj({ type: 'REQ_POW' });
        const pow2 = await client.nextMsg();
        client.sendObj({ type: 'ASYNC_MSG', user: 'bob', payload: 'cipher-payload', powNonce: solvePoW(pow2.challenge, pow2.difficulty) });

        let gotAsync = false;
        for (let i = 0; i < 10; i++) {
            const m = await admin.nextMsg(2000);
            assert.notStrictEqual(m.type, 'HISTORY');
            if (m.type === 'NEW_MESSAGE' && m.data?.content?.type === 'ASYNC_MSG') { gotAsync = true; break; }
        }
        assert.strictEqual(gotAsync, true, 'ASYNC_MSG must be relayed to admin');

        // Test 4: Admin PURGE broadcasts PURGE_EVENT to client and admin
        admin.sendObj({ type: 'PURGE' });
        let clientGotPurge = false;
        for (let i = 0; i < 5; i++) {
            const cm = await client.nextMsg(2000);
            if (cm.type === 'PURGE_EVENT') { clientGotPurge = true; break; }
        }
        assert.strictEqual(clientGotPurge, true, 'Client must receive PURGE_EVENT on admin PURGE');

        // Verify vault.json was NEVER created on disk
        assert.strictEqual(fs.existsSync(path.join(tmpDir, 'vault.json')), false, 'vault.json must NEVER be created');
        console.log('[PASS] Test 3 & 4: ASYNC_MSG relayed, PURGE_EVENT delivered, and zero vault.json on disk');

        client.close();
        admin.close();
    } finally {
        srv.kill('SIGTERM');
        await new Promise(r => setTimeout(r, 150));
        assert.strictEqual(fs.existsSync(path.join(tmpDir, 'vault.json')), false, 'vault.json must not be created on SIGTERM');
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
}

run().then(() => {
    console.log('ALL ARQ-03 TESTS PASSED (4/4).');
    process.exit(0);
}).catch((err) => {
    console.error('ARQ-03 TEST FAILED:', err);
    process.exit(1);
});
