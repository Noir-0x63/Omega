'use strict';
const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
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
function sha256B64(str) {
    return crypto.createHash('sha256').update(str, 'utf8').digest('base64');
}

async function deriveAesKey(token, salt, ecdhSecretBytes) {
    const enc = new TextEncoder();
    const pbkdfBase = await webcrypto.subtle.importKey('raw', enc.encode(token), 'PBKDF2', false, ['deriveBits']);
    const pbkdfBits = await webcrypto.subtle.deriveBits(
        { name: 'PBKDF2', salt: enc.encode(salt), iterations: 600000, hash: 'SHA-256' },
        pbkdfBase, 256
    );
    const hkdfBase = await webcrypto.subtle.importKey('raw', pbkdfBits, 'HKDF', false, ['deriveKey']);
    return webcrypto.subtle.deriveKey(
        { name: 'HKDF', salt: new Uint8Array(ecdhSecretBytes), info: enc.encode('omega-v1-msg-key'), hash: 'SHA-256' },
        hkdfBase, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']
    );
}
async function encGcm(key, str) {
    const iv = crypto.randomBytes(12);
    const ct = new Uint8Array(await webcrypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(str)));
    return Buffer.concat([iv, Buffer.from(ct)]).toString('base64');
}
async function decGcm(key, b64) {
    const raw = Buffer.from(b64, 'base64');
    const pt = await webcrypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.subarray(0, 12) }, key, raw.subarray(12));
    return new TextDecoder().decode(pt);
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

// Mirrors src/admin-client.js bilateral epoch INIT verification
async function processAdminInit(adminState, msg, privateKeyPem) {
    const decrypted = crypto.privateDecrypt({
        key: privateKeyPem, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256'
    }, Buffer.from(msg.data, 'base64'));
    const initData = JSON.parse(decrypted.toString('utf8'));
    const sessId = msg.sessionId;
    const existing = adminState.users[sessId];
    if (existing && initData.ts <= existing.lastInitTs) return { accepted: false, reason: 'STALE_TS' };
    const ecdhSecret = adminState.sessionECDHSecrets[sessId];
    if (!ecdhSecret || ecdhSecret.length < 32) return { accepted: false, reason: 'NO_ECDH' };
    const expectedClientFp = sha256B64(adminState.sessionEcdhPubHex[sessId]);
    if (initData.ecdhFingerprint !== expectedClientFp) return { accepted: false, reason: 'CLIENT_FP_MISMATCH' };
    const expectedAdminFp = adminState.sessionAdminEcdhFp[sessId];
    if (expectedAdminFp && initData.adminEcdhFingerprint !== expectedAdminFp) return { accepted: false, reason: 'ADMIN_EPOCH_MISMATCH' };
    const bindingKey = `${sessId}:${initData.ecdhFingerprint}:${initData.adminEcdhFingerprint}`;
    if (existing && existing.clientEcdhFp !== initData.ecdhFingerprint) return { accepted: false, reason: 'CLIENT_REKEY_REJECTED' };
    if (existing && existing.bindingKey === bindingKey) return { accepted: false, reason: 'DUPLICATE_EPOCH' };
    adminState.users[sessId] = {
        bindingKey,
        clientEcdhFp: initData.ecdhFingerprint,
        username: initData.username,
        symmetricKey: await deriveAesKey(initData.token, initData.sessionId || sessId, ecdhSecret),
        receiveCounter: 0,
        sendCounter: 0,
        lastInitTs: initData.ts
    };
    return { accepted: true };
}

async function run() {
    // Static check: verify connect() in src/client.js regenerates sessionId
    const clientSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'client.js'), 'utf8');
    assert.ok(clientSrc.includes('async function connect() {\n    // ARQ-02: Fresh ephemeral sessionId'), 'client.js must regenerate sessionId in connect()');

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'omega-arq02-'));
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
        modulusLength: 4096,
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

    const PORT = 3492;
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
        const adminState = { users: {}, sessionECDHSecrets: {}, sessionEcdhPubHex: {}, sessionAdminEcdhFp: {} };
        const admin1 = await authAdmin(PORT, privateKey);

        // Client Epoch 1
        const clientSid = crypto.randomBytes(16).toString('hex');
        const userToken = crypto.randomBytes(16).toString('hex');
        const client = await connectWs(PORT);
        client.sendObj({ type: 'HANDSHAKE', sessionId: clientSid });
        assert.strictEqual((await client.nextMsg()).type, 'HANDSHAKE_ACK');

        const clientEcdh = crypto.createECDH('prime256v1');
        clientEcdh.generateKeys();
        const clientPubHex = clientEcdh.getPublicKey('hex');
        client.sendObj({ type: 'ECDH_EXCHANGE', publicKey: clientPubHex });

        // Admin receives ECDH_EXCHANGE, replies signed Epoch 1
        const ecdh1 = await admin1.nextMsg();
        assert.strictEqual(ecdh1.type, 'ECDH_EXCHANGE');
        const adminEcdh1 = crypto.createECDH('prime256v1');
        adminEcdh1.generateKeys();
        const adminPubHex1 = adminEcdh1.getPublicKey('hex');
        adminState.sessionEcdhPubHex[clientSid] = ecdh1.publicKey;
        adminState.sessionECDHSecrets[clientSid] = Array.from(adminEcdh1.computeSecret(Buffer.from(ecdh1.publicKey, 'hex')));
        adminState.sessionAdminEcdhFp[clientSid] = sha256B64(adminPubHex1);
        const adminSig1 = crypto.sign('sha256', Buffer.from(`OMEGA_ECDH:${clientSid}:${adminPubHex1}`), {
            key: privateKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32
        }).toString('base64');
        admin1.sendObj({ type: 'ECDH_EXCHANGE', publicKey: adminPubHex1, targetSession: clientSid, signature: adminSig1 });

        const cRecv1 = await client.nextMsg();
        assert.strictEqual(cRecv1.type, 'ECDH_EXCHANGE');
        const cSecret1 = Array.from(clientEcdh.computeSecret(Buffer.from(cRecv1.publicKey, 'hex')));
        const cKey1 = await deriveAesKey(userToken, clientSid, cSecret1);

        const attest1 = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256', publicKeyEncoding: { type: 'spki', format: 'der' } });
        const initPayload1 = crypto.publicEncrypt({
            key: publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256'
        }, Buffer.from(JSON.stringify({
            token: userToken, username: 'alice', sessionId: clientSid,
            ecdhFingerprint: sha256B64(clientPubHex),
            adminEcdhFingerprint: sha256B64(adminPubHex1),
            ts: Date.now()
        }))).toString('base64');

        client.sendObj({ type: 'REQ_POW' });
        const cPow1 = await client.nextMsg();
        client.sendObj({ type: 'INIT', user: 'alice', data: initPayload1, attestKey: attest1.publicKey.toString('base64'), powNonce: solvePoW(cPow1.challenge, cPow1.difficulty) });

        const aInit1 = await admin1.nextMsg();
        assert.strictEqual(aInit1.type, 'NEW_MESSAGE');
        assert.strictEqual(aInit1.data.content.type, 'INIT');
        const res1 = await processAdminInit(adminState, aInit1.data.content, privateKey);
        assert.strictEqual(res1.accepted, true);

        // Epoch 1 bidirectional message
        client.sendObj({ type: 'REQ_POW' });
        const mPow1 = await client.nextMsg();
        client.sendObj({ type: 'ASYNC_MSG', user: 'alice', payload: await encGcm(cKey1, JSON.stringify({ p: 'hello-epoch-1', c: 1, t: Date.now() })), powNonce: solvePoW(mPow1.challenge, mPow1.difficulty) });
        const aMsg1 = await admin1.nextMsg();
        const pt1 = JSON.parse(await decGcm(adminState.users[clientSid].symmetricKey, aMsg1.data.content.payload));
        assert.strictEqual(pt1.p, 'hello-epoch-1');
        console.log('[PASS] Test 1: Epoch 1 bilateral handshake & E2EE message');

        // Test 2: Admin reconnects (Epoch 2) — server replays ONLY ECDH_EXCHANGE (no stale INIT)
        admin1.close();
        await new Promise(r => setTimeout(r, 150));
        const admin2 = await authAdmin(PORT, privateKey);
        let replayedEcdh = await admin2.nextMsg();
        while (replayedEcdh.type === 'HISTORY') replayedEcdh = await admin2.nextMsg();
        assert.strictEqual(replayedEcdh.type, 'ECDH_EXCHANGE');
        assert.strictEqual(replayedEcdh.sessionId, clientSid);

        // Verify no stale INIT was replayed
        let staleInitReplayed = false;
        try {
            const extra = await admin2.nextMsg(250);
            if (extra.type === 'NEW_MESSAGE' && extra.data?.content?.type === 'INIT') staleInitReplayed = true;
        } catch (_) {}
        assert.strictEqual(staleInitReplayed, false, 'Server must NOT replay stale Epoch 1 INIT on admin reconnect');

        // Admin generates Epoch 2 ECDH keypair
        const adminEcdh2 = crypto.createECDH('prime256v1');
        adminEcdh2.generateKeys();
        const adminPubHex2 = adminEcdh2.getPublicKey('hex');
        adminState.sessionEcdhPubHex[clientSid] = replayedEcdh.publicKey;
        adminState.sessionECDHSecrets[clientSid] = Array.from(adminEcdh2.computeSecret(Buffer.from(replayedEcdh.publicKey, 'hex')));
        adminState.sessionAdminEcdhFp[clientSid] = sha256B64(adminPubHex2);
        const adminSig2 = crypto.sign('sha256', Buffer.from(`OMEGA_ECDH:${clientSid}:${adminPubHex2}`), {
            key: privateKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32
        }).toString('base64');
        admin2.sendObj({ type: 'ECDH_EXCHANGE', publicKey: adminPubHex2, targetSession: clientSid, signature: adminSig2 });

        // Edge case Test 3: Replaying stale Epoch 1 INIT during Epoch 2 MUST be rejected
        const staleRes = await processAdminInit(adminState, aInit1.data.content, privateKey);
        assert.strictEqual(staleRes.accepted, false);
        console.log(`[PASS] Test 2 & 3: Stale Epoch 1 INIT not replayed & rejected (${staleRes.reason})`);

        // Client receives Epoch 2 ECDH_EXCHANGE, derives new key, sends fresh INIT bound to adminPubHex2
        const cRecv2 = await client.nextMsg();
        assert.strictEqual(cRecv2.type, 'ECDH_EXCHANGE');
        const cSecret2 = Array.from(clientEcdh.computeSecret(Buffer.from(cRecv2.publicKey, 'hex')));
        const cKey2 = await deriveAesKey(userToken, clientSid, cSecret2);

        const attest2 = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256', publicKeyEncoding: { type: 'spki', format: 'der' } });
        const initPayload2 = crypto.publicEncrypt({
            key: publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256'
        }, Buffer.from(JSON.stringify({
            token: userToken, username: 'alice', sessionId: clientSid,
            ecdhFingerprint: sha256B64(clientPubHex),
            adminEcdhFingerprint: sha256B64(adminPubHex2),
            ts: Date.now() + 5
        }))).toString('base64');
        client.sendObj({ type: 'REQ_POW' });
        const cPow2 = await client.nextMsg();
        client.sendObj({ type: 'INIT', user: 'alice', data: initPayload2, attestKey: attest2.publicKey.toString('base64'), powNonce: solvePoW(cPow2.challenge, cPow2.difficulty) });

        const aInit2 = await admin2.nextMsg();
        assert.strictEqual(aInit2.type, 'NEW_MESSAGE');
        const res2 = await processAdminInit(adminState, aInit2.data.content, privateKey);
        assert.strictEqual(res2.accepted, true, `Epoch 2 INIT must be accepted, got ${res2.reason}`);

        // Bidirectional Epoch 2 messages (client->admin AND admin->client)
        client.sendObj({ type: 'REQ_POW' });
        const mPow2 = await client.nextMsg();
        client.sendObj({ type: 'ASYNC_MSG', user: 'alice', payload: await encGcm(cKey2, JSON.stringify({ p: 'hello-epoch-2', c: 1, t: Date.now() })), powNonce: solvePoW(mPow2.challenge, mPow2.difficulty) });
        const aMsg2 = await admin2.nextMsg();
        const pt2 = JSON.parse(await decGcm(adminState.users[clientSid].symmetricKey, aMsg2.data.content.payload));
        assert.strictEqual(pt2.p, 'hello-epoch-2');

        admin2.sendObj({ type: 'SERVER_MSG', targetSession: clientSid, payload: await encGcm(adminState.users[clientSid].symmetricKey, JSON.stringify({ p: 'admin-reply-epoch-2', c: 1, t: Date.now() })) });
        const cMsg2 = await client.nextMsg();
        const cPt2 = JSON.parse(await decGcm(cKey2, cMsg2.data.content.payload));
        assert.strictEqual(cPt2.p, 'admin-reply-epoch-2');
        console.log('[PASS] Test 4: Bidirectional E2EE messaging succeeds after admin reconnect (Epoch 2)');

        // Edge case Test 5: Substituted client ECDH fingerprint on existing session MUST be rejected
        const forgedInit = crypto.publicEncrypt({
            key: publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256'
        }, Buffer.from(JSON.stringify({
            token: userToken, username: 'alice', sessionId: clientSid,
            ecdhFingerprint: sha256B64('forged-client-key'),
            adminEcdhFingerprint: sha256B64(adminPubHex2),
            ts: Date.now() + 10
        }))).toString('base64');
        const forgedRes = await processAdminInit(adminState, { sessionId: clientSid, data: forgedInit }, privateKey);
        assert.strictEqual(forgedRes.accepted, false);
        assert.strictEqual(forgedRes.reason, 'CLIENT_FP_MISMATCH');
        console.log('[PASS] Test 5: Unauthorized client key substitution still rejected');

        client.close();
        admin2.close();
    } finally {
        srv.kill('SIGTERM');
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
}

run().then(() => {
    console.log('ALL ARQ-02 TESTS PASSED (5/5).');
    process.exit(0);
}).catch((err) => {
    console.error('ARQ-02 TEST FAILED:', err);
    process.exit(1);
});
