let ws = null;
let masterPrivateKey = null;
let masterSignKey = null;
let users = {};
let hashToId = {};
let selectedSessionId = null;
let messages = [];
let sessionId = Array.from(crypto.getRandomValues(new Uint8Array(16)), b => b.toString(16).padStart(2, '0')).join('');

const sessionECDHSecrets = {};
const sessionEcdhPubHex = {};
const sessionAdminEcdhFp = {};

function bufferToBase64(buf) {
    let binary = '';
    const bytes = new Uint8Array(buf);
    for (let i = 0; i < bytes.byteLength; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary);
}

function base64ToBuffer(b64) {
    return Uint8Array.from(atob(b64), c => c.charCodeAt(0));
}

async function importKeys(pem) {
    const clean = pem.replace(/-----(BEGIN|END) PRIVATE KEY-----|\s/g, '');
    const binary = base64ToBuffer(clean);
    masterPrivateKey = await crypto.subtle.importKey('pkcs8', binary.buffer, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['decrypt']);
    masterSignKey = await crypto.subtle.importKey('pkcs8', binary.buffer, { name: 'RSA-PSS', hash: 'SHA-256' }, false, ['sign']);
    crypto.getRandomValues(binary);
}

function hexToBuffer(hex) {
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < hex.length; i += 2) bytes[i / 2] = parseInt(hex.substr(i, 2), 16);
    return bytes;
}

async function decryptEncryptedKey(envelopeJson, passphrase) {
    const envelope = JSON.parse(envelopeJson);
    if (envelope.kdf !== 'pbkdf2') throw new Error('Unsupported KDF: ' + envelope.kdf);
    const enc = new TextEncoder();
    const salt = hexToBuffer(envelope.salt);
    const iv = hexToBuffer(envelope.iv);
    const authTag = hexToBuffer(envelope.authTag);
    const ciphertext = hexToBuffer(envelope.ciphertext);
    const encryptedWithTag = new Uint8Array(ciphertext.length + authTag.length);
    encryptedWithTag.set(ciphertext, 0);
    encryptedWithTag.set(authTag, ciphertext.length);
    const baseKey = await crypto.subtle.importKey('raw', enc.encode(passphrase), 'PBKDF2', false, ['deriveKey']);
    const aesKey = await crypto.subtle.deriveKey(
        { name: 'PBKDF2', salt: salt, iterations: envelope.kdfParams.iterations, hash: envelope.kdfParams.hash },
        baseKey,
        { name: 'AES-GCM', length: 256 },
        false,
        ['decrypt']
    );
    const decrypted = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: iv }, aesKey, encryptedWithTag);
    return new TextDecoder().decode(decrypted);
}

async function generateAdminECDH() {
    const keyPair = await crypto.subtle.generateKey(
        { name: 'ECDH', namedCurve: 'P-256' },
        false,
        ['deriveBits']
    );
    const publicKeyRaw = await crypto.subtle.exportKey('raw', keyPair.publicKey);
    const publicKeyHex = Array.from(new Uint8Array(publicKeyRaw)).map(b => b.toString(16).padStart(2, '0')).join('');
    return { keyPair, publicKeyHex };
}

async function computeAdminECDHSecret(adminKeyPair, clientPublicKeyHex) {
    const clientKeyBytes = new Uint8Array(clientPublicKeyHex.match(/.{2}/g).map(h => parseInt(h, 16)));
    const clientKey = await crypto.subtle.importKey(
        'raw', clientKeyBytes, { name: 'ECDH', namedCurve: 'P-256' }, false, []
    );
    const sharedBits = await crypto.subtle.deriveBits(
        { name: 'ECDH', public: clientKey }, adminKeyPair.privateKey, 256
    );
    return Array.from(new Uint8Array(sharedBits));
}

let pendingEncFile = null;

document.getElementById('file-input').onchange = async (e) => {
    const f = e.target.files[0];
    if (!f) return;
    const text = await f.text();
    if (f.name.endsWith('.enc') || text.trim().startsWith('{')) {
        pendingEncFile = text;
        document.getElementById('upload-status').textContent = 'ENCRYPTED KEY LOADED — ENTER PASSPHRASE';
        document.getElementById('passphrase-input').style.display = 'block';
        document.getElementById('passphrase-input').focus();
        document.getElementById('auth-btn').disabled = false;
    } else {
        try {
            await importKeys(text);
            document.getElementById('upload-status').textContent = 'KEY READY (PLAINTEXT)';
            document.getElementById('auth-btn').disabled = false;
            pendingEncFile = null;
        } catch (err) { alert('Invalid Key Format'); }
    }
};

document.getElementById('pem-upload').onclick = () => document.getElementById('file-input').click();

async function deriveKey(token, salt, ecdhSecret) {
    const enc = new TextEncoder();
    const saltBuf = enc.encode(salt);

    const pbkdfBase = await crypto.subtle.importKey('raw', enc.encode(token), 'PBKDF2', false, ['deriveBits']);
    const pbkdfBits = await crypto.subtle.deriveBits(
        { name: 'PBKDF2', salt: saltBuf, iterations: 600000, hash: 'SHA-256' },
        pbkdfBase,
        256
    );

    const hkdfSalt = (ecdhSecret && ecdhSecret.length > 0) ? new Uint8Array(ecdhSecret) : new Uint8Array(32);
    const hkdfBase = await crypto.subtle.importKey('raw', pbkdfBits, 'HKDF', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
        {
            name: 'HKDF',
            salt: hkdfSalt,
            info: new TextEncoder().encode('omega-v1-msg-key'),
            hash: 'SHA-256'
        },
        hkdfBase,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt']
    );
}

async function decryptAesGcm(buf, key) {
    const iv = buf.slice(0, 12);
    const c = buf.slice(12);
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, c));
}

async function encryptAesGcm(buf, key, additionalData) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const params = additionalData ? { name: 'AES-GCM', iv, additionalData } : { name: 'AES-GCM', iv };
    const c = await crypto.subtle.encrypt(params, key, buf);
    const r = new Uint8Array(iv.length + c.byteLength);
    r.set(iv, 0); r.set(new Uint8Array(c), iv.length);
    return r;
}

const MAX_PLAIN_MSG_BYTES = 2400;

function sendStrictFrame(obj) {
    if (!ws || ws.readyState !== WebSocket.OPEN) {
        return { ok: false, reason: 'DISCONNECTED', byteLength: 0 };
    }
    const bytes = new TextEncoder().encode(JSON.stringify(obj));
    if (bytes.length > 4092) {
        return { ok: false, reason: 'PAYLOAD_TOO_LARGE', byteLength: bytes.length };
    }
    const frame = new Uint8Array(4096);
    window.crypto.getRandomValues(frame);
    new DataView(frame.buffer).setUint32(0, bytes.length, true);
    frame.set(bytes, 4);
    ws.send(frame);
    return { ok: true, byteLength: bytes.length };
}

function setAdminConnectedUi(connected, label) {
    const statusEl = document.getElementById('admin-status');
    const sendBtn = document.getElementById('send-btn');
    const msgInput = document.getElementById('msg-input');
    const purgeBtn = document.getElementById('purge-btn');
    if (statusEl) {
        statusEl.textContent = 'STATUS: ' + label;
        statusEl.style.color = connected ? '#4ade80' : '#f87171';
    }
    if (sendBtn) sendBtn.disabled = !connected;
    if (msgInput) msgInput.disabled = !connected;
    if (purgeBtn) purgeBtn.disabled = !connected;
    updateFileUploadButtonState();
}

function updateFileUploadButtonState() {
    const zipBtn = document.getElementById('send-zip-btn');
    if (!zipBtn) return;
    const isConnected = Boolean(ws && ws.readyState === WebSocket.OPEN);
    zipBtn.disabled = !(isConnected && selectedSessionId && users[selectedSessionId] && users[selectedSessionId].symmetricKey);
}

async function solvePoW(challenge, difficulty) {
    let nonce = 0;
    const enc = new TextEncoder();
    while (true) {
        const candidate = nonce.toString(16) + challenge;
        const hashBuf = await crypto.subtle.digest('SHA-256', enc.encode(candidate));
        const hash = new Uint8Array(hashBuf);
        let zeroBits = 0;
        let solved = false;
        for (const byte of hash) {
            if (byte === 0) { zeroBits += 8; }
            else {
                let b = byte;
                while ((b & 0x80) === 0) { zeroBits++; b <<= 1; }
                break;
            }
            if (zeroBits >= difficulty) { solved = true; break; }
        }
        if (solved) return nonce.toString(16);
        nonce++;
        if (nonce % 2000 === 0) await new Promise(r => setTimeout(r, 0));
    }
}

document.getElementById('admin-login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    if (pendingEncFile) {
        const passphrase = document.getElementById('passphrase-input').value;
        if (!passphrase) {
            document.getElementById('upload-status').textContent = 'ERROR: PASSPHRASE REQUIRED';
            return;
        }
        try {
            document.getElementById('upload-status').textContent = 'DECRYPTING KEY (PBKDF2 600k)...';
            document.getElementById('auth-btn').disabled = true;
            await new Promise(r => setTimeout(r, 50));
            const pemString = await decryptEncryptedKey(pendingEncFile, passphrase);
            await importKeys(pemString);
            document.getElementById('passphrase-input').value = '';
            pendingEncFile = null;
            document.getElementById('upload-status').textContent = 'KEY DECRYPTED — CONNECTING...';
        } catch (err) {
            document.getElementById('upload-status').textContent = 'ERROR: WRONG PASSPHRASE OR CORRUPT FILE';
            document.getElementById('auth-btn').disabled = false;
            return;
        }
    }
    document.getElementById('login-screen').classList.remove('active');
    document.getElementById('admin-dashboard').classList.add('active');
    connectAdmin();
});

function connectAdmin() {
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    ws = new WebSocket(`${proto}//${location.host}`);
    ws.binaryType = 'arraybuffer';
    setAdminConnectedUi(false, 'CONNECTING...');
    ws.onopen = () => {
        setAdminConnectedUi(true, 'CONNECTED');
        sendStrictFrame({ type: 'HANDSHAKE', sessionId: sessionId });
        sendStrictFrame({ type: 'REQ_POW' });
    };
    ws.onclose = () => {
        setAdminConnectedUi(false, 'DISCONNECTED — RELOAD TO RECONNECT');
    };
    ws.onerror = () => {
        setAdminConnectedUi(false, 'CONNECTION ERROR');
    };
    ws.onmessage = async (e) => {
        try {
            const view = new DataView(e.data);
            const len = view.getUint32(0, true);
            if (len === 0) return;
            const frame = JSON.parse(new TextDecoder().decode(new Uint8Array(e.data, 4, len)));

            if (frame.type === 'AUTH_CHALLENGE') {

                if (typeof frame.nonce !== 'string' || !/^[a-f0-9]{64}$/.test(frame.nonce)) return;
                const separatedNonce = 'OMEGA_ADMIN_AUTH:' + frame.nonce;
                const sig = await crypto.subtle.sign({ name: 'RSA-PSS', saltLength: 32 }, masterSignKey, new TextEncoder().encode(separatedNonce));
                sendStrictFrame({ type: 'ADMIN_AUTH', signature: bufferToBase64(sig) });
            }

            if (frame.type === 'POW_CHALLENGE') {
                const nonce = await solvePoW(frame.challenge, frame.difficulty);
                sendStrictFrame({ type: 'REQ_CHALLENGE', powNonce: nonce });
                return;
            }

            if (frame.type === 'ECDH_EXCHANGE' && frame.sessionId && frame.publicKey) {
                try {
                    sessionEcdhPubHex[frame.sessionId] = frame.publicKey;
                    const { keyPair, publicKeyHex } = await generateAdminECDH();
                    const sharedSecret = await computeAdminECDHSecret(keyPair, frame.publicKey);
                    sessionECDHSecrets[frame.sessionId] = sharedSecret;
                    const adminFpBuf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(publicKeyHex));
                    sessionAdminEcdhFp[frame.sessionId] = bufferToBase64(adminFpBuf);

                    const sig = await crypto.subtle.sign(
                        { name: 'RSA-PSS', saltLength: 32 }, masterSignKey,
                        new TextEncoder().encode('OMEGA_ECDH:' + frame.sessionId + ':' + publicKeyHex));
                    sendStrictFrame({ type: 'ECDH_EXCHANGE', publicKey: publicKeyHex, targetSession: frame.sessionId, signature: bufferToBase64(sig) });
                } catch (err) { }
            }

            if (frame.type === 'NEW_MESSAGE') {
                const msg = frame.data ? frame.data.content : frame.content;
                if (!msg) return;

                if (msg.type === 'INIT') {
                    try {
                        const decrypted = await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, masterPrivateKey, base64ToBuffer(msg.data).buffer);
                        const initData = JSON.parse(new TextDecoder().decode(decrypted));
                        const sessId = msg.sessionId;
                        const existing = users[sessId];
                        if (existing && initData.ts <= existing.lastInitTs) return;
                        if (Math.abs(Date.now() - initData.ts) > 600000) return;

                        const ecdhSecret = sessionECDHSecrets[sessId];
                        if (!ecdhSecret || !Array.isArray(ecdhSecret) || ecdhSecret.length < 32) {
                            return;
                        }

                        const expectedClientFp = sessionEcdhPubHex[sessId]
                            ? bufferToBase64(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(sessionEcdhPubHex[sessId])))
                            : '';
                        if (expectedClientFp && initData.ecdhFingerprint !== expectedClientFp) return;

                        const expectedAdminFp = sessionAdminEcdhFp[sessId] || '';
                        if (expectedAdminFp && initData.adminEcdhFingerprint !== expectedAdminFp) return;

                        const clientFp = initData.ecdhFingerprint || '';
                        const adminFp = initData.adminEcdhFingerprint || '';
                        const bindingKey = sessId + ':' + clientFp + ':' + adminFp;
                        if (users[sessId] && users[sessId].clientEcdhFp && users[sessId].clientEcdhFp !== clientFp) return;
                        if (users[sessId] && users[sessId].bindingKey === bindingKey) return;
                        users[sessId] = {
                            bindingKey,
                            clientEcdhFp: clientFp,
                            username: initData.username,

                            symmetricKey: await deriveKey(initData.token, initData.sessionId || sessId, ecdhSecret),
                            receiveCounter: 0,
                            sendCounter: 0,
                            lastInitTs: initData.ts
                        };
                        if (msg.sessionHash) hashToId[msg.sessionHash] = sessId;
                        updateUserList();
                    } catch (err) { }
                } else if (msg.type === 'ASYNC_MSG') {
                    try {
                        const sessHash = msg.s;
                        const sessId = hashToId[sessHash] || sessHash;
                        const u = users[sessId];
                        if (!u || !u.symmetricKey) return;
                        const decBuf = await decryptAesGcm(base64ToBuffer(msg.payload), u.symmetricKey);
                        const decodedObj = JSON.parse(new TextDecoder().decode(decBuf));
                        crypto.getRandomValues(decBuf);
                        if (decodedObj.c <= u.receiveCounter) return;
                        u.receiveCounter = decodedObj.c;
                        let text = decodedObj.p;
                        try { text = JSON.parse(text).text || text; } catch (e) { }
                        messages.push({ from: sessId, text });
                        if (selectedSessionId === sessId || selectedSessionId === null) renderMessages();
                    } catch (err) { }
                }
            } else if (frame.type === 'SESSION_CLOSED' && frame.sessionId) {
                const sid = frame.sessionId;
                delete users[sid];
                delete sessionECDHSecrets[sid];
                delete sessionEcdhPubHex[sid];
                delete sessionAdminEcdhFp[sid];
                for (const h in hashToId) {
                    if (hashToId[h] === sid) delete hashToId[h];
                }
                if (selectedSessionId === sid) {
                    selectedSessionId = null;
                    document.getElementById('chat-title').textContent = 'MESSAGES: BROADCAST';
                }
                updateUserList();
                renderMessages();
            } else if (frame.type === 'SYSTEM_NOTICE') {
                messages.push({ from: 'SYSTEM', to: 'ALL', text: frame.message || frame.code || 'SYSTEM NOTICE' });
                renderMessages();
            } else if (frame.type === 'PURGE_EVENT') { location.reload(); }
        } catch (err) { }
    };
}

function updateUserList() {
    const list = document.getElementById('user-list');
    list.innerHTML = '';
    for (let sid in users) {
        const d = document.createElement('div');
        d.className = 'user-item' + (selectedSessionId === sid ? ' selected' : '');
        d.textContent = (users[sid].username || sid.slice(0, 12)) + ' (ON)';
        d.onclick = () => {
            selectedSessionId = sid;
            document.getElementById('chat-title').textContent = `MESSAGES: ${users[sid].username || sid.slice(0, 16)}`;
            updateUserList(); renderMessages();
        };
        list.appendChild(d);
    }
    updateFileUploadButtonState();
}

function renderMessages() {
    const div = document.getElementById('messages');
    div.innerHTML = '';
    const rel = messages.filter(m => selectedSessionId === null || m.from === selectedSessionId || m.to === selectedSessionId || m.to === 'ALL');
    rel.forEach(m => {
        const msg = document.createElement('div');
        if (m.from === 'SYSTEM') msg.style.color = '#f87171';
        else msg.style.color = (m.from === 'ADMIN') ? '#aaa' : '#fff';
        const name = (m.from === 'ADMIN' ? 'YOU' : (m.from === 'SYSTEM' ? 'SYSTEM' : (users[m.from] ? users[m.from].username : m.from.slice(0, 8))));
        msg.textContent = `> ${name}: ` + m.text;
        div.appendChild(msg);
    });
    div.scrollTop = div.scrollHeight;
}

async function sendEncryptedTextToSession(sid, u, text) {
    const nextCounter = u.sendCounter + 1;
    const payload = JSON.stringify({ user: 'ADMIN', text });
    const wrapped = JSON.stringify({ p: payload, c: nextCounter, t: Date.now() });
    const plainBuf = new TextEncoder().encode(wrapped);
    const encBuf = await encryptAesGcm(plainBuf, u.symmetricKey);
    crypto.getRandomValues(plainBuf);
    const res = sendStrictFrame({ type: 'SERVER_MSG', targetSession: sid, payload: bufferToBase64(encBuf) });
    if (res.ok) u.sendCounter = nextCounter;
    return res;
}

document.getElementById('admin-chat-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const input = document.getElementById('msg-input');
    const text = input.value.trim();
    if (!text) return;
    const targetScope = selectedSessionId || 'ALL';
    if (!ws || ws.readyState !== WebSocket.OPEN) {
        messages.push({ from: 'SYSTEM', to: targetScope, text: 'NOT CONNECTED — MESSAGE NOT SENT' });
        renderMessages();
        return;
    }
    const utf8Bytes = new TextEncoder().encode(text).byteLength;
    if (utf8Bytes > MAX_PLAIN_MSG_BYTES) {
        messages.push({ from: 'SYSTEM', to: targetScope, text: `MESSAGE TOO LONG (${utf8Bytes} BYTES, MAX ${MAX_PLAIN_MSG_BYTES})` });
        renderMessages();
        return;
    }
    if (selectedSessionId === null) {
        const targets = Object.entries(users).filter(([, u]) => u && u.symmetricKey);
        if (targets.length === 0) {
            messages.push({ from: 'SYSTEM', to: 'ALL', text: 'NO ACTIVE USERS FOR BROADCAST' });
            renderMessages();
            return;
        }
        let delivered = 0;
        let lastReason = '';
        for (const [sid, u] of targets) {
            const res = await sendEncryptedTextToSession(sid, u, text);
            if (res.ok) delivered++;
            else lastReason = res.reason;
        }
        if (delivered === 0) {
            messages.push({ from: 'SYSTEM', to: 'ALL', text: 'BROADCAST FAILED (' + lastReason + ')' });
            renderMessages();
            return;
        }
        input.value = '';
        messages.push({ from: 'ADMIN', to: 'ALL', text: `[BROADCAST ${delivered}/${targets.length}] ${text}` });
        renderMessages();
        return;
    }
    const u = users[selectedSessionId];
    if (!u || !u.symmetricKey) return;
    const res = await sendEncryptedTextToSession(selectedSessionId, u, text);
    if (!res.ok) {
        messages.push({ from: 'SYSTEM', to: selectedSessionId, text: 'MESSAGE NOT SENT (' + res.reason + ')' });
        renderMessages();
        return;
    }
    input.value = '';
    messages.push({ from: 'ADMIN', to: selectedSessionId, text });
    renderMessages();
});

document.getElementById('broadcast-btn').onclick = () => {
    selectedSessionId = null;
    document.getElementById('chat-title').textContent = 'MESSAGES: BROADCAST';
    updateUserList(); renderMessages();
};

document.getElementById('purge-btn').onclick = async () => {
    if (!confirm('PURGE ALL DATA?')) return;
    try { sendStrictFrame({ type: 'PURGE' }); } catch (err) { }
};

document.getElementById('zip-upload').onchange = async (e) => {
    const file = e.target.files[0];
    if (!file || !selectedSessionId) { e.target.value = ''; return; }
    const u = users[selectedSessionId];
    if (!u || !u.symmetricKey) { e.target.value = ''; return; }
    await sendFileToUser(file, selectedSessionId, u.symmetricKey);
    e.target.value = '';
};

function stripExifData(arrayBuffer) {
    const view = new DataView(arrayBuffer);
    if (arrayBuffer.byteLength < 4 || view.getUint8(0) !== 0xFF || view.getUint8(1) !== 0xD8) return arrayBuffer;
    const chunks = [];
    chunks.push(new Uint8Array(arrayBuffer, 0, 2));
    let offset = 2;
    while (offset < arrayBuffer.byteLength - 1) {
        if (view.getUint8(offset) !== 0xFF) break;
        const marker = view.getUint8(offset + 1);
        if (marker === 0xDA) { chunks.push(new Uint8Array(arrayBuffer, offset)); break; }
        if (marker === 0xD9) { chunks.push(new Uint8Array(arrayBuffer, offset, 2)); break; }
        if (offset + 3 >= arrayBuffer.byteLength) break;
        const segLen = view.getUint16(offset + 2);
        if (segLen < 2 || offset + 2 + segLen > arrayBuffer.byteLength) break;
        if (marker === 0xE1 || marker === 0xED) { offset += 2 + segLen; continue; }
        chunks.push(new Uint8Array(arrayBuffer, offset, 2 + segLen));
        offset += 2 + segLen;
    }
    let totalLen = 0;
    for (const c of chunks) totalLen += c.byteLength;
    const result = new Uint8Array(totalLen);
    let pos = 0;
    for (const c of chunks) { result.set(c, pos); pos += c.byteLength; }
    return result.buffer;
}

async function sendFileToUser(file, targetSession, symmetricKey) {
    const CHUNK_SIZE = 2048;
    const transferId = Array.from(crypto.getRandomValues(new Uint8Array(16)), b => b.toString(16).padStart(2, '0')).join('');
    let arrayBuffer = await file.arrayBuffer();
    if (/\.(jpe?g)$/i.test(file.name)) {
        arrayBuffer = stripExifData(arrayBuffer);
    }
    const totalBytes = arrayBuffer.byteLength;
    const totalChunks = Math.ceil(totalBytes / CHUNK_SIZE) || 1;
    const safeName = file.name.replace(/[^a-zA-Z0-9._-]/g, '_');
    const metaRes = sendStrictFrame({ type: 'FILE_META', transferId, targetSession, filename: safeName, totalChunks, fileSize: totalBytes });
    if (!metaRes.ok) {
        messages.push({ from: 'SYSTEM', to: targetSession, text: `FILE NOT SENT (${metaRes.reason}): ${safeName}` });
        if (selectedSessionId === targetSession) renderMessages();
        return;
    }
    messages.push({ from: 'ADMIN', to: targetSession, text: `Sending: ${safeName} (${totalChunks} chunks)` });
    if (selectedSessionId === targetSession) renderMessages();
    for (let i = 0; i < totalChunks; i++) {
        while (ws && ws.readyState === WebSocket.OPEN && ws.bufferedAmount > 65536) {
            await new Promise(r => setTimeout(r, 15));
        }
        const offset = i * CHUNK_SIZE;
        const chunk = new Uint8Array(arrayBuffer, offset, Math.min(CHUNK_SIZE, totalBytes - offset));
        const aad = new TextEncoder().encode(`${transferId}:${i}:${totalChunks}:${safeName}`);
        const encrypted = await encryptAesGcm(chunk, symmetricKey, aad);
        const chunkRes = sendStrictFrame({ type: 'FILE_CHUNK', transferId, targetSession, filename: safeName, chunkIndex: i, totalChunks, encData: bufferToBase64(encrypted) });
        if (!chunkRes.ok) {
            messages.push({ from: 'SYSTEM', to: targetSession, text: `TRANSFER ABORTED (${chunkRes.reason}) AT CHUNK ${i + 1}/${totalChunks}: ${safeName}` });
            if (selectedSessionId === targetSession) renderMessages();
            return;
        }
        if (i % 16 === 15) await new Promise(r => setTimeout(r, 15));
    }
}

(function initAdminIntegrityAndUi() {
    const zipBtn = document.getElementById('send-zip-btn');
    const zipInput = document.getElementById('zip-upload');
    if (zipBtn && zipInput) {
        zipBtn.addEventListener('click', function () { zipInput.click(); });
    }
    if ('serviceWorker' in navigator) {
        navigator.serviceWorker.register('/admin-sw.js').catch(function () { });
    }
})();
