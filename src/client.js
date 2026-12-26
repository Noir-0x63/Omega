let ws = null;
let worker = null;
let username = '';
let userToken = '';
let pendingFiles = {};
const activeBlobUrls = new Set();

function revokeAllBlobUrls() {
    for (const url of activeBlobUrls) {
        try { URL.revokeObjectURL(url); } catch (e) { }
    }
    activeBlobUrls.clear();
}
if (typeof window !== 'undefined' && window.addEventListener) {
    window.addEventListener('beforeunload', revokeAllBlobUrls);
}
let sessionId = Array.from(crypto.getRandomValues(new Uint8Array(16)), b => b.toString(16).padStart(2, '0')).join('');

const MAX_PLAIN_MSG_BYTES = 2400;
let pendingPoWChallenge = null;
let pendingInitMessage = null;
let outboxQueue = [];
let activeOutboxItem = null;
let noiseTimer = null;

let attestationInterval = null;
let expectedAttestChallenge = null;
let attestFailCount = 0;
const ATTEST_MAX_FAILS = 3;

let ecdhKeyPair = null;
let ecdhSharedSecret = null;
let pfsReady = false;
let clientEcdhPubHex = '';
let adminEcdhPubHex = '';

const MASTER_PUBLIC_KEY = `-----BEGIN PUBLIC KEY-----
INJECT_MASTER_PUBLIC_KEY
-----END PUBLIC KEY-----`;

// P3: Admin ECDH signature verification
let adminVerifyKey = null;
async function getAdminVerifyKey() {
    if (adminVerifyKey) return adminVerifyKey;
    const der = base64ToBuffer(MASTER_PUBLIC_KEY.replace(/-----(BEGIN|END) PUBLIC KEY-----|\s/g, ''));
    adminVerifyKey = await crypto.subtle.importKey('spki', der.buffer,
        { name: 'RSA-PSS', hash: 'SHA-256' }, false, ['verify']);
    return adminVerifyKey;
}

function stopNoise() {
    if (noiseTimer) { clearTimeout(noiseTimer); noiseTimer = null; }
}

function sendNoise() {
    stopNoise();
    if (!ws || ws.readyState !== WebSocket.OPEN) return;
    const noise = new Uint8Array(4096);
    crypto.getRandomValues(noise);
    const view = new DataView(noise.buffer);
    view.setUint32(0, 0, true);
    ws.send(noise);
    noiseTimer = setTimeout(sendNoise, Math.floor(Math.random() * 5000) + 1000);
}

function sendStrictFrame(payload) {
    if (!ws || ws.readyState !== WebSocket.OPEN) {
        return { ok: false, reason: 'DISCONNECTED', byteLength: 0 };
    }
    const bytes = new TextEncoder().encode(payload);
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

function appendSystemMessage(text) {
    const list = document.getElementById('messages');
    if (!list) return;
    const msg = document.createElement('div');
    msg.className = 'msg msg-admin';
    msg.style.color = '#f87171';
    msg.textContent = '> SYSTEM: ' + text;
    list.appendChild(msg);
    list.scrollTop = list.scrollHeight;
}

function setChatConnectedUi(connected, label) {
    const chatStatus = document.getElementById('chat-status');
    const sendBtn = document.getElementById('send-btn');
    const msgInput = document.getElementById('msg-input');
    if (chatStatus) {
        chatStatus.textContent = 'STATUS: ' + label;
        chatStatus.style.color = connected ? '#4ade80' : '#f87171';
    }
    if (sendBtn) sendBtn.disabled = !connected;
    if (msgInput) msgInput.disabled = !connected;
}

function appendMessage(text, isUser, isHistory = false) {
    const list = document.getElementById('messages');
    const msg = document.createElement('div');
    msg.className = 'msg ' + (isUser ? 'msg-user' : 'msg-admin');
    if (isHistory) msg.style.opacity = '0.6';
    msg.textContent = (isUser ? '> YOU: ' : '> OPERATOR: ') + text;
    list.appendChild(msg);
    list.scrollTop = list.scrollHeight;
}

function handleFileDownload(filename, blob) {
    const url = URL.createObjectURL(blob);
    activeBlobUrls.add(url);
    const list = document.getElementById('messages');
    const msg = document.createElement('div');
    msg.className = 'msg msg-admin';
    msg.textContent = `> FILE RECEIVED: ${filename} `;
    const btn = document.createElement('button');
    btn.textContent = 'DOWNLOAD';
    Object.assign(btn.style, {
        background: '#000', color: '#fff', border: '1px solid #fff',
        padding: '3px 10px', fontFamily: "'Courier New',monospace",
        fontSize: '11px', cursor: 'pointer', textTransform: 'uppercase', letterSpacing: '1px'
    });
    btn.onclick = () => {
        const a = document.createElement('a');
        a.href = url;
        a.download = filename.replace(/[^a-zA-Z0-9._-]/g, '_');
        a.click();
        btn.textContent = 'DOWNLOAD AGAIN';
    };
    msg.appendChild(btn);
    list.appendChild(msg);
    list.scrollTop = list.scrollHeight;
}

function base64ToBuffer(b64) {
    const bin = atob(b64);
    const buf = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
    return buf;
}

function drainOutbox() {
    if (activeOutboxItem || pendingInitMessage || outboxQueue.length === 0) return;
    if (!worker || !ws || ws.readyState !== WebSocket.OPEN) return;
    activeOutboxItem = outboxQueue.shift();
    worker.postMessage({
        type: 'ENCRYPT_MSG',
        payload: JSON.stringify({ user: username, text: activeOutboxItem.text, timestamp: Date.now() }),
        msgId: activeOutboxItem.id
    });
}

function requestOrSolvePoW() {
    if (pendingPoWChallenge) {
        worker.postMessage({ type: 'SOLVE_POW', challenge: pendingPoWChallenge.challenge, difficulty: pendingPoWChallenge.difficulty });
    } else {
        const res = sendStrictFrame(JSON.stringify({ type: 'REQ_POW' }));
        if (!res.ok) {
            if (activeOutboxItem) {
                appendSystemMessage('MESSAGE NOT SENT (' + res.reason + ')');
                activeOutboxItem = null;
            }
        }
    }
}

async function generateClientECDH() {
    ecdhKeyPair = await crypto.subtle.generateKey(
        { name: 'ECDH', namedCurve: 'P-256' },
        false,
        ['deriveBits']
    );
    const publicKeyRaw = await crypto.subtle.exportKey('raw', ecdhKeyPair.publicKey);
    return Array.from(new Uint8Array(publicKeyRaw)).map(b => b.toString(16).padStart(2, '0')).join('');
}

async function computeECDHSharedSecret(serverPublicKeyHex) {
    const serverKeyBytes = new Uint8Array(serverPublicKeyHex.match(/.{2}/g).map(h => parseInt(h, 16)));
    const serverKey = await crypto.subtle.importKey(
        'raw', serverKeyBytes, { name: 'ECDH', namedCurve: 'P-256' }, false, []
    );
    const sharedBits = await crypto.subtle.deriveBits(
        { name: 'ECDH', public: serverKey }, ecdhKeyPair.privateKey, 256
    );
    ecdhSharedSecret = new Uint8Array(sharedBits);
    pfsReady = true;
}

function initWorker() {
    return new Promise(async (resolve, reject) => {
        let initSettled = false;
        try {
            const response = await fetch('omega-worker.js');
            if (!response.ok) throw new Error('Failed to fetch cryptographic engine');
            const arrayBuffer = await response.arrayBuffer();

            const hashBuffer = await crypto.subtle.digest('SHA-512', arrayBuffer);
            const hashHex = Array.from(new Uint8Array(hashBuffer)).map(b => b.toString(16).padStart(2, '0')).join('');

            const expectedHash = 'INJECT_EXPECTED_HASH';
            if (hashHex !== expectedHash) {
                console.error('%c[SECURITY] INTEGRITY VIOLATION DETECTED', 'color: red; font-weight: bold;');
                throw new Error('Integrity Check Failed: Cryptographic engine tampered.');
            }

            const blob = new Blob([arrayBuffer], { type: 'application/javascript' });
            worker = new Worker(URL.createObjectURL(blob));

            worker.onmessage = async e => {
                const data = e.data;
                if (data.type === 'INITIALIZED') {
                    pendingInitMessage = { type: 'INIT', user: username, data: data.payload, attestKey: data.attestKey };
                    requestOrSolvePoW();
                    document.querySelectorAll('.active').forEach(e => e.classList.remove('active'));
                    document.getElementById('chat-screen').classList.add('active');
                    setChatConnectedUi(true, 'CONNECTED');
                    initSettled = true;
                    resolve();
                } else if (data.type === 'ATTEST_RESPONSE') {
                    sendStrictFrame(JSON.stringify({ type: 'ATTEST_RESPONSE', signature: data.signature, challenge: data.challenge }));
                } else if (data.type === 'POW_SOLVED') {
                    pendingPoWChallenge = null;
                    if (pendingInitMessage) {
                        const res = sendStrictFrame(JSON.stringify({ ...pendingInitMessage, powNonce: data.nonce }));
                        pendingInitMessage = null;
                        if (!res.ok) appendSystemMessage('INIT FAILED (' + res.reason + ')');
                        drainOutbox();
                    } else if (activeOutboxItem && activeOutboxItem.encryptedPayload) {
                        const obj = { type: 'ASYNC_MSG', user: username, payload: activeOutboxItem.encryptedPayload, powNonce: data.nonce };
                        const res = sendStrictFrame(JSON.stringify(obj));
                        if (res.ok) {
                            appendMessage(activeOutboxItem.text, true, false);
                        } else {
                            appendSystemMessage('MESSAGE NOT SENT (' + res.reason + ')');
                        }
                        activeOutboxItem = null;
                        drainOutbox();
                    }
                } else if (data.type === 'ENCRYPT_VAULT_RESULT') {
                    if (activeOutboxItem && activeOutboxItem.id === data.msgId) {
                        activeOutboxItem.encryptedPayload = data.payload;
                        requestOrSolvePoW();
                    }
                } else if (data.type === 'DECRYPT_MSG_RESULT') {
                    try {
                        const dec = JSON.parse(data.payload);
                        appendMessage(dec.text, false, Boolean(data.isHistory));
                    } catch (err) { appendMessage(data.payload, false, Boolean(data.isHistory)); }
                } else if (data.type === 'DECRYPT_FILE_CHUNK_RESULT') {
                    const { transferId, filename, chunkIndex, totalChunks, payload } = data;
                    const key = transferId || filename;
                    if (!pendingFiles[key]) pendingFiles[key] = { filename, totalChunks, received: {}, receivedCount: 0 };
                    const pf = pendingFiles[key];
                    pf.received[chunkIndex] = new Uint8Array(payload);
                    pf.receivedCount++;
                    if (pf.receivedCount === pf.totalChunks) {
                        let totalLen = 0;
                        for (let i = 0; i < pf.totalChunks; i++) totalLen += pf.received[i].byteLength;
                        const full = new Uint8Array(totalLen);
                        let off = 0;
                        for (let i = 0; i < pf.totalChunks; i++) { full.set(pf.received[i], off); off += pf.received[i].byteLength; }
                        delete pendingFiles[key];
                        handleFileDownload(filename, new Blob([full]));
                    }
                } else if (data.type === 'ERROR') {
                    if (!initSettled) {
                        initSettled = true;
                        reject(data.error);
                    } else {
                        const key = data.transferId || data.filename;
                        if (key && pendingFiles[key]) delete pendingFiles[key];
                        appendSystemMessage('CRYPTO/TRANSFER ERROR: ' + data.error);
                    }
                }
            };
            // PARCHE VULN-1: Pasar el secreto ECDH efímero al Worker para el KDF de dos etapas.
            // ecdhSharedSecret es Uint8Array generada por el ECDH de esta sesión.
            worker.postMessage({ type: 'INIT', username: username, token: userToken, sessionId: sessionId, masterPublicPem: MASTER_PUBLIC_KEY, ecdhSecret: ecdhSharedSecret ? Array.from(ecdhSharedSecret) : null, ecdhPubHex: clientEcdhPubHex, adminEcdhPubHex: adminEcdhPubHex });
        } catch (e) {
            reject(e);
        }
    });
}

async function connect() {
    // ARQ-02: Fresh ephemeral sessionId and clean E2EE state on every new connection
    sessionId = Array.from(crypto.getRandomValues(new Uint8Array(16)), b => b.toString(16).padStart(2, '0')).join('');
    ecdhKeyPair = null;
    ecdhSharedSecret = null;
    pfsReady = false;
    clientEcdhPubHex = '';
    adminEcdhPubHex = '';
    pendingFiles = {};
    pendingPoWChallenge = null;
    pendingInitMessage = null;
    outboxQueue = [];
    activeOutboxItem = null;
    stopNoise();
    if (worker) { worker.terminate(); worker = null; }

    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    ws = new WebSocket(proto + '//' + window.location.host);
    ws.binaryType = 'arraybuffer';
    ws.onopen = () => {
        sendStrictFrame(JSON.stringify({ type: 'HANDSHAKE', sessionId: sessionId }));
        sendNoise();
    };
    ws.onmessage = async (e) => {
        try {
            const view = new DataView(e.data);
            const len = view.getUint32(0, true);
            if (len === 0) return;
            const frame = JSON.parse(new TextDecoder().decode(new Uint8Array(e.data, 4, len)));

            // PFS-FIX: HANDSHAKE_ACK — El servidor ya no hace ECDH.
            // Al recibir el ACK, el cliente genera su par ECDH efímero y envía
            // la clave pública para que el servidor la retransmita al Admin.
            if (frame.type === 'HANDSHAKE_ACK') {
                const clientPubHex = await generateClientECDH();
                clientEcdhPubHex = clientPubHex;
                sendStrictFrame(JSON.stringify({ type: 'ECDH_EXCHANGE', publicKey: clientPubHex }));
                return;
            }

            // PFS-FIX: ECDH_EXCHANGE — Recibe la clave pública del Admin (no del servidor).
            // El servidor solo retransmitió este mensaje sin leerlo (Zero-Knowledge relay).
            // Ahora el cliente computa el secreto compartido localmente con la clave
            // pública del Admin y su propia clave privada ECDH efímera.
            if (frame.type === 'ECDH_EXCHANGE') {
                // P3.2: Verify admin's ECDH signature against master public key
                if (!frame.signature) {
                    ws.close(1008, 'ECDH_NO_SIG');
                    return;
                }
                const ok = await crypto.subtle.verify({ name: 'RSA-PSS', saltLength: 32 },
                    await getAdminVerifyKey(), base64ToBuffer(frame.signature).buffer,
                    new TextEncoder().encode('OMEGA_ECDH:' + sessionId + ':' + frame.publicKey));
                if (!ok) { ws.close(1008, 'ECDH_AUTH_FAIL'); return; }  // fail-closed
                adminEcdhPubHex = frame.publicKey;
                await computeECDHSharedSecret(frame.publicKey);
                // PARCHE HALLAZGO-C: Abortar si el ECDH no completó correctamente.
                if (!ecdhSharedSecret || !pfsReady) {
                    ws.close(1008, 'PFS_NOT_READY');
                    return;
                }
                // Si ya hay un worker activo (re-keying por reconexión del admin),
                // terminarlo y reinicializar con el nuevo secreto compartido.
                if (worker) worker.terminate();
                initWorker().catch(e => alert(e));
                return;
            }

            if (frame.type === 'SESSION_EXPIRED') {
                appendMessage('SESSION EXPIRED — Please reconnect.', false);
                if (worker) worker.terminate();
                return;
            }

            if (frame.type === 'ATTEST_CHALLENGE') {
                if (worker) worker.postMessage({ type: 'ATTEST_CHALLENGE', challenge: frame.challenge });
                return;
            }

            if (frame.type === 'POW_CHALLENGE') {
                pendingPoWChallenge = { challenge: frame.challenge, difficulty: frame.difficulty };
                if (pendingInitMessage || (activeOutboxItem && activeOutboxItem.encryptedPayload)) {
                    worker.postMessage({ type: 'SOLVE_POW', challenge: frame.challenge, difficulty: frame.difficulty });
                }
                return;
            }

            if (frame.type === 'HISTORY' || frame.type === 'NEW_MESSAGE') {
                const record = frame.data ? frame.data.content : frame.content;
                if (!record) return;
                const isHistoryFrame = (frame.type === 'HISTORY');

                if (record.type === 'SERVER_MSG') {
                    const encryptedData = record.payload.encData || record.payload;
                    worker.postMessage({ type: 'DECRYPT_MSG', payload: Array.from(base64ToBuffer(encryptedData)), isHistory: isHistoryFrame });
                } else if (record.user === 'ADMIN' && record.type === 'BROADCAST') {
                    const encryptedData = record.payload.encData || record.payload;
                    worker.postMessage({ type: 'DECRYPT_MSG', payload: Array.from(base64ToBuffer(encryptedData)), isHistory: isHistoryFrame });
                } else if (record.type === 'FILE_META') {
                    appendMessage(`INCOMING FILE: ${record.filename} (${record.totalChunks} chunks, ${record.fileSize} bytes)`, false);
                } else if (record.type === 'FILE_CHUNK') {
                    worker.postMessage({ type: 'DECRYPT_FILE_CHUNK', transferId: record.transferId, payload: Array.from(base64ToBuffer(record.encData)), chunkIndex: record.chunkIndex, totalChunks: record.totalChunks, filename: record.filename });
                }
            } else if (frame.type === 'PURGE_EVENT') {
                clearInterval(attestationInterval);
                revokeAllBlobUrls();
                document.querySelectorAll('.active').forEach(e => e.classList.remove('active'));
                document.getElementById('purge-screen').classList.add('active');
                if (ws) ws.close();
            }
        } catch (err) { }
    };
    ws.onclose = () => {
        clearInterval(attestationInterval);
        stopNoise();
        const dropped = (activeOutboxItem ? 1 : 0) + outboxQueue.length;
        activeOutboxItem = null;
        outboxQueue = [];
        pendingInitMessage = null;
        const connBtn = document.getElementById('connect-btn');
        const statusText = document.getElementById('connection-status');
        if (connBtn) connBtn.disabled = false;
        if (statusText) statusText.textContent = 'DISCONNECTED. TRY AGAIN.';
        setChatConnectedUi(false, 'DISCONNECTED — RELOAD OR RECONNECT');
        if (dropped > 0) appendSystemMessage(dropped + ' QUEUED MESSAGE(S) NOT SENT (DISCONNECTED)');
    };
}

function handleClientLoginSubmit(e) {
    if (e) e.preventDefault();
    username = document.getElementById('username').value.trim();
    const tokenInput = document.getElementById('token-input').value.trim();
    if (!username) return;
    if (!tokenInput) {
        userToken = Array.from(crypto.getRandomValues(new Uint8Array(16)), b => b.toString(16).padStart(2, '0')).join('');
        document.getElementById('token-input').value = userToken;
        const display = document.getElementById('token-display');
        const val = document.getElementById('token-value');
        if (display && val) { val.textContent = userToken; display.style.display = 'block'; }
    } else { userToken = tokenInput; }

    const connBtn = document.getElementById('connect-btn');
    const statusText = document.getElementById('connection-status');
    if (connBtn) connBtn.disabled = true;
    if (statusText) statusText.textContent = 'CONNECTING... WAITING FOR OPERATOR E2EE HANDSHAKE...';

    connect();
}

function handleClientSendSubmit(e) {
    if (e) e.preventDefault();
    const input = document.getElementById('msg-input');
    const text = input.value.trim();
    if (!text) return;
    if (!worker || !ws || ws.readyState !== WebSocket.OPEN) {
        appendSystemMessage('NOT CONNECTED — MESSAGE NOT SENT');
        return;
    }
    const utf8Bytes = new TextEncoder().encode(text).byteLength;
    if (utf8Bytes > MAX_PLAIN_MSG_BYTES) {
        appendSystemMessage(`MESSAGE TOO LONG (${utf8Bytes} BYTES, MAX ${MAX_PLAIN_MSG_BYTES})`);
        return;
    }
    input.value = '';
    outboxQueue.push({ id: Date.now() + '-' + Math.random().toString(16).slice(2), text, encryptedPayload: null });
    drainOutbox();
}

document.getElementById('login-form').addEventListener('submit', handleClientLoginSubmit);
document.getElementById('input-area').addEventListener('submit', handleClientSendSubmit);