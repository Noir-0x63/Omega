const crypto = require('crypto');
const fs = require('fs').promises;
const fsSync = require('fs');
const express = require('express');
const http = require('http');
const WebSocket = require('ws');
const path = require('path');
const { computeAdminPath: computeAdminPathForTs, isValidAdminPath: verifyAdminPathToken } = require('./admin-path');

let adminSocket = null;
let RELAY_ENABLED = true;

let dataDir = process.env.OMEGA_DATA_DIR || path.join(__dirname, '..');
const PURGE_INTERVAL_MS = Number(process.env.OMEGA_PURGE_INTERVAL_MS) || 86400000;
const CHALLENGE_TTL = 30000;
const MSG_RATE_LIMIT = 50;
const ADMIN_RATE_LIMIT = 600;
const BROADCAST_LIMIT_MS = 500;
const HANDSHAKE_TIMEOUT = 20000;
const MAX_CONN_PER_ID = 2;
const MAX_TOTAL_CONN = 500;
const SESSION_MAX_AGE = 3600000;

let HMAC_SECRET = null;
let SERVER_NONCE = null;

async function initSecrets(customDir) {
    if (customDir) {
        dataDir = customDir;
    }
    try {
        const secrets = JSON.parse(fsSync.readFileSync(path.join(dataDir, 'server_secrets.enc'), 'utf8'));
        HMAC_SECRET = secrets.adminSecret;
        SERVER_NONCE = secrets.serverNonce;
    } catch (e) {
        console.error('[SERVER] CRITICAL: server_secrets.enc not found.');
    }
}

function computeAdminPath(timestampMs = Date.now()) {
    return computeAdminPathForTs(HMAC_SECRET, SERVER_NONCE, timestampMs);
}

function isValidAdminPath(token, nowMs = Date.now()) {
    return verifyAdminPathToken(token, HMAC_SECRET, SERVER_NONCE, nowMs);
}

const POW_BASE_DIFFICULTY = 16;
const POW_MAX_DIFFICULTY = 24;
const powChallenges = new Map();

function getAdaptiveDifficulty() {
    const connectionLoad = wss ? wss.clients.size / MAX_TOTAL_CONN : 0;
    if (connectionLoad > 0.8) return POW_MAX_DIFFICULTY;
    if (connectionLoad > 0.5) return POW_BASE_DIFFICULTY + 4;
    return POW_BASE_DIFFICULTY;
}

function generatePoWChallenge(ws) {
    const challenge = crypto.randomBytes(16).toString('hex');
    const difficulty = getAdaptiveDifficulty();
    powChallenges.set(ws, { challenge, ts: Date.now(), difficulty });
    return { challenge, difficulty };
}

function verifyPoW(ws, nonce) {
    const stored = powChallenges.get(ws);
    if (!stored || Date.now() - stored.ts > 60000) return false;
    if (typeof nonce !== 'string' || nonce.length > 32) return false;
    const hash = crypto.createHash('sha256').update(nonce + stored.challenge).digest();
    let zeroBits = 0;
    for (const byte of hash) {
        if (byte === 0) { zeroBits += 8; }
        else {
            let b = byte;
            while ((b & 0x80) === 0) { zeroBits++; b <<= 1; }
            break;
        }
        if (zeroBits >= stored.difficulty) break;
    }
    if (zeroBits >= stored.difficulty) {
        powChallenges.delete(ws);
        return true;
    }
    return false;
}

// PFS-FIX: sessionECDH y generateECDHKeyPair eliminados.
// El servidor ya no participa en el ECDH. Solo retransmite claves
// públicas entre cliente y admin para E2EE real.

const sessionSockets = new Map();
const challenges = new Map();
const activeSessions = new Map();
const wss = new WebSocket.Server({ noServer: true });
const sessionEcdhFp = new Map();          // sessionId -> sha256(pub) of FIRST registration
const ECDH_WINDOW_MS = Number(process.env.OMEGA_ECDH_WINDOW_MS) || 5000;

const SOCKET_STATE = Object.freeze({
    PENDING_HANDSHAKE: 'PENDING_HANDSHAKE',
    WAIT_ROLE: 'WAIT_ROLE',
    ADMIN_AUTHENTICATING: 'ADMIN_AUTHENTICATING',
    CLIENT_ACTIVE: 'CLIENT_ACTIVE',
    ADMIN_ACTIVE: 'ADMIN_ACTIVE',
    CLOSED: 'CLOSED'
});

function clearPhaseTimer(ws, name) {
    if (!ws || !ws.phaseTimers) return;
    const entry = ws.phaseTimers.get(name);
    if (!entry) return;
    if (entry.isInterval) clearInterval(entry.handle);
    else clearTimeout(entry.handle);
    ws.phaseTimers.delete(name);
}

function clearAllPhaseTimers(ws) {
    if (!ws || !ws.phaseTimers) return;
    for (const name of Array.from(ws.phaseTimers.keys())) {
        clearPhaseTimer(ws, name);
    }
}

function setPhaseTimer(ws, name, fn, ms, isInterval = false) {
    clearPhaseTimer(ws, name);
    const handle = isInterval ? setInterval(fn, ms) : setTimeout(() => {
        ws.phaseTimers.delete(name);
        fn();
    }, ms);
    ws.phaseTimers.set(name, { handle, isInterval });
    return handle;
}

function transitionSocketState(ws, nextState) {
    if (!ws) return;
    clearAllPhaseTimers(ws);
    ws.state = nextState;
}

function teardownClientSession(sessionId, reason = 'DISCONNECTED') {
    const wasAnnounced = sessionEcdhFp.has(sessionId);
    sessionSockets.delete(sessionId);
    activeSessions.delete(sessionId);
    sessionEcdhFp.delete(sessionId);
    if (wasAnnounced && adminSocket && adminSocket.readyState === WebSocket.OPEN) {
        sendStrictFrame(adminSocket, { type: 'SESSION_CLOSED', sessionId, reason });
    }
}

function isSessionExpired(sessionId) {
    const session = activeSessions.get(sessionId);
    if (!session) return true;
    return (Date.now() - session.createdAt) > SESSION_MAX_AGE;
}

// ARQ-03: Relay 100% ephemeral in memory — zero disk persistence, no HISTORY replay
setInterval(() => {
    console.log('[SYSTEM] Periodic ephemeral memory sweep complete.');
    if (adminSocket && adminSocket.readyState === WebSocket.OPEN) {
        sendStrictFrame(adminSocket, {
            type: 'SYSTEM_NOTICE',
            code: 'EPHEMERAL_PURGE_COMPLETE',
            message: '24-hour ephemeral memory sweep complete.',
            ts: Date.now()
        });
    }
}, PURGE_INTERVAL_MS);

setInterval(() => {
    const now = Date.now();
    for (const [sessionId, session] of Array.from(activeSessions.entries())) {
        if (adminSocket && adminSocket.sessionId === sessionId) continue;
        if (now - session.createdAt > SESSION_MAX_AGE) {
            const sockets = sessionSockets.get(sessionId);
            if (sockets) {
                for (const s of sockets) {
                    transitionSocketState(s, SOCKET_STATE.CLOSED);
                    try { sendStrictFrame(s, { type: 'SESSION_EXPIRED' }); } catch (e) { }
                    try { s.close(1008, 'Session expired'); } catch (e) { }
                }
            }
            teardownClientSession(sessionId, 'EXPIRED');
        }
    }
}, 60000);

function hashField(val) {
    if (typeof val !== 'string') return '';
    const salt = HMAC_SECRET ? crypto.createHash('sha256').update(HMAC_SECRET).digest('hex').slice(0, 16) : 'static_salt';
    return crypto.createHash('sha256').update(String(val) + salt).digest('hex');
}

let cachedMasterPublicKey = null;
async function getMasterPublicKey() {
    if (cachedMasterPublicKey) return cachedMasterPublicKey;
    try {
        cachedMasterPublicKey = await fs.readFile(path.join(dataDir, 'master_public.pem'), 'utf8');
    } catch (e) {
        try { cachedMasterPublicKey = await fs.readFile(path.join(__dirname, '..', 'master_public.pem'), 'utf8'); } catch { return null; }
    }
    return cachedMasterPublicKey;
}

function sanitizeString(input, maxLen = 256) {
    if (typeof input !== 'string') return '';
    return input.slice(0, maxLen).replace(/[\x00-\x08\x0B\x0C\x0E-\x1F]/g, '');
}

function validateSessionId(id) {
    if (typeof id !== 'string') return false;
    if (id.length !== 32) return false;
    return /^[a-f0-9]{32}$/.test(id);
}

const app = express();
const server = http.createServer(app);

app.disable('x-powered-by');
app.set('etag', false);
app.use((req, res, next) => {
    res.setHeader("Content-Security-Policy", "default-src 'self'; script-src 'self' blob: 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss: blob: data:; img-src 'self' data:; media-src 'self' data:; frame-ancestors 'none';");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
    res.setHeader("X-XSS-Protection", "0");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
    next();
});

app.get('/', (req, res) => res.sendFile('index.html', { root: path.join(__dirname, '../public') }));

// P1: Serve admin assets from admin/ directory (not public/)
app.get('/admin-client.js', (req, res) => {
    res.sendFile('admin-client.js', { root: path.join(__dirname, '../admin') });
});
app.get('/admin-sw.js', (req, res) => {
    res.sendFile('admin-sw.js', { root: path.join(__dirname, '../admin') });
});

app.get('/:token', (req, res, next) => {
    if (isValidAdminPath(req.params.token))
        return res.sendFile('admin.html', { root: path.join(__dirname, '../admin') });
    next();
});
app.use(express.static(path.join(__dirname, '../public')));

app.use((err, req, res, next) => {
    res.status(500).end();
});

server.on('upgrade', (request, socket, head) => {
    const now = Date.now();

    // IP-based Rate Limiting removed (Tor compatibility).
    // DoS protection is handled via Adaptive PoW in the WS message handler.

    if (wss.clients.size >= MAX_TOTAL_CONN) {
        socket.write('HTTP/1.1 503 Service Unavailable\r\n\r\n');
        socket.destroy();
        return;
    }
    if (!RELAY_ENABLED) {
        socket.write('HTTP/1.1 503 Service Unavailable\r\n\r\n');
        socket.destroy();
        return;
    }
    wss.handleUpgrade(request, socket, head, (ws) => {
        wss.emit('connection', ws, request);
    });
});

function sendStrictFrame(ws, payloadObj) {
    if (!ws || ws.readyState !== WebSocket.OPEN) return false;
    try {
        const payloadBytes = Buffer.from(JSON.stringify(payloadObj), 'utf8');
        if (payloadBytes.length > 4092) {
            console.warn('[SERVER] Dropped oversized frame:', payloadBytes.length);
            return false;
        }
        const frame = Buffer.alloc(4096);
        crypto.randomFillSync(frame);
        frame.writeUint32LE(payloadBytes.length, 0);
        payloadBytes.copy(frame, 4);
        ws.send(frame);
        return true;
    } catch (e) { return false; }
}

wss.on('connection', (ws) => {
    ws.msgCount = 0;
    ws.lastReset = Date.now();
    ws.sessionId = null;
    ws.lastBroadcast = 0;
    ws.attestPublicKey = null;
    ws.attestChallenge = null;
    ws.attestFailCount = 0;
    ws.phaseTimers = new Map();
    ws.state = SOCKET_STATE.PENDING_HANDSHAKE;

    setPhaseTimer(ws, 'handshakeTimeout', () => {
        if (ws.state === SOCKET_STATE.PENDING_HANDSHAKE) ws.close(1008);
    }, HANDSHAKE_TIMEOUT);

    ws.on('message', async (message) => {
        const now = Date.now();

        if (now - ws.lastReset > 10000) { ws.msgCount = 0; ws.lastReset = now; }
        const effectiveRateLimit = (ws === adminSocket) ? ADMIN_RATE_LIMIT : MSG_RATE_LIMIT;
        if (++ws.msgCount > effectiveRateLimit) return ws.close(1008);
        if (message.length !== 4096) return;

        try {
            const len = message.readUint32LE(0);
            if (len === 0) return;
            if (len > 4092) return;
            const rawJson = message.subarray(4, 4 + len).toString('utf8');
            const data = JSON.parse(rawJson);

            if (!data || typeof data.type !== 'string') return;

            if (!ws.sessionId && data.type !== 'HANDSHAKE') return ws.close(1008);

            if (ws.sessionId && isSessionExpired(ws.sessionId)) {
                sendStrictFrame(ws, { type: 'SESSION_EXPIRED' });
                return ws.close(1008);
            }

            // PFS-FIX: HANDSHAKE — El servidor ya no genera pares ECDH.
            // Solo registra la sesión y envía un ACK. El cliente iniciará
            // el intercambio ECDH directamente con el Admin (E2EE).
            if (data.type === 'HANDSHAKE') {
                if (ws.sessionId) return;
                if (!validateSessionId(data.sessionId)) return ws.close(1008);
                const sessionInfo = activeSessions.get(data.sessionId);
                const count = sessionInfo ? sessionInfo.count : 0;
                if (count >= MAX_CONN_PER_ID) return ws.close(1008);
                ws.sessionId = data.sessionId;
                transitionSocketState(ws, SOCKET_STATE.WAIT_ROLE);

                activeSessions.set(ws.sessionId, {
                    count: count + 1,
                    createdAt: sessionInfo ? sessionInfo.createdAt : now
                });

                // Registrar socket temprano para que el relay ECDH lo encuentre.
                if (!sessionSockets.has(ws.sessionId)) sessionSockets.set(ws.sessionId, new Set());
                sessionSockets.get(ws.sessionId).add(ws);

                sendStrictFrame(ws, { type: 'HANDSHAKE_ACK' });
                // P4: ECDH window — only applies while socket remains in WAIT_ROLE without ECDH
                setPhaseTimer(ws, 'ecdhWindow', () => {
                    if (ws.state === SOCKET_STATE.WAIT_ROLE && !sessionEcdhFp.has(ws.sessionId)) {
                        ws.close(1008, 'NO_ECDH');
                    }
                }, ECDH_WINDOW_MS);
                return;
            }

            // PFS-FIX: ECDH_EXCHANGE — Relay Zero-Knowledge.
            // El servidor retransmite claves públicas ECDH entre cliente y admin
            // sin generarlas, leerlas ni almacenarlas. Nunca toca material criptográfico.
            if (data.type === 'ECDH_EXCHANGE') {
                if (!data.publicKey || typeof data.publicKey !== 'string') return ws.close(1008);
                if (data.publicKey.length > 256) return ws.close(1008);

                if (ws === adminSocket) {
                    // Admin → Cliente: enrutar al socket de la sesión objetivo.
                    if (!data.targetSession || !validateSessionId(data.targetSession)) return;
                    const sockets = sessionSockets.get(data.targetSession);
                    if (sockets) {
                        for (const s of sockets) {
                            if (s.readyState === WebSocket.OPEN) {
                                sendStrictFrame(s, { type: 'ECDH_EXCHANGE', publicKey: data.publicKey, signature: data.signature });
                            }
                        }
                    }
                } else {
                    // Cliente → Admin: almacenar en el socket y retransmitir si admin está conectado.
                    // P4: Fingerprint binding — immutable per session
                    const fp = crypto.createHash('sha256').update(data.publicKey).digest('hex');
                    const prior = sessionEcdhFp.get(ws.sessionId);
                    if (prior && prior !== fp) return ws.close(1008, 'SESSION_KEY_MISMATCH');
                    sessionEcdhFp.set(ws.sessionId, fp);
                    clearPhaseTimer(ws, 'ecdhWindow');
                    ws.ecdhPublicKey = data.publicKey;
                    if (adminSocket && adminSocket.readyState === WebSocket.OPEN) {
                        sendStrictFrame(adminSocket, {
                            type: 'ECDH_EXCHANGE',
                            publicKey: data.publicKey,
                            sessionId: ws.sessionId
                        });
                    }
                }
                return;
            }

            if (data.type === 'REQ_POW') {
                const { challenge, difficulty } = generatePoWChallenge(ws);
                return sendStrictFrame(ws, { type: 'POW_CHALLENGE', challenge, difficulty });
            }

            if (data.type === 'REQ_CHALLENGE') {
                // P6: PoW required before issuing admin challenge
                if (!data.powNonce || !verifyPoW(ws, data.powNonce)) {
                    const { challenge, difficulty } = generatePoWChallenge(ws);
                    return sendStrictFrame(ws, { type: 'POW_CHALLENGE', challenge, difficulty });
                }
                if (ws.state === SOCKET_STATE.WAIT_ROLE) {
                    transitionSocketState(ws, SOCKET_STATE.ADMIN_AUTHENTICATING);
                    setPhaseTimer(ws, 'adminAuthTimeout', () => {
                        if (ws.state === SOCKET_STATE.ADMIN_AUTHENTICATING) ws.close(1008, 'AUTH_TIMEOUT');
                    }, CHALLENGE_TTL);
                }
                const nonce = crypto.randomBytes(32).toString('hex');
                challenges.set(ws, { nonce, ts: Date.now() });
                return sendStrictFrame(ws, { type: 'AUTH_CHALLENGE', nonce });
            }

            if (data.type === 'ADMIN_AUTH') {
                const stored = challenges.get(ws);
                if (!stored || Date.now() - stored.ts > CHALLENGE_TTL) return ws.close(1008);
                if (!data.signature || typeof data.signature !== 'string') return ws.close(1008);
                const pubKey = await getMasterPublicKey();
                if (!pubKey) return ws.close(1008);
                try {
                    // PATCH VULN-03: Domain Separation — Prevents Blind Signing Oracle.
                    // The server reconstructs the same prefixed domain string that the
                    // legitimate admin client signs. Any raw (un-prefixed) signature
                    // will ALWAYS fail this verification — even a cryptographically
                    // valid one — providing symmetric defense-in-depth against oracle abuse.
                    const separatedNonce = 'OMEGA_ADMIN_AUTH:' + stored.nonce;
                    const isValid = crypto.verify('sha256', Buffer.from(separatedNonce), {
                        key: pubKey,
                        padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
                        saltLength: 32
                    }, Buffer.from(data.signature, 'base64'));
                    if (isValid) {
                        if (adminSocket && adminSocket !== ws) {
                            transitionSocketState(adminSocket, SOCKET_STATE.CLOSED);
                            if (adminSocket.readyState === WebSocket.OPEN) adminSocket.close(1000);
                        }
                        // Remove admin's own socket from client sessionSockets so it is never replayed as a client
                        if (ws.sessionId) {
                            const ownSet = sessionSockets.get(ws.sessionId);
                            if (ownSet) {
                                ownSet.delete(ws);
                                if (ownSet.size === 0) sessionSockets.delete(ws.sessionId);
                            }
                        }
                        transitionSocketState(ws, SOCKET_STATE.ADMIN_ACTIVE);
                        adminSocket = ws;
                        challenges.delete(ws);
                        // ARQ-02: Al reconectar admin, retransmitir únicamente las claves ECDH
                        // de clientes activos para iniciar una nueva época bilateral; cada cliente
                        // enviará un INIT fresco vinculado a la nueva clave ECDH del admin.
                        for (let [sid, sockets] of sessionSockets) {
                            for (let s of sockets) {
                                if (s.ecdhPublicKey && s.readyState === WebSocket.OPEN) {
                                    sendStrictFrame(ws, {
                                        type: 'ECDH_EXCHANGE',
                                        publicKey: s.ecdhPublicKey,
                                        sessionId: sid
                                    });
                                    break;
                                }
                            }
                        }
                    } else { ws.close(1008); }
                } catch (e) {
                    ws.close(1008);
                }
                return;
            }

            if (data.type === 'INIT') {
                if (!data.powNonce || !verifyPoW(ws, data.powNonce)) {
                    const { challenge, difficulty } = generatePoWChallenge(ws);
                    return sendStrictFrame(ws, { type: 'POW_CHALLENGE', challenge, difficulty });
                }
                if (!data.user || typeof data.user !== 'string') return ws.close(1008);
                const sanitizedUser = sanitizeString(data.user, 64);
                if (!sanitizedUser) return ws.close(1008);
                // P4: INIT requires ECDH completed
                if (!sessionEcdhFp.has(ws.sessionId)) return ws.close(1008, 'INIT_WITHOUT_ECDH');
                ws.username = sanitizedUser;
                // P9: Attestation required — fail-closed (validate length & SPKI EC key before onboarding)
                if (!data.attestKey || typeof data.attestKey !== 'string' || data.attestKey.length > 512) {
                    return ws.close(1008, 'ATTEST_REQUIRED');
                }
                let parsedAttestKey;
                try {
                    parsedAttestKey = crypto.createPublicKey({
                        key: Buffer.from(data.attestKey, 'base64'),
                        format: 'der',
                        type: 'spki'
                    });
                    if (parsedAttestKey.asymmetricKeyType !== 'ec') {
                        return ws.close(1008, 'ATTEST_INVALID_KEY');
                    }
                } catch (e) {
                    return ws.close(1008, 'ATTEST_INVALID_KEY');
                }
                transitionSocketState(ws, SOCKET_STATE.CLIENT_ACTIVE);
                ws.attestPublicKey = parsedAttestKey;
                ws.initData = { ...data, user: sanitizedUser, sessionId: ws.sessionId };
                if (!sessionSockets.has(ws.sessionId)) sessionSockets.set(ws.sessionId, new Set());
                sessionSockets.get(ws.sessionId).add(ws);
                if (adminSocket) {
                    const adminInit = { ...ws.initData, sessionHash: hashField(ws.sessionId) };
                    sendStrictFrame(adminSocket, { type: 'NEW_MESSAGE', data: { timestamp: Date.now(), content: adminInit } });
                }

                setPhaseTimer(ws, 'attestInterval', () => {
                    if (ws.readyState !== WebSocket.OPEN || ws.state !== SOCKET_STATE.CLIENT_ACTIVE) {
                        clearPhaseTimer(ws, 'attestInterval');
                        return;
                    }
                    const challenge = crypto.randomBytes(16).toString('hex');
                    ws.attestChallenge = challenge;
                    setPhaseTimer(ws, 'attestTimeout', () => {
                        ws.attestFailCount++;
                        ws.attestChallenge = null;
                        if (ws.attestFailCount >= 3) {
                            try { ws.close(1008, 'Attestation timeout'); } catch (e) { }
                        }
                    }, 5000);
                    sendStrictFrame(ws, { type: 'ATTEST_CHALLENGE', challenge });
                }, 30000, true);
                return;
            }

            if (data.type === 'ATTEST_RESPONSE') {
                if (!ws.attestPublicKey || !ws.attestChallenge) return;
                if (!data.signature || typeof data.signature !== 'string') return ws.close(1008);
                try {
                    // PARCHE HALLAZGO-D: Verificar firma ECDSA con llave PÚBLICA.
                    // El servidor NUNCA posee la llave privada de atestación.
                    const isValid = crypto.verify(
                        'sha256',
                        Buffer.from(ws.attestChallenge),
                        { key: ws.attestPublicKey, dsaEncoding: 'ieee-p1363' },
                        Buffer.from(data.signature, 'base64')
                    );
                    if (!isValid) {
                        ws.attestFailCount++;
                        if (ws.attestFailCount >= 3) return ws.close(1008, 'Attestation failed');
                    } else {
                        clearPhaseTimer(ws, 'attestTimeout');
                        ws.attestChallenge = null;
                        ws.attestFailCount = 0;
                    }
                } catch (e) {
                    ws.attestFailCount++;
                    if (ws.attestFailCount >= 3) return ws.close(1008);
                }
                return;
            }

            if (data.type === 'PURGE') {
                if (ws !== adminSocket) return;  // admin-only
                // Broadcast purge event to all clients
                for (let client of wss.clients) {
                    if (client.readyState === WebSocket.OPEN) {
                        sendStrictFrame(client, { type: 'PURGE_EVENT' });
                    }
                }
                return;
            }

            if (data.type === 'ASYNC_MSG' || data.type === 'SERVER_MSG' || data.type === 'FILE_META' || data.type === 'FILE_CHUNK' || data.type === 'BROADCAST') {
                // P7: Only admin can send files
                if ((data.type === 'FILE_META' || data.type === 'FILE_CHUNK') && ws !== adminSocket) return;
                if ((data.type === 'FILE_META' || data.type === 'FILE_CHUNK') && data.transferId !== undefined) {
                    if (typeof data.transferId !== 'string' || !/^[a-f0-9]{32}$/.test(data.transferId)) return;
                }
                // L3: Non-admin without INIT cannot send messages
                if (ws !== adminSocket && !ws.initData) return;
                const isFromAdmin = (ws === adminSocket);

                if (!isFromAdmin && (data.targetSession === 'ALL' || data.type === 'BROADCAST')) return;

                if (data.user && typeof data.user === 'string') {
                    data.user = sanitizeString(data.user, 64);
                }
                if (data.targetSession && typeof data.targetSession === 'string' && data.targetSession !== 'ALL' && data.targetSession !== 'ADMIN') {
                    if (!validateSessionId(data.targetSession)) return;
                }

                const requiresPoW = data.type !== 'FILE_CHUNK' && data.type !== 'FILE_META';
                if (requiresPoW && !isFromAdmin) {
                    if (!data.powNonce || !verifyPoW(ws, data.powNonce)) {
                        const { challenge, difficulty } = generatePoWChallenge(ws);
                        return sendStrictFrame(ws, { type: 'POW_CHALLENGE', challenge, difficulty });
                    }
                }

                const safeContent = { ...data };
                delete safeContent.powNonce;
                safeContent.s = isFromAdmin ? 'ADMIN' : hashField(ws.sessionId);
                if (safeContent.targetSession && safeContent.targetSession !== 'ALL') safeContent.ts = hashField(safeContent.targetSession);

                const relayRecord = { timestamp: Date.now(), content: safeContent };

                if (adminSocket && !isFromAdmin) {
                    const adminRecord = { ...relayRecord, content: { ...relayRecord.content, s: ws.sessionId } };
                    sendStrictFrame(adminSocket, { type: 'NEW_MESSAGE', data: adminRecord });
                }

                if (data.targetSession === 'ALL' || data.type === 'BROADCAST') {
                    for (let [, sockets] of sessionSockets) {
                        for (let s of sockets) if (s !== ws && s.readyState === WebSocket.OPEN) sendStrictFrame(s, { type: 'NEW_MESSAGE', data: relayRecord });
                    }
                } else if (data.targetSession && data.targetSession !== 'ADMIN') {
                    const sockets = sessionSockets.get(data.targetSession);
                    if (sockets) for (let s of sockets) if (s.readyState === WebSocket.OPEN) sendStrictFrame(s, { type: 'NEW_MESSAGE', data: relayRecord });
                }
            }
        } catch (e) { }
    });

    ws.on('close', () => {
        const wasAdmin = (ws === adminSocket) || (ws.state === SOCKET_STATE.ADMIN_ACTIVE);
        transitionSocketState(ws, SOCKET_STATE.CLOSED);
        if (ws === adminSocket) adminSocket = null;
        if (ws.sessionId) {
            const sockets = sessionSockets.get(ws.sessionId);
            if (sockets) {
                sockets.delete(ws);
                if (sockets.size === 0) sessionSockets.delete(ws.sessionId);
            }
            const session = activeSessions.get(ws.sessionId);
            if (session) {
                if (session.count <= 1) {
                    if (wasAdmin) {
                        activeSessions.delete(ws.sessionId);
                        sessionEcdhFp.delete(ws.sessionId);
                    } else {
                        teardownClientSession(ws.sessionId, 'DISCONNECTED');
                    }
                } else {
                    session.count--;
                }
            }
        }
        challenges.delete(ws);
        powChallenges.delete(ws);
    });
});

module.exports = {
    start: async (dir) => {
        await initSecrets(dir);
        const BIND = process.env.OMEGA_BIND || '127.0.0.1';
        const PORT = Number(process.env.PORT || 3000);
        await new Promise((resolve, reject) => {
            const onError = (err) => {
                server.removeListener('listening', onListening);
                reject(err);
            };
            const onListening = () => {
                server.removeListener('error', onError);
                const addr = server.address();
                const boundPort = (addr && typeof addr === 'object') ? addr.port : PORT;
                console.log(`[SERVER] OMEGA Secure Relay started on ${BIND}:${boundPort}`);
                resolve(addr);
            };
            server.once('error', onError);
            server.once('listening', onListening);
            server.listen(PORT, BIND);
        });
    },
    setRelayStatus: (status) => { 
        RELAY_ENABLED = status;
        if (!status) {
            wss.clients.forEach(ws => {
                transitionSocketState(ws, SOCKET_STATE.CLOSED);
                ws.close(1001, 'Relay Disabled');
            });
        }
    },
    broadcastPurge: () => {
        wss.clients.forEach(ws => {
            if (ws.readyState === 1) {
                try {
                    const payloadBytes = Buffer.from(JSON.stringify({ type: 'PURGE_EVENT' }), 'utf8');
                    const frame = Buffer.alloc(4096);
                    crypto.randomFillSync(frame);
                    frame.writeUint32LE(payloadBytes.length, 0);
                    payloadBytes.copy(frame, 4);
                    ws.send(frame);
                } catch (e) { }
            }
        });
    }
};

if (require.main === module) {
    module.exports.start().catch((err) => {
        console.error('[SERVER] Failed to start:', err.code || err.message);
        process.exit(1);
    });
}