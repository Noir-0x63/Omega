'use strict';

const SOCKET_STATE = Object.freeze({
    PENDING_HANDSHAKE: 'PENDING_HANDSHAKE',
    WAIT_ROLE: 'WAIT_ROLE',
    ADMIN_AUTHENTICATING: 'ADMIN_AUTHENTICATING',
    CLIENT_ACTIVE: 'CLIENT_ACTIVE',
    ADMIN_ACTIVE: 'ADMIN_ACTIVE',
    CLOSED: 'CLOSED'
});

const ALLOWED_TYPES_BY_STATE = Object.freeze({
    [SOCKET_STATE.PENDING_HANDSHAKE]: new Set(['HANDSHAKE']),
    [SOCKET_STATE.WAIT_ROLE]: new Set(['ECDH_EXCHANGE', 'REQ_POW', 'REQ_CHALLENGE', 'INIT']),
    [SOCKET_STATE.ADMIN_AUTHENTICATING]: new Set(['ADMIN_AUTH', 'REQ_POW']),
    [SOCKET_STATE.CLIENT_ACTIVE]: new Set(['REQ_POW', 'INIT', 'ASYNC_MSG', 'ATTEST_RESPONSE']),
    [SOCKET_STATE.ADMIN_ACTIVE]: new Set(['ECDH_EXCHANGE', 'SERVER_MSG', 'BROADCAST', 'FILE_META', 'FILE_CHUNK', 'PURGE']),
    [SOCKET_STATE.CLOSED]: new Set()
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

module.exports = {
    SOCKET_STATE,
    ALLOWED_TYPES_BY_STATE,
    clearPhaseTimer,
    clearAllPhaseTimers,
    setPhaseTimer,
    transitionSocketState
};
