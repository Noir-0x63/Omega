'use strict';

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

module.exports = {
    SOCKET_STATE,
    clearPhaseTimer,
    clearAllPhaseTimers,
    setPhaseTimer,
    transitionSocketState
};
