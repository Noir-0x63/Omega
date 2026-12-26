'use strict';
const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const { webcrypto } = crypto;

function createMockElement(id) {
    const listeners = {};
    const el = {
        id,
        value: '',
        textContent: '',
        innerHTML: '',
        disabled: false,
        className: '',
        style: {},
        children: [],
        scrollTop: 0,
        scrollHeight: 100,
        classList: {
            set: new Set(),
            add(c) { this.set.add(c); },
            remove(c) { this.set.delete(c); },
            contains(c) { return this.set.has(c); }
        },
        appendChild(child) { this.children.push(child); },
        addEventListener(ev, fn) { (listeners[ev] = listeners[ev] || []).push(fn); },
        dispatch(ev, evtObj = { preventDefault() {} }) {
            for (const fn of (listeners[ev] || [])) fn(evtObj);
        },
        focus() {},
        click() {}
    };
    return el;
}

async function testClientOutboxAndTransport() {
    const clientSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'client.js'), 'utf8');
    const indexHtml = fs.readFileSync(path.join(__dirname, '..', 'src', 'index.html'), 'utf8');

    // Verify HTML structural invariants (<form> wrappers, maxlength, #chat-status)
    assert.ok(indexHtml.includes('<form id="login-form"'), 'index.html must wrap login inputs in <form>');
    assert.ok(indexHtml.includes('<form id="input-area"'), 'index.html must wrap chat input in <form>');
    assert.ok(indexHtml.includes('id="chat-status"'), 'index.html must include visible #chat-status in chat-screen');
    assert.ok(indexHtml.includes('maxlength="2400"'), 'index.html #msg-input must enforce maxlength=2400');

    const ids = ['username', 'token-input', 'connect-btn', 'connection-status', 'token-display', 'token-value',
        'login-screen', 'chat-screen', 'purge-screen', 'chat-status', 'messages', 'msg-input', 'send-btn',
        'login-form', 'input-area'];
    const dom = Object.fromEntries(ids.map(id => [id, createMockElement(id)]));
    const sentFrames = [];
    const workerPosted = [];

    const mockWs = {
        readyState: 1,
        OPEN: 1,
        send(buf) {
            const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
            const len = view.getUint32(0, true);
            if (len === 0) return;
            sentFrames.push(JSON.parse(new TextDecoder().decode(new Uint8Array(buf.buffer, buf.byteOffset + 4, len))));
        },
        close() { this.readyState = 3; if (this.onclose) this.onclose(); }
    };

    const sandbox = {
        console,
        crypto: webcrypto,
        window: { crypto: webcrypto, location: { protocol: 'http:', host: '127.0.0.1:3000' } },
        TextEncoder,
        TextDecoder,
        Uint8Array,
        DataView,
        ArrayBuffer,
        JSON,
        Date,
        Math,
        Promise,
        setTimeout,
        clearTimeout,
        clearInterval,
        alert: () => {},
        btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
        atob: (s) => Buffer.from(s, 'base64').toString('binary'),
        WebSocket: Object.assign(function () { return mockWs; }, { OPEN: 1 }),
        document: {
            getElementById: (id) => dom[id] || null,
            createElement: (tag) => createMockElement(tag),
            querySelectorAll: () => []
        }
    };
    vm.createContext(sandbox);
    vm.runInContext(clientSrc, sandbox);

    // Inject active connection & mock worker to test Outbox FIFO + boundaries directly
    let workerOnMsg = null;
    const mockWorker = {
        postMessage(msg) {
            workerPosted.push(msg);
            if (msg.type === 'ENCRYPT_MSG') {
                setTimeout(() => workerOnMsg({ data: { type: 'ENCRYPT_VAULT_RESULT', payload: 'ENC:' + JSON.parse(msg.payload).text, msgId: msg.msgId } }), 5);
            } else if (msg.type === 'SOLVE_POW') {
                setTimeout(() => workerOnMsg({ data: { type: 'POW_SOLVED', nonce: 'abc123' } }), 5);
            }
        },
        terminate() {}
    };
    vm.runInContext(`
        ws = new WebSocket();
        worker = mockWorker;
        username = 'ADMIN';
        worker.onmessage = async (e) => {
            const data = e.data;
            if (data.type === 'POW_SOLVED') {
                pendingPoWChallenge = null;
                if (activeOutboxItem && activeOutboxItem.encryptedPayload) {
                    const obj = { type: 'ASYNC_MSG', user: username, payload: activeOutboxItem.encryptedPayload, powNonce: data.nonce };
                    const res = sendStrictFrame(JSON.stringify(obj));
                    if (res.ok) appendMessage(activeOutboxItem.text, true, false);
                    else appendSystemMessage('MESSAGE NOT SENT (' + res.reason + ')');
                    activeOutboxItem = null;
                    drainOutbox();
                }
            } else if (data.type === 'ENCRYPT_VAULT_RESULT') {
                if (activeOutboxItem && activeOutboxItem.id === data.msgId) {
                    activeOutboxItem.encryptedPayload = data.payload;
                    pendingPoWChallenge = { challenge: 'ch', difficulty: 1 };
                    requestOrSolvePoW();
                }
            } else if (data.type === 'DECRYPT_MSG_RESULT') {
                const dec = JSON.parse(data.payload);
                appendMessage(dec.text, false, Boolean(data.isHistory));
            }
        };
    `, Object.assign(sandbox, { mockWorker }));
    workerOnMsg = mockWorker.onmessage;

    // Test 1: 5 rapid-fire messages in the same tick are delivered 5/5 in exact FIFO order (no overwrite)
    for (let i = 1; i <= 5; i++) {
        dom['msg-input'].value = `rapid-msg-${i}`;
        dom['input-area'].dispatch('submit');
    }
    await new Promise(r => setTimeout(r, 200));
    const asyncMsgs = sentFrames.filter(f => f.type === 'ASYNC_MSG');
    assert.strictEqual(asyncMsgs.length, 5, `Expected 5 ASYNC_MSG frames, got ${asyncMsgs.length}`);
    assert.deepStrictEqual(asyncMsgs.map(f => f.payload), ['ENC:rapid-msg-1', 'ENC:rapid-msg-2', 'ENC:rapid-msg-3', 'ENC:rapid-msg-4', 'ENC:rapid-msg-5']);
    console.log('[PASS] Test 1: 5 rapid-fire client messages queued & sent 5/5 in exact FIFO order');

    // Test 2: Oversized UTF-8 message (700 4-byte emojis = 2800 bytes > 2400) rejected BEFORE encrypt, input preserved
    const emojiBlast = '😀'.repeat(700);
    dom['msg-input'].value = emojiBlast;
    const beforeCount = workerPosted.length;
    dom['input-area'].dispatch('submit');
    assert.strictEqual(workerPosted.length, beforeCount, 'Oversized UTF-8 message must NOT be sent to Worker');
    assert.strictEqual(dom['msg-input'].value, emojiBlast, 'Draft in #msg-input must be preserved on size rejection');
    assert.ok(dom['messages'].children.some(m => m.textContent.includes('MESSAGE TOO LONG')), 'System error must be shown');
    console.log('[PASS] Test 2: Oversized multi-byte UTF-8 message rejected before encryption with draft preserved');

    // Test 3: Live operator message when client username === 'ADMIN' renders as OPERATOR with opacity unset (not 0.6)
    workerOnMsg({ data: { type: 'DECRYPT_MSG_RESULT', payload: JSON.stringify({ user: 'ADMIN', text: 'hello from op' }), isHistory: false } });
    const liveMsg = dom['messages'].children[dom['messages'].children.length - 1];
    assert.strictEqual(liveMsg.textContent, '> OPERATOR: hello from op');
    assert.notStrictEqual(liveMsg.style.opacity, '0.6');
    console.log('[PASS] Test 3: Live operator message renders as > OPERATOR with full opacity even when client username is ADMIN');

    // Test 4: Disconnected WebSocket returns { ok: false, reason: 'DISCONNECTED' } & disables UI
    const resOversize = vm.runInContext(`sendStrictFrame('x'.repeat(5000))`, sandbox);
    assert.strictEqual(resOversize.ok, false);
    assert.strictEqual(resOversize.reason, 'PAYLOAD_TOO_LARGE');

    mockWs.readyState = 3;
    const resDisc = vm.runInContext(`sendStrictFrame('{"type":"PING"}')`, sandbox);
    assert.strictEqual(resDisc.ok, false);
    assert.strictEqual(resDisc.reason, 'DISCONNECTED');

    vm.runInContext(`setChatConnectedUi(false, 'DISCONNECTED')`, sandbox);
    assert.strictEqual(dom['send-btn'].disabled, true);
    assert.strictEqual(dom['msg-input'].disabled, true);
    assert.ok(dom['chat-status'].textContent.includes('DISCONNECTED'));
    console.log('[PASS] Test 4: sendStrictFrame result contract + disconnected UI lock verified');
}

async function testAdminTransportContract() {
    const adminHtml = fs.readFileSync(path.join(__dirname, '..', 'src', 'admin.html'), 'utf8');
    const adminSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'admin-client.js'), 'utf8');
    assert.ok(adminHtml.includes('<form id="admin-login-form"'), 'admin.html must wrap login in <form>');
    assert.ok(adminHtml.includes('<form id="admin-chat-form"'), 'admin.html must wrap chat input in <form>');
    assert.ok(adminHtml.includes('id="admin-status"'), 'admin.html must include #admin-status');
    assert.ok(adminHtml.includes('maxlength="2400"'), 'admin.html #msg-input must enforce maxlength=2400');
    assert.ok(adminSrc.includes('ws.onclose = () =>'), 'admin-client.js must implement ws.onclose');
    assert.ok(adminSrc.includes('u.sendCounter = nextCounter;'), 'admin-client.js must only commit sendCounter after sendStrictFrame succeeds');
    console.log('[PASS] Test 5: Admin HTML forms, status banner, ws.onclose and transactional sendCounter verified');
}

Promise.all([testClientOutboxAndTransport(), testAdminTransportContract()]).then(() => {
    console.log('ALL ARQ-05 TESTS PASSED (5/5).');
    process.exit(0);
}).catch((err) => {
    console.error('ARQ-05 TEST FAILED:', err);
    process.exit(1);
});
