'use strict';
const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const { webcrypto } = crypto;

function createMockElement(id) {
    const listeners = {};
    return {
        id, value: '', textContent: '', innerHTML: '', disabled: false, className: '', style: {},
        children: [], scrollTop: 0, scrollHeight: 100,
        classList: { set: new Set(), add(c) { this.set.add(c); }, remove(c) { this.set.delete(c); } },
        appendChild(c) { this.children.push(c); },
        addEventListener(ev, fn) { (listeners[ev] = listeners[ev] || []).push(fn); },
        async dispatchAsync(ev, evtObj = { preventDefault() {} }) {
            for (const fn of (listeners[ev] || [])) await fn(evtObj);
        },
        focus() {}, click() {}
    };
}

async function run() {
    const adminSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'admin-client.js'), 'utf8');
    const ids = ['file-input', 'pem-upload', 'upload-status', 'passphrase-input', 'auth-btn',
        'login-screen', 'admin-dashboard', 'admin-login-form', 'admin-chat-form', 'admin-status',
        'user-list', 'chat-title', 'messages', 'msg-input', 'send-btn', 'broadcast-btn',
        'purge-btn', 'zip-upload', 'send-zip-btn'];
    const dom = Object.fromEntries(ids.map(id => [id, createMockElement(id)]));
    const sentFrames = [];
    const mockWs = {
        readyState: 1, OPEN: 1,
        send(buf) {
            const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
            const len = view.getUint32(0, true);
            if (len === 0) return;
            sentFrames.push(JSON.parse(new TextDecoder().decode(new Uint8Array(buf.buffer, buf.byteOffset + 4, len))));
        }
    };

    const sandbox = {
        console, crypto: webcrypto,
        window: { crypto: webcrypto },
        navigator: {},
        location: { protocol: 'http:', host: '127.0.0.1:3000', reload() {} },
        TextEncoder, TextDecoder, Uint8Array, DataView, ArrayBuffer, JSON, Date, Math, Promise, setTimeout,
        confirm: () => true, alert: () => {},
        btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
        atob: (s) => Buffer.from(s, 'base64').toString('binary'),
        require: (p) => require(path.resolve(__dirname, '..', 'src', p)),
        WebSocket: Object.assign(function () { return mockWs; }, { OPEN: 1 }),
        document: {
            getElementById: (id) => dom[id] || null,
            createElement: (tag) => createMockElement(tag)
        }
    };
    vm.createContext(sandbox);
    vm.runInContext(adminSrc, sandbox);
    vm.runInContext(`ws = new WebSocket(); selectedSessionId = null;`, sandbox);

    dom['msg-input'].value = 'Alert all!';
    await dom['admin-chat-form'].dispatchAsync('submit');
    assert.strictEqual(sentFrames.length, 0);
    assert.strictEqual(dom['msg-input'].value, 'Alert all!', 'Draft must be preserved when 0 users active');
    assert.ok(dom['messages'].children.some(m => m.textContent.includes('NO ACTIVE USERS FOR BROADCAST')));
    console.log('[PASS] Test 1: Broadcast with 0 active users warns cleanly and preserves draft');

    const keyA = await webcrypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    const keyB = await webcrypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    const sidA = 'a'.repeat(32);
    const sidB = 'b'.repeat(32);
    vm.runInContext(`
        users[sidA] = { username: 'alice', keys: { c2aKey: keyA, a2cKey: keyA, fileKey: keyA }, receiveCounter: 0, sendCounter: 0 };
        users[sidB] = { username: 'bob', keys: { c2aKey: keyB, a2cKey: keyB, fileKey: keyB }, receiveCounter: 0, sendCounter: 0 };
        selectedSessionId = null;
    `, Object.assign(sandbox, { sidA, sidB, keyA, keyB }));

    dom['msg-input'].value = 'System maintenance at 23:00';
    await dom['admin-chat-form'].dispatchAsync('submit');
    assert.strictEqual(sentFrames.length, 2, 'Broadcast must fan out 2 individually encrypted SERVER_MSG frames');
    assert.strictEqual(dom['msg-input'].value, '', 'Input must clear after successful broadcast');

    async function decryptFrame(frame, key, sid) {
        const raw = Buffer.from(frame.payload, 'base64');
        const additionalData = new TextEncoder().encode(`${sid}:a2c:SERVER_MSG`);
        const pt = await webcrypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.subarray(0, 12), additionalData }, key, raw.subarray(12));
        return JSON.parse(new TextDecoder().decode(pt));
    }
    const frameA = sentFrames.find(f => f.targetSession === sidA);
    const frameB = sentFrames.find(f => f.targetSession === sidB);
    assert.ok(frameA && frameB);
    assert.notStrictEqual(frameA.payload, frameB.payload, 'Ciphertexts must be distinct per-session E2EE');
    const decA = await decryptFrame(frameA, keyA, sidA);
    const decB = await decryptFrame(frameB, keyB, sidB);
    assert.strictEqual(JSON.parse(decA.p).text, 'System maintenance at 23:00');
    assert.strictEqual(JSON.parse(decB.p).text, 'System maintenance at 23:00');
    assert.strictEqual(decA.c, 1);
    assert.strictEqual(decB.c, 1);
    console.log('[PASS] Test 2: Broadcast E2EE fan-out delivers distinct encrypted frames to both clients');

    sentFrames.length = 0;
    dom['msg-input'].value = 'x'.repeat(2500);
    await dom['admin-chat-form'].dispatchAsync('submit');
    assert.strictEqual(sentFrames.length, 0);
    assert.strictEqual(dom['msg-input'].value.length, 2500);
    assert.strictEqual(vm.runInContext('users[sidA].sendCounter', sandbox), 1);
    assert.strictEqual(vm.runInContext('users[sidB].sendCounter', sandbox), 1);
    console.log('[PASS] Test 3: Oversized Broadcast message rejected before encrypting without mutating counters');

    mockWs.readyState = 3;
    dom['msg-input'].value = 'Offline broadcast';
    await dom['admin-chat-form'].dispatchAsync('submit');
    assert.strictEqual(sentFrames.length, 0);
    assert.strictEqual(dom['msg-input'].value, 'Offline broadcast');
    assert.strictEqual(vm.runInContext('users[sidA].sendCounter', sandbox), 1);
    console.log('[PASS] Test 4: Disconnected Broadcast preserves draft and counters');
}

run().then(() => {
    console.log('ALL ARQ-06 TESTS PASSED (4/4).');
    process.exit(0);
}).catch((err) => {
    console.error('ARQ-06 TEST FAILED:', err);
    process.exit(1);
});
