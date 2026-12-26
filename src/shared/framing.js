'use strict';

const FRAME_SIZE = 4096;

function encodeStrictFrameString(payloadStr, getRandomValues) {
    const payload = new TextEncoder().encode(payloadStr);
    if (payload.byteLength + 4 > FRAME_SIZE) {
        return { ok: false, reason: 'PAYLOAD_TOO_LARGE', size: payload.byteLength, byteLength: payload.byteLength };
    }
    const frame = new Uint8Array(FRAME_SIZE);
    new DataView(frame.buffer).setUint32(0, payload.byteLength, true);
    frame.set(payload, 4);
    const padLen = FRAME_SIZE - (4 + payload.byteLength);
    if (padLen > 0) {
        const pad = new Uint8Array(padLen);
        getRandomValues(pad);
        frame.set(pad, 4 + payload.byteLength);
    }
    return { ok: true, frame, byteLength: payload.byteLength };
}

function encodeStrictFrame(obj, getRandomValues) {
    const res = encodeStrictFrameString(JSON.stringify(obj), getRandomValues);
    if (!res.ok) return { ok: false, reason: 'FRAME_TOO_LARGE', size: res.size, byteLength: res.byteLength };
    return res;
}

function decodeStrictFrame(raw) {
    const bytes = raw instanceof Uint8Array ? raw : new Uint8Array(raw);
    if (bytes.byteLength !== FRAME_SIZE) return null;
    const len = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(0, true);
    if (len === 0 || len + 4 > FRAME_SIZE) return null;
    const slice = bytes.subarray(4, 4 + len);
    return JSON.parse(new TextDecoder().decode(slice));
}

function sendStrictFrameOnSocket(socket, obj, getRandomValues, onSendError) {
    if (!socket || socket.readyState !== 1) {
        return { ok: false, reason: 'NOT_CONNECTED' };
    }
    const encoded = encodeStrictFrame(obj, getRandomValues);
    if (!encoded.ok) return encoded;
    try {
        socket.send(encoded.frame);
        return { ok: true };
    } catch (err) {
        if (typeof onSendError === 'function') onSendError(err);
        return { ok: false, reason: 'SEND_FAILED' };
    }
}

module.exports = {
    FRAME_SIZE,
    encodeStrictFrameString,
    encodeStrictFrame,
    decodeStrictFrame,
    sendStrictFrameOnSocket
};
