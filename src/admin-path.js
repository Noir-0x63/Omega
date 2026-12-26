'use strict';
const crypto = require('crypto');

const HOUR_MS = 3600000;
const DAY_MS = 86400000;

function computeAdminPath(hmacSecret, serverNonce, timestampMs = Date.now()) {
    if (!hmacSecret || !serverNonce) return null;
    const dayNonce = String(Math.floor(timestampMs / DAY_MS));
    const hourlyNonce = String(Math.floor(timestampMs / HOUR_MS));
    return crypto.createHmac('sha256', hmacSecret)
        .update(dayNonce + ':' + hourlyNonce + ':' + serverNonce)
        .digest('hex');
}

function isValidAdminPath(token, hmacSecret, serverNonce, nowMs = Date.now()) {
    if (!hmacSecret || !serverNonce || typeof token !== 'string' || !/^[a-f0-9]{64}$/.test(token)) {
        return false;
    }
    const current = computeAdminPath(hmacSecret, serverNonce, nowMs);
    const previous = computeAdminPath(hmacSecret, serverNonce, nowMs - HOUR_MS);
    if (!current || !previous) return false;
    const tBuf = Buffer.from(token, 'utf8');
    const cBuf = Buffer.from(current, 'utf8');
    const pBuf = Buffer.from(previous, 'utf8');
    return crypto.timingSafeEqual(tBuf, cBuf) || crypto.timingSafeEqual(tBuf, pBuf);
}

module.exports = { computeAdminPath, isValidAdminPath, HOUR_MS, DAY_MS };
