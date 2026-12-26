'use strict';
const assert = require('assert');
const crypto = require('crypto');
const { computeAdminPath, isValidAdminPath } = require('../src/admin-path');

const secret = crypto.randomBytes(32).toString('hex');
const nonce = crypto.randomBytes(32).toString('hex');

// Test 1: Year & UTC midnight boundary (2026-12-31T23:30:00Z -> 2027-01-01T00:15:00Z)
const tBeforeMidnight = Date.parse('2026-12-31T23:30:00.000Z');
const tAfterMidnight = Date.parse('2027-01-01T00:15:00.000Z');
const tExactGraceEnd = Date.parse('2027-01-01T00:59:59.999Z');
const tExpired = Date.parse('2027-01-01T01:00:00.000Z');

const token23 = computeAdminPath(secret, nonce, tBeforeMidnight);
assert.strictEqual(token23.length, 64);
assert.strictEqual(isValidAdminPath(token23, secret, nonce, tBeforeMidnight), true, 'Token valid in its own hour');
assert.strictEqual(isValidAdminPath(token23, secret, nonce, tAfterMidnight), true, 'Token from 23:30Z MUST remain valid at 00:15Z across UTC midnight/year rollover');
assert.strictEqual(isValidAdminPath(token23, secret, nonce, tExactGraceEnd), true, 'Token valid through 00:59:59.999Z');
assert.strictEqual(isValidAdminPath(token23, secret, nonce, tExpired), false, 'Token MUST expire at 01:00:00.000Z');
console.log('[PASS] Test 1: UTC midnight & year-rollover 1-hour grace window verified');

// Test 2: Exact millisecond boundary 23:59:59.999Z -> 00:00:00.000Z
const tMsBefore = Date.parse('2026-06-15T23:59:59.999Z');
const tMsAfter = Date.parse('2026-06-16T00:00:00.000Z');
const tokMs = computeAdminPath(secret, nonce, tMsBefore);
assert.strictEqual(isValidAdminPath(tokMs, secret, nonce, tMsAfter), true, 'Token from 23:59:59.999Z must be valid at 00:00:00.000Z');
console.log('[PASS] Test 2: Exact millisecond UTC midnight boundary verified');

// Test 3: Malformed / empty / wrong-length / uppercase tokens rejected cleanly
assert.strictEqual(isValidAdminPath('', secret, nonce, tAfterMidnight), false);
assert.strictEqual(isValidAdminPath(null, secret, nonce, tAfterMidnight), false);
assert.strictEqual(isValidAdminPath(token23.slice(0, 63), secret, nonce, tBeforeMidnight), false);
assert.strictEqual(isValidAdminPath(token23 + '0', secret, nonce, tBeforeMidnight), false);
assert.strictEqual(isValidAdminPath(token23.toUpperCase(), secret, nonce, tBeforeMidnight), false);
assert.strictEqual(isValidAdminPath(token23, null, nonce, tBeforeMidnight), false);
console.log('[PASS] Test 3: Malformed, truncated, padded and missing-secret inputs rejected');

console.log('ALL ARQ-07 TESTS PASSED (3/3).');
