'use strict';

function buildTextAad(sessionId, direction, msgType) {
    return new TextEncoder().encode(`${sessionId}:${direction}:${msgType}`);
}

async function deriveSessionKeys(subtle, token, sessionId, ecdhSecretBytes) {
    const enc = new TextEncoder();
    const tokenBuf = enc.encode(token);
    const saltBuf = enc.encode(sessionId);
    const ecdhView = ecdhSecretBytes
        ? (ecdhSecretBytes instanceof Uint8Array ? ecdhSecretBytes : new Uint8Array(ecdhSecretBytes))
        : new Uint8Array(32);

    const pbkdfBase = await subtle.importKey('raw', tokenBuf, 'PBKDF2', false, ['deriveBits']);
    const pbkdfBits = new Uint8Array(await subtle.deriveBits(
        { name: 'PBKDF2', salt: saltBuf, iterations: 600000, hash: 'SHA-256' },
        pbkdfBase,
        256
    ));

    const ikm = new Uint8Array(pbkdfBits.byteLength + ecdhView.byteLength);
    ikm.set(pbkdfBits, 0);
    ikm.set(ecdhView, pbkdfBits.byteLength);

    try {
        const hkdfBase = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey']);
        const deriveSubkey = (label) => subtle.deriveKey(
            { name: 'HKDF', salt: saltBuf, info: enc.encode(label), hash: 'SHA-256' },
            hkdfBase,
            { name: 'AES-GCM', length: 256 },
            false,
            ['encrypt', 'decrypt']
        );
        const [c2aKey, a2cKey, fileKey] = await Promise.all([
            deriveSubkey('omega-v2-c2a'),
            deriveSubkey('omega-v2-a2c'),
            deriveSubkey('omega-v2-file')
        ]);
        return { c2aKey, a2cKey, fileKey };
    } finally {
        pbkdfBits.fill(0);
        ikm.fill(0);
        ecdhView.fill(0);
    }
}

async function solvePoW(subtle, challenge, difficulty) {
    let nonce = 0;
    const enc = new TextEncoder();
    while (true) {
        const candidate = nonce.toString(16) + challenge;
        const hashBuf = await subtle.digest('SHA-256', enc.encode(candidate));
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

async function encryptAesGcmWithIv(cryptoObj, buf, key, additionalData) {
    if (!additionalData || additionalData.byteLength === 0) {
        throw new TypeError('AES-GCM requires non-empty additionalData (AAD)');
    }
    const iv = cryptoObj.getRandomValues(new Uint8Array(12));
    const c = await cryptoObj.subtle.encrypt({ name: 'AES-GCM', iv, additionalData }, key, buf);
    const r = new Uint8Array(iv.length + c.byteLength);
    r.set(iv, 0);
    r.set(new Uint8Array(c), iv.length);
    return r;
}

async function decryptAesGcmWithIv(subtle, key, encryptedData, additionalData) {
    if (!additionalData || additionalData.byteLength === 0) {
        throw new TypeError('AES-GCM requires non-empty additionalData (AAD)');
    }
    const iv = encryptedData.slice(0, 12);
    const ciphertext = encryptedData.slice(12);
    return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv, additionalData }, key, ciphertext));
}

module.exports = {
    buildTextAad,
    deriveSessionKeys,
    solvePoW,
    encryptAesGcmWithIv,
    decryptAesGcmWithIv
};
