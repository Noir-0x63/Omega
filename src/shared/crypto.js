'use strict';

async function deriveKey(subtle, token, salt, ecdhSecret) {
    const enc = new TextEncoder();
    const tokenBuf = enc.encode(token);
    const saltBuf = enc.encode(salt);

    const pbkdfBase = await subtle.importKey('raw', tokenBuf, 'PBKDF2', false, ['deriveBits']);
    const pbkdfBits = await subtle.deriveBits(
        { name: 'PBKDF2', salt: saltBuf, iterations: 600000, hash: 'SHA-256' },
        pbkdfBase,
        256
    );

    const hkdfSalt = ecdhSecret ? new Uint8Array(ecdhSecret) : new Uint8Array(32);
    const hkdfBase = await subtle.importKey('raw', pbkdfBits, 'HKDF', false, ['deriveKey']);
    return subtle.deriveKey(
        {
            name: 'HKDF',
            salt: hkdfSalt,
            info: enc.encode('omega-v1-msg-key'),
            hash: 'SHA-256'
        },
        hkdfBase,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt']
    );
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
    const iv = cryptoObj.getRandomValues(new Uint8Array(12));
    const params = additionalData ? { name: 'AES-GCM', iv, additionalData } : { name: 'AES-GCM', iv };
    const c = await cryptoObj.subtle.encrypt(params, key, buf);
    const r = new Uint8Array(iv.length + c.byteLength);
    r.set(iv, 0);
    r.set(new Uint8Array(c), iv.length);
    return r;
}

async function decryptAesGcmWithIv(subtle, key, encryptedData, additionalData) {
    const iv = encryptedData.slice(0, 12);
    const ciphertext = encryptedData.slice(12);
    const params = additionalData ? { name: 'AES-GCM', iv, additionalData } : { name: 'AES-GCM', iv };
    return new Uint8Array(await subtle.decrypt(params, key, ciphertext));
}

module.exports = {
    deriveKey,
    solvePoW,
    encryptAesGcmWithIv,
    decryptAesGcmWithIv
};
