const { bufferToBase64, base64ToBuffer: base64ToUint8 } = require('./shared/encoding');
const { buildTextAad, deriveSessionKeys, solvePoW: solvePoWShared, encryptAesGcmWithIv, decryptAesGcmWithIv } = require('./shared/crypto');

let sessionKeys = null;
let currentSessionId = '';
let adminPublicKey = null;
let attestSignKey = null;
let initResolver;
const initPromise = new Promise(resolve => { initResolver = resolve; });

let sendCounter = 0;
let receiveCounter = 0;

const fileChunkCounters = {};
const completedTransferIds = new Set();

function secureBufferToBase64(buffer) {
    return bufferToBase64(buffer);
}

function base64ToBuffer(b64) {
    return base64ToUint8(b64).buffer;
}

function deriveKeys(token, sessionId, ecdhSecret) {
    return deriveSessionKeys(crypto.subtle, token, sessionId, ecdhSecret);
}

async function generateAttestKeyPair() {
    return await crypto.subtle.generateKey(
        { name: 'ECDSA', namedCurve: 'P-256' },
        false,
        ['sign', 'verify']
    );
}

function aesGcmEncrypt(key, plaintext, additionalData) {
    return encryptAesGcmWithIv(crypto, plaintext, key, additionalData);
}

function aesGcmDecrypt(key, encryptedData, additionalData) {
    return decryptAesGcmWithIv(crypto.subtle, key, encryptedData, additionalData);
}

function solvePoW(challenge, difficulty) {
    return solvePoWShared(crypto.subtle, challenge, difficulty);
}

self.onmessage = async (e) => {
    const d = e.data;
    try {
        if (d.type === 'INIT') {
            const secretBytes = d.ecdhSecret instanceof Uint8Array
                ? d.ecdhSecret
                : (d.ecdhSecret instanceof ArrayBuffer
                    ? new Uint8Array(d.ecdhSecret)
                    : (Array.isArray(d.ecdhSecret) ? new Uint8Array(d.ecdhSecret) : null));
            if (!secretBytes || secretBytes.byteLength < 32) {
                self.postMessage({ type: 'ERROR', error: 'SEC_FAULT_NO_ECDH' });
                return;
            }

            currentSessionId = d.sessionId;
            completedTransferIds.clear();
            sessionKeys = await deriveKeys(d.token, d.sessionId, secretBytes);

            const attestKeyPair = await generateAttestKeyPair();
            attestSignKey = attestKeyPair.privateKey;

            const pemContents = d.masterPublicPem.replace(/-----(BEGIN|END) PUBLIC KEY-----|\s/g, '');
            const binaryDer = base64ToBuffer(pemContents);
            adminPublicKey = await crypto.subtle.importKey('spki', binaryDer, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);

            const enc = new TextEncoder();

            const ecdhFpBuf = await crypto.subtle.digest('SHA-256', enc.encode(d.ecdhPubHex || ''));
            const ecdhFingerprint = secureBufferToBase64(ecdhFpBuf);
            const adminEcdhFpBuf = await crypto.subtle.digest('SHA-256', enc.encode(d.adminEcdhPubHex || ''));
            const adminEcdhFingerprint = secureBufferToBase64(adminEcdhFpBuf);

            const initPayloadBuf = enc.encode(JSON.stringify({
                token: d.token,
                username: d.username,
                sessionId: d.sessionId,
                ecdhFingerprint: ecdhFingerprint,
                adminEcdhFingerprint: adminEcdhFingerprint,
                ts: Date.now()
            }));
            if (initPayloadBuf.byteLength > 446) {
                crypto.getRandomValues(initPayloadBuf);
                self.postMessage({ type: 'ERROR', error: 'INIT_PAYLOAD_TOO_LARGE' });
                return;
            }
            const encInit = await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, adminPublicKey, initPayloadBuf);
            crypto.getRandomValues(initPayloadBuf);

            const attestPubSpki = await crypto.subtle.exportKey('spki', attestKeyPair.publicKey);

            initResolver();
            self.postMessage({ type: 'INITIALIZED', payload: secureBufferToBase64(encInit), attestKey: secureBufferToBase64(attestPubSpki) });
            return;
        }

        if (d.type === 'ATTEST_CHALLENGE') {
            await initPromise;
            const challengeBuf = new TextEncoder().encode(d.challenge);

            const sig = await crypto.subtle.sign(
                { name: 'ECDSA', hash: { name: 'SHA-256' } },
                attestSignKey,
                challengeBuf
            );
            self.postMessage({ type: 'ATTEST_RESPONSE', signature: secureBufferToBase64(sig), challenge: d.challenge });
            return;
        }

        if (d.type === 'SOLVE_POW') {
            const nonce = await solvePoW(d.challenge, d.difficulty);
            self.postMessage({ type: 'POW_SOLVED', nonce, challenge: d.challenge });
            return;
        }

        await initPromise;

        if (d.type === 'ENCRYPT_MSG') {
            const enc = new TextEncoder();
            sendCounter++;
            const payloadWithCounter = JSON.stringify({ p: d.payload, c: sendCounter, t: Date.now() });
            const plainBuf = enc.encode(payloadWithCounter);
            const aad = buildTextAad(currentSessionId, 'c2a', 'ASYNC_MSG');
            const encData = await aesGcmEncrypt(sessionKeys.c2aKey, plainBuf, aad);
            plainBuf.fill(0);
            self.postMessage({ type: 'ENCRYPT_VAULT_RESULT', payload: secureBufferToBase64(encData), msgId: d.msgId });

        } else if (d.type === 'DECRYPT_MSG') {
            const aad = buildTextAad(currentSessionId, 'a2c', 'SERVER_MSG');
            const decBuf = await aesGcmDecrypt(sessionKeys.a2cKey, new Uint8Array(d.payload), aad);
            const decodedObj = JSON.parse(new TextDecoder().decode(decBuf));
            decBuf.fill(0);
            if (decodedObj.c <= receiveCounter) throw new Error('REPLAY');
            receiveCounter = decodedObj.c;
            self.postMessage({ type: 'DECRYPT_MSG_RESULT', payload: decodedObj.p, msgId: d.msgId, isHistory: Boolean(d.isHistory) });

        } else if (d.type === 'DECRYPT_FILE_CHUNK') {

            const transferKey = d.transferId || d.filename;
            if (completedTransferIds.has(transferKey)) {
                self.postMessage({ type: 'ERROR', error: 'TRANSFER_REPLAY', transferId: d.transferId, filename: d.filename });
                return;
            }
            if (fileChunkCounters[transferKey] !== undefined && d.chunkIndex <= fileChunkCounters[transferKey]) {
                self.postMessage({ type: 'ERROR', error: 'CHUNK_REPLAY', transferId: d.transferId, filename: d.filename });
                return;
            }
            const aad = new TextEncoder().encode(`${d.transferId || ''}:${d.chunkIndex}:${d.totalChunks}:${d.filename || ''}`);
            const decBuf = await aesGcmDecrypt(sessionKeys.fileKey, new Uint8Array(d.payload), aad);
            fileChunkCounters[transferKey] = d.chunkIndex;
            if (typeof d.totalChunks === 'number' && d.chunkIndex >= d.totalChunks - 1) {
                completedTransferIds.add(transferKey);
                delete fileChunkCounters[transferKey];
            }
            self.postMessage({ type: 'DECRYPT_FILE_CHUNK_RESULT', transferId: d.transferId, chunkIndex: d.chunkIndex, totalChunks: d.totalChunks, filename: d.filename, payload: decBuf.buffer }, [decBuf.buffer]);
        }
    } catch (err) { self.postMessage({ type: 'ERROR', error: 'SEC_FAULT_0x1' }); }
};