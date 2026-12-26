'use strict';
const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const { spawn, spawnSync } = require('child_process');

const REPO_ROOT = path.resolve(__dirname, '..');
const OMEGA_JS = path.join(REPO_ROOT, 'omega.js');
const SERVER_JS = path.join(REPO_ROOT, 'src', 'server.js');

async function run() {
    const tmpData = fs.mkdtempSync(path.join(os.tmpdir(), 'omega-arq08-data-'));
    const { publicKey } = crypto.generateKeyPairSync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });
    fs.writeFileSync(path.join(tmpData, 'master_public.pem'), publicKey);
    fs.writeFileSync(path.join(tmpData, 'master_private.enc'), '{"version":1}');
    fs.writeFileSync(path.join(tmpData, 'server_secrets.enc'), JSON.stringify({
        version: 1,
        adminSalt: crypto.randomBytes(32).toString('hex'),
        adminSecret: crypto.randomBytes(32).toString('hex'),
        serverNonce: crypto.randomBytes(32).toString('hex')
    }));

    try {
        // Test 1: Run `node <abs>/omega.js build` from /tmp (outside repo root)
        const buildRes = spawnSync(process.execPath, [OMEGA_JS, 'build'], {
            cwd: os.tmpdir(),
            env: { ...process.env, OMEGA_DATA_DIR: tmpData },
            encoding: 'utf8'
        });
        assert.strictEqual(buildRes.status, 0, `build from /tmp failed: ${buildRes.stderr}`);
        assert.ok(fs.existsSync(path.join(REPO_ROOT, 'public', 'client.js')));
        assert.ok(fs.existsSync(path.join(REPO_ROOT, 'admin', 'admin.html')));
        assert.ok(fs.existsSync(path.join(REPO_ROOT, 'admin', 'admin-sw.js')));
        console.log('[PASS] Test 1: omega.js build works cleanly from /tmp outside repo root');

        // Test 2: Run `node <abs>/omega.js start` without Tor binary -> zero ENOENT errors
        const startPort = 3498;
        const startProc = spawn(process.execPath, [OMEGA_JS, 'start'], {
            cwd: os.tmpdir(),
            env: { ...process.env, PORT: String(startPort), OMEGA_DATA_DIR: tmpData },
            stdio: ['ignore', 'pipe', 'pipe']
        });
        let out = '';
        let err = '';
        startProc.stdout.on('data', d => { out += d.toString(); });
        startProc.stderr.on('data', d => { err += d.toString(); });

        await new Promise((resolve, reject) => {
            const t = setTimeout(() => reject(new Error('omega.js start timeout: ' + out + err)), 5000);
            startProc.stdout.on('data', (d) => {
                if (d.toString().includes('Running in local relay mode')) { clearTimeout(t); resolve(); }
            });
        });
        await new Promise(r => setTimeout(r, 200));
        startProc.kill('SIGTERM');
        assert.ok(!err.includes('ENOENT'), `Unexpected ENOENT in stderr: ${err}`);
        assert.ok(!err.includes('Tor failed to start'), `Should not attempt to spawn missing Tor binary: ${err}`);
        console.log('[PASS] Test 2: omega.js start without Tor emits single local relay notice and zero ENOENT');

        // Test 3: EADDRINUSE handling — server.start() rejects without printing "started"
        const blocker = http.createServer();
        const busyPort = 3499;
        await new Promise(res => blocker.listen(busyPort, '127.0.0.1', res));
        try {
            const dupRes = spawnSync(process.execPath, [SERVER_JS], {
                env: { ...process.env, PORT: String(busyPort), OMEGA_DATA_DIR: tmpData },
                encoding: 'utf8'
            });
            assert.notStrictEqual(dupRes.status, 0, 'Duplicate port bind must exit non-zero');
            assert.ok(!dupRes.stdout.includes('OMEGA Secure Relay started'), 'Must NOT print started message on EADDRINUSE');
            assert.ok(dupRes.stderr.includes('EADDRINUSE'), `Expected EADDRINUSE in stderr, got: ${dupRes.stderr}`);
            console.log('[PASS] Test 3: EADDRINUSE exits non-zero cleanly without false startup log');
        } finally {
            blocker.close();
        }
    } finally {
        fs.rmSync(tmpData, { recursive: true, force: true });
    }
}

run().then(() => {
    console.log('ALL ARQ-08 TESTS PASSED (3/3).');
    process.exit(0);
}).catch((err) => {
    console.error('ARQ-08 TEST FAILED:', err);
    process.exit(1);
});
