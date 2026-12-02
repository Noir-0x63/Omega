# Project Map — OMEGA Protocol v3.1 (IRONCLAD)

> Neutral inventory document generated during the documentation reset.
> Last update: 2026-08-11.
> Purpose: preserve the technical map of the v3.1 state before the documentation
> rewrite. It contains no audit verdicts.

## 1. System purpose

Ephemeral E2EE communication relay operated over a Tor Hidden Service. An operator
(Admin) manages multiple terminals (clients) from a web panel. All encryption
occurs in the browser (WebCrypto API) inside an isolated Web Worker;
the Node.js server acts as a relay without access to the cryptographic material of
the messages.

## 2. File inventory (HEAD state)

### Root

| File | Lines | Role |
|---------|--------|-----|
| `src/server.js` | 601 | HTTP/WS relay: sessions, PoW, ECDH relay, attestation, vault |
| `src/omega-worker.js` | 191 | Cryptographic Web Worker (client) |
| `src/client.js` | 313 | Web client (terminal) |
| `src/admin-client.js` | 402 | Web admin panel |
| `src/index.html` | 160 | Client view |
| `src/admin.html` | 173 | Admin view |
| `launcher.js` | 119 | Startup: Tor identity rotation + build + spawn server/tor |
| `keygen.js` | 86 | RSA-4096 generation + encryption at rest + server secrets |
| `build.js` | 102 | Minifies assets, injects public key + GOLD_HASH |
| `run.bat` | 56 | Windows launcher (dev) |
| `off.bat` | 26 | Forced shutdown Windows |
| `package.json` | 38 | npm manifest (legacy Electron + express/ws/cors) |
| `commit_msg.txt` | 77 | VULN-04 commit message (archived) |
| `README.md` | 199 | README v3.1 (archived) |
| `LICENSE` | 675 | GPLv3 |
| `.gitignore` | 55 | Exclusion rules |

### OmegaTerminal (C#/WPF desktop client, net8.0-windows)

| File | Lines | Role |
|---------|--------|-----|
| `ProcessManager.cs` | 272 | Spawn of node.exe/tor.exe, log parsing, Job Object |
| `MainWindow.xaml.cs` | 225 | UI logic, keygen, panel transitions |
| `MainWindow.xaml` | 201 | WPF UI |
| `Job.cs` | 140 | Win32 Job Object (cascading kill) |
| `App.xaml.cs` | 13 | App bootstrap |
| `App.xaml` | 9 | App definition |
| `AssemblyInfo.cs` | 10 | Assembly attributes |
| `OmegaTerminal.csproj` | 17 | .NET project |
| `Resources/` | — | Copies of src/ + package.json + launcher/keygen/build.js (duplicates) |

### archive/

| Path | Content |
|------|-----------|
| `archive/audit_reports/` | 9 audit/pentest reports (archived) |
| `archive/docs/` | README v3.1, commit_msg.txt, this map |

## 3. Technology stack

- **Server:** Node.js, Express 5, ws (WebSocket), with no third-party
  cryptographic dependencies.
- **Web client:** WebCrypto API (PBKDF2, HKDF, AES-GCM, RSA-OAEP, RSA-PSS, ECDH, ECDSA).
- **Desktop:** .NET 8 / WPF (Windows).
- **Transport:** Tor Hidden Service (tor.exe embedded in `Tor/`).

## 4. Data flow (protocol level)

1. Client connects WebSocket → `HANDSHAKE` with `sessionId` (32 hex).
2. Server responds `HANDSHAKE_ACK`; client generates an ECDH P-256 pair and sends its
   public key (`ECDH_EXCHANGE`).
3. Server forwards the key to the Admin (if connected) and the Admin's key to the
   client. Relay without reading material.
4. Client and Admin derive the shared ECDH secret locally.
5. Client solves the PoW (`REQ_POW` → `POW_CHALLENGE` → `POW_SOLVED`), sends
   `INIT` with the RSA-OAEP payload (token + username + sessionId) + ECDSA
   attestation public key.
6. Admin decrypts INIT with `master_private`, derives the AES key
   `PBKDF2(600k, salt=sessionId) → HKDF(salt=ecdhSecret)`, registers the user.
7. Messages: `ASYNC_MSG` (client→admin), `SERVER_MSG` (admin→client), in
   fixed 4096 B binary frames with random padding and stochastic noise.
8. Periodic attestation: every 30 s the server issues `ATTEST_CHALLENGE`; the
   client signs with ECDSA from the Worker; 3 failures → disconnection.
9. Admin authenticates with RSA-PSS over a nonce with a domain prefix
   (`OMEGA_ADMIN_AUTH:`).

## 5. Key management

- `master_public.pem` — RSA public key (distributable, injected into client.js).
- `master_private.enc` — RSA-4096 private key encrypted with AES-256-GCM (PBKDF2 600k) at
  rest; decrypted in the admin's browser.
- `server_secrets.enc` — JSON with `adminSecret` (HMAC) + `serverNonce`.
- Admin routes: `HMAC-SHA256(dayNonce:hourlyNonce:serverNonce)` with hourly
  rotation and a 1-hour overlap tolerance.

## 6. Build / deployment state

- `build.js` generates `public/` (minified worker, client.js with the injected key
  and GOLD_HASH, copied HTML). `public/`, `Tor/`, `node_modules/` are not versioned.
- `launcher.js` rotates the `.onion` identity by overwriting and deleting the
  previous hidden service keys on every startup.
- Execution routes: `node server.js` (relay only) or `node launcher.js`
  (relay + Tor) or the WPF desktop (`OmegaTerminal`).

## 7. Relevant configuration parameters

| Constant | Value | Location |
|-----------|-------|-----------|
| MAX_VAULT_SIZE | 5000 | server.js |
| CHALLENGE_TTL | 30000 ms | server.js |
| MSG_RATE_LIMIT | 50 / 10 s | server.js |
| BROADCAST_LIMIT_MS | 500 | server.js |
| HANDSHAKE_TIMEOUT | 20000 ms | server.js |
| MAX_CONN_PER_ID | 2 | server.js |
| MAX_TOTAL_CONN | 500 | server.js |
| SESSION_MAX_AGE | 3600000 ms | server.js |
| MAX_INPUT_LENGTH | 4096 | server.js |
| PoW | 16–24 bits adaptive | server.js |
| Purge vault | 24 h | server.js |
| KDF | PBKDF2 600k → HKDF(SHA-256) | worker/admin-client |
| Frame | 4096 B fixed | server.js |

## 8. Historical references (archived)

- `archive/audit_reports/` — previous audit/pentest reports.
- `archive/docs/README_v3_1.md` — original README.
- `archive/docs/commit_msg.txt` — description of the VULN-04 fix.
