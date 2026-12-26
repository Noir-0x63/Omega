# OMEGA Protocol

Ephemeral E2EE communications relay over Tor Hidden Services. Encryption occurs entirely in the browser through the WebCrypto API; the server acts as a blind relay with no access to the cryptographic material of the messages.

## How it works

- **Client (browser):** generates its own keys, encrypts each message with AES-256-GCM, and transmits it in 4096-byte binary frames with random padding.
- **Server (relay):** forwards messages without being able to read them. It stores neither keys nor plaintext.
- **Operator (admin):** decrypts messages in their browser. The relay never sees the private key.

The relay identity is **volatile**: a new `.onion` address is generated on every startup and the previous keys are destroyed.

## Security features

- **Encryption:** AES-256-GCM with a unique IV per message.
- **Key derivation:** PBKDF2 (600,000 iterations) + HKDF with an ephemeral ECDH secret as salt (Perfect Forward Secrecy).
- **Key exchange:** ECDH P-256 client↔admin through the relay (blind relay).
- **Admin authentication:** RSA-4096 with RSA-OAEP (INIT) and RSA-PSS (challenge-response).
- **Client attestation:** ECDSA P-256, verified by the server every 30 s.
- **Anti-DoS:** adaptive proof of work (PoW) of 16–24 bits.
- **Anti-traffic-analysis:** fixed-size frames, padding, and stochastic noise.
- **Memory:** plaintext buffers and ephemeral ECDH secrets are overwritten after use.
- **Browser integrity model (TOFU):** Worker SHA-512 verification and Service Worker pinning defend against cache/in-transit tampering; they do not protect against a compromised relay that simultaneously serves modified HTML and scripts.

## Requirements

- Node.js 18 or higher.
- Tor (`Tor/` binary with configuration in `Tor/torrc.txt`) to operate as a hidden service. If unavailable, the relay runs in local mode (`127.0.0.1:3000`).

## Usage

```bash
npm install
node omega.js keygen    # generates RSA-4096 identity (once only)
node omega.js build     # generates the client assets in public/
node omega.js start     # starts relay + Tor
```

Or directly with npm:

```bash
npm run keygen
npm run build
npm start
```

### First-start flow

1. `start` detects whether there is no identity and runs `keygen` automatically.
2. It prompts for a master passphrase (minimum 12 characters). **It is unrecoverable**: if lost, the identity cannot be restored.
3. It generates the assets, rotates the `.onion` identity, and starts the server and Tor.
4. It displays the rotating admin path and, once bootstrap completes, the `.onion` address.

### Commands

| Command | Description |
|---------|-------------|
| `omega.js keygen` | Generates the RSA-4096 identity and encrypts it at rest. |
| `omega.js build` | Minifies and injects the client assets into `public/`. |
| `omega.js start` | Starts the relay (and Tor if available). |

## Architecture

```
┌──────────────┐        ┌──────────────────┐        ┌──────────────┐
│  Client A    │ ◄────► │  Relay (Node.js) │ ◄────► │  Admin        │
│  (browser)    │  Tor   │  blind relay     │  Tor   │  (browser)    │
└──────────────┘        └──────────────────┘        └──────────────┘
     E2EE (ECDH + AES-GCM) between client and admin
```

- `src/server.js` — HTTP/WebSocket relay: sessions, PoW, ECDH relay, attestation.
- `src/omega-worker.js` — client cryptographic worker.
- `src/client.js`, `src/admin.html` — client and admin panel.
- `omega.js` — unified CLI (keygen, build, start).

## Key management

- `master_public.pem` — public key (distributable; injected into the client at build time).
- `master_private.enc` — private key encrypted at rest with AES-256-GCM (PBKDF2). It is decrypted only in the admin's browser.
- `server_secrets.json` — server secrets (admin HMAC + nonce, mode `0600`).

## Relay parameters

| Parameter | Value |
|-----------|-------|
| Frame size | 4096 bytes |
| Connection limit per session | 2 |
| Max. global connections | 500 |
| Session expiry | 1 hour |
| PoW | 16–24 bits adaptive |
| Ephemeral notice interval | every 24 h |

## License

GNU General Public License v3.0. See [LICENSE](LICENSE).
