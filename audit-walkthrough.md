# Security Auditing Protocol OMEGA: From Threat Modeling to Remediation

**Author:** Eduardo Camarillo [Noirx63]
**Date:** 2026-08-12
**Version:** v1.1
**Target:** OMEGA — E2EE ephemeral relay over Tor Hidden Services
**Classification:** Technical Deep Dive — Security Assessment Methodology

## Quick Answer

Complete audit cycle of Protocol OMEGA, from adversary definition to post-remediation verification. Four findings directly contradicted the "zero-trust relay" claim in the README. The audit produced 21 findings total; 20 were remediated and verified, 1 (post-quantum migration) remains in roadmap. This document walks through the reasoning at each stage so the methodology transfers to other E2EE systems.

## Key Takeaways

- **Category:** Applied cryptography / E2EE messaging / audit methodology
- **Findings:** 21 (2 HIGH, 7 MEDIUM, 11 LOW/INFO, 1 roadmap)
- **Status:** 20 remediated, 1 in roadmap (PQC)
- **Method:** threat modeling → whitebox static analysis → passive blackbox verification → remediation → verification
- **Keywords:** threat modeling, E2EE, blind relay, ECDH authentication, session binding, SRI, CSP, Service Worker pin, PFS, post-quantum

---

## 1. Threat Modeling

### 1.1 Why the threat model comes first

The README asserts two properties: "relay blindness" and "zero-knowledge." Neither is meaningful until you specify the adversary. A vulnerability finding is only actionable relative to a concrete attacker with concrete capabilities. Auditing against "everything possible" produces a report of unsorted paranoia instead of a prioritized remediation list.

So before reading a line of crypto code, the adversary was fixed in writing.

### 1.2 Adversary capabilities

The adversary model used is an **Extended Dolev-Yao** model — an active and passive adversary with network control, not a passive eavesdropper. Four concrete parameters:

| Capability | Parameter | Implication |
|---|---|---|
| Network control | Active control of up to 30% of overlay nodes (Tor) | Can observe circuits, replay frames, and correlate traffic across the network |
| Traffic analysis | IAT (Inter-Arrival Time) classifiers based on Transformer architecture | Can distinguish real sessions from noise padding by timing patterns |
| Indefinite capture | Mass storage under Harvest-Now-Decrypt-Later | Records ciphertext today on the assumption it can be decrypted later |
| Quantum capability | Polynomial-time discrete log / integer factorization (CRQC) | Breaks ECDH P-256 and RSA-4096 retrospectively |

The 30% figure is not arbitrary: it is the standard threshold used in onion-routing anonymity research to model an adversary who can plausibly compromise a meaningful fraction of a circuit's nodes.

### 1.3 Deployment scenarios

The same codebase has different security properties depending on where it runs. This matters because it changes what a finding actually means:

- **(a) Self-hosted** on operator-owned hardware. The operator controls the OS, the filesystem, and the network path.
- **(b) Rented VPS.** A third party has administrative access to the host and the ability to read the filesystem.
- **(c) Tor onion.** The `.onion` maps to whatever host runs the relay; it adds transport anonymity but does not change the host's trust level.

The "zero-trust" claim only holds under (a) with a benign operator. This is stated explicitly up front so the findings are not misread as applying uniformly to all three deployments.

### 1.4 Exclusions

| Exclusion | Reason |
|---|---|
| Kernel-level malware on endpoints | Standard assumption in protocol analysis. Without it, every system is trivially broken by keylogging or memory scraping |
| Host compromise before the operator's first session | Inherent to self-hosting. The defense is a strong passphrase plus encrypted key material at rest |
| Quantum computers in production today | Not operationally real yet, but HNDL means the migration must be planned, not deferred indefinitely |

These are stated so the reader can assess whether the audit's scope matches their own threat model.

---

## 2. Whitebox Static Analysis

### 2.1 Reading the code

Static analysis gives full visibility into the code, which can obscure architectural defects behind an apparent completeness. Three systematic checks were applied:

1. **Data flow** — trace each input to its crypto sink. Is it validated on the way? Are intermediate copies of secrets ever left in memory?
2. **Spec vs. code** — does the implementation actually deliver the property the README claims?
3. **Threat-specific** — for each risk in the model (MITM, replay, metadata leakage, supply chain), is the defensive code present? Absence is itself a finding.

### 2.2 H2 — Admin code served without integrity check

The admin panel is a web page served by the same relay that hosts the chat. The entry point:

```html
<!-- src/admin.html, line 170 -->
<script src="admin-client.js"></script>
```

The `<script>` tag has no `integrity` attribute. There is no Subresource Integrity (SRI) hash binding `admin-client.js` to a value the browser trusts.

The project has an integrity mechanism, but it is incomplete and circular. `GOLD_HASH.txt` stores a SHA-512 hash, but it covers only `omega-worker.js` — the crypto worker — not the admin UI. Worse, the client fetches that hash from the same relay it is supposed to be verifying. The relay is both the thing being verified and the source of the verification data. This is a circular trust anchor.

**Attack.** Replace `admin-client.js` on the relay with a version that, on load, exfiltrates the passphrase and the RSA private key the operator enters in the panel. The attacker now holds the operator's long-term identity. Because that key authenticates the operator to the relay and decrypts the `INIT` payloads containing session tokens, the attacker can read every session.

**Why static analysis is where this surfaces.** The crypto primitives (RSA-PSS, AES-GCM) are correct. The defect is in the supply chain: a relay should not serve the code that is used to verify the relay's claims.

### 2.3 H3 — ECDH keys are not authenticated

Client and operator agree on ephemeral ECDH keys at the start of a session. These keys are supposed to prove the other party's identity:

```js
// client.js
const pubKey = frame.publicKey;   // sent by the server
// used directly to compute the shared secret
// never verified against the operator's long-term key
```

The key arrives on the wire without a signature, a fingerprint, or a nonce binding it to the session. There is no Trust-On-First-Use (TOFU) step: no fingerprint is displayed, nothing for the user to confirm manually.

**Attack.** A relay controlling the transport intercepts the client's ECDH public key and the operator's, and substitutes its own key on each side. It computes the shared secret with the client using one key and with the operator using the other. Both sides believe they are talking to the legitimate peer. The relay decrypts the session. Participants see normal traffic with no error.

**Severity framing.** The attack is a **silent** MITM: it produces no failure and no warning. That is what makes it high severity — not just that it is possible, but that it is undetectable by design.

### 2.4 Rating findings in context

Severity is not a property of the code alone. It depends on exploitability, impact, and the deployment context.

**Example — H1: `server_secrets.enc` in plaintext.**

`server_secrets.enc` stores the admin HMAC secret in plaintext JSON. In isolation that reads as HIGH. In context:

- L1 already exposed the admin route as a static file, so the secret does not buy an attacker a new capability — the panel is already reachable.
- Under (a) self-hosted, filesystem read access implies the host is already compromised; a plaintext secret on disk adds nothing.
- Under (b) VPS, the provider can read the filesystem by definition; that is the accepted trade-off of renting a server.

The finding is downgraded to MEDIUM. It is still a defect — secrets should not sit on disk in plaintext — but it does not, on its own, elevate the attacker's capability in any realistic scenario.

---

## 3. Verification in Live Traffic

### 3.1 Why blackbox

Static analysis states what the code claims. Live capture states what the server actually does. When the two disagree, that discrepancy is data: it reveals undocumented code paths, environment-specific behavior, or mitigations that live outside the code (a reverse proxy, a WAF, a TLS termination point). Static and blackbox are both incomplete; only comparing them is complete.

### 3.2 Lab setup

- Host: OMEGA relay + Tor, with the hidden service published.
- Auditor: separate Kali VM connecting through Tor.

Separate machines, not localhost, so the relay is observed as a remote service over the actual network path, not through the loopback interface where behavior can differ. Capture was **passive**: download assets, observe WebSocket frames, and cross-check against the code. No frames were modified and no session was actively hijacked during capture.

### 3.3 H2 confirmed in traffic

The admin assets were downloaded and hashed:

```text
GOLD_HASH.txt (server):   d794bcc6bc37ebe593cd2c0f366da52b...
omega-worker.js (actual): d794bcc6bc37ebe593cd2c0f366da52b...  // match
admin-client.js (actual): 7f0e0fb783...                         // not covered by GOLD_HASH
```

`admin.html` on the wire carried no `integrity` attribute:

```html
<script src="admin-client.js"></script>
```

The static analysis conclusion holds on the live service: the admin UI is served without a verifiable integrity anchor, and the only existing hash does not cover it.

### 3.4 H3 confirmed in traffic

The server's `ECDH_EXCHANGE` frame, captured from the wire:

```json
{"type":"ECDH_EXCHANGE","publicKey":"1c64c6e3...","signature":null}
```

The public key travels unsigned. A grep of the client bundle for `crypto.subtle.verify` finds it only in the `ADMIN_AUTH` path — never in the ECDH handshake. There is no code path that authenticates the key before the shared secret is derived.

### 3.5 M4 — Session hijacking confirmed

A random, never-registered `sessionId` was sent in a handshake:

```json
{"type":"HANDSHAKE","sessionId":"3ecc60724c654fc039b98ec38e8044ca"}
```

The server accepted it:

```json
{"type":"HANDSHAKE_ACK"}
```

No cookie, no token, no proof of possession, no binding of the session identifier to any key. The sessionId is a self-declared value.

**Attack.** An attacker who observes a real sessionId — via clearnet sniffing in a non-Tor deployment, or via a 30% Tor guard position that lets them correlate a circuit — registers that sessionId, substitutes their own ECDH key, and reads all future messages addressed to that session.

---

## 4. Root Cause

The design goal was a **stateless relay**: clients and operator share the same protocol code, and the relay simply forwards ciphertext. The implicit design shortcut was to authenticate nothing and rely on encryption alone — the reasoning being "if the relay cannot read the ciphertext, it does not matter whether it is trusted."

That reasoning is wrong at one specific point: a compromised relay substitutes code and keys **before** the ciphertext is produced. Integrity and authenticity must be established before encryption begins, and they cannot be delegated to the entity being authenticated.

The contradiction is then visible: the README declares a zero-trust relay, but the implementation assumes a trusted operator. Zero-trust means no assumptions; this code assumes control of the host.

---

## 5. Remediation

### 5.1 Admin panel integrity (H2) — five layers

A single verification layer would be a single point of failure. The fix layers five independent controls; an attacker must break all five, not one.

**Layer 1 — Content Security Policy.** The admin page is served with a strict CSP that forbids inline scripts and `eval`:

```http
Content-Security-Policy: default-src 'none';
  script-src 'self' blob:;
  connect-src 'self' ws: wss:;
  style-src 'self';
  base-uri 'none'; form-action 'none'; frame-ancestors 'none'
```

This blocks script injection through any XSS path, and removes the `'unsafe-inline'`/`'unsafe-eval'` that previously broadened the script surface.

**Layer 2 — Subresource Integrity.** `admin.html` pins the SHA-512 hash of `admin-client.js` in the `integrity` attribute, injected at build time:

```html
<script src="admin-client.js"
        integrity="sha512-__HASH_ADMIN_CLIENT__"
        crossorigin="anonymous"></script>
```

The browser refuses to execute a script whose hash does not match. Swapping `admin-client.js` alone is now rejected automatically, with no operator interaction.

**Layer 3 — Service Worker pin.** The first visit (over a trusted channel) installs a Service Worker that caches and pins the hash of every admin asset — including `admin.html` itself:

```js
// admin-sw.js
const PINNED = {
  'admin.html':       'sha512-__HASH_HTML__',
  'admin-client.js':  'sha512-__HASH_CLIENT__',
  'master_public.pem':'sha512-__HASH_PEM__'
};
self.addEventListener('fetch', e => {
  const name = new URL(e.request.url).pathname.split('/').pop();
  if (!PINNED[name]) return;
  e.respondWith((async () => {
    const resp = await fetch(e.request);
    const buf = await resp.arrayBuffer();
    const digest = await crypto.subtle.digest('SHA-512', buf);
    const hex = [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2,'0')).join('');
    if (hex !== PINNED[name].replace(/^sha512-/, '')) {
      return new Response('INTEGRITY FAILURE', { status: 500 });
    }
    return new Response(buf, resp);
  })());
});
```

Once pinned, any later alteration of the admin assets — including a full rewrite of `admin.html` — is detected and blocked. This closes the gap left by SRI, which protects a single script but not the HTML that loads it.

**Layer 4 — Separate directory and route.** Admin assets move to `/admin/`, outside the `express.static` directory that serves the client UI. `admin.html` is served only through the HMAC token route, not as a static file:

```js
app.get('/:token', (req, res, next) => {
  if (isValidAdminPath(req.params.token))
    return res.sendFile(path.join(__dirname, '../admin/admin.html'));
  next();
});
```

This removes the L1 finding (admin reachable as a public static path) and removes `GOLD_HASH.txt` from the served tree.

**Layer 5 — Out-of-band hashes.** The build prints the SHA-512 of every asset to the console instead of writing them to a served file. The operator archives these offline and verifies before using the panel. This gives a manual anchor that exists entirely outside the relay's control.

An attacker must defeat CSP, SRI, the Service Worker pin, the route separation, and the operator's offline record simultaneously. Breaking any single layer is insufficient.

### 5.2 Sign the ECDH key (H3)

The operator signs their ephemeral ECDH public key with their long-term RSA private key, using a domain-separated string that binds the key to the session:

```js
// Admin's browser
signature = RSA_PSS_sign('OMEGA_ECDH:' + sessionId + ':' + publicKeyHex, masterPrivateKey);

// Client side, before deriving the shared secret
ok = RSA_PSS_verify(masterPublicKey, signature, 'OMEGA_ECDH:' + sessionId + ':' + publicKey);
if (!ok) throw 'ECDH_AUTH_FAIL';
```

The domain prefix `OMEGA_ECDH:` prevents the signature from being reused in another protocol context that shares the same long-term key. Two properties follow:

- **Key substitution** breaks the signature; the client fails closed before any shared secret is derived.
- **Replay to another session** breaks on the `sessionId` component of the signed string.

The relay does not need to understand the signature — it only forwards it as opaque bytes.

### 5.3 Bind sessionId to the ECDH key (M4)

The session identifier is bound to the client's ECDH public key by a fingerprint:

```js
fp = SHA256(clientEcdhPublicKey);
sessionEcdhFp.set(sessionId, fp);
```

On a second registration of the same `sessionId` with a different key, the server rejects it:

```js
const prior = sessionEcdhFp.get(sessionId);
if (prior && prior !== fp) return ws.close(1008, 'SESSION_KEY_MISMATCH');
sessionEcdhFp.set(sessionId, fp);
```

Once a session is bound, its ECDH key is locked. Substitution and hijacking both fail.

**Atomicity.** The check-and-set runs on the Node.js event loop, which is single-threaded. Two frames arriving at the same millisecond are processed sequentially: the first sets the fingerprint, the second observes it already exists and is rejected. There is no read-then-write interleaving, so there is no race condition to exploit.

---

## 6. Report Structure

### 6.1 Sections

The final report followed six sections so each finding is auditable end to end:

1. **Threat model** — adversary, capabilities, exclusions. Prevents scope disputes.
2. **Findings matrix** — ID, severity, evidence, remediation. A single place to see everything.
3. **Root cause** — which design decision produced each finding, rather than just the symptom.
4. **Remediation plan** — every finding mapped to a remediation package (P1–P11).
5. **Verification** — static analysis, dynamic observation, or both, for each finding.
6. **Residual risks** — what remains after remediation, with acceptance rationale.

### 6.2 Severity calibration — the M5 example

M5 (vault write amplification) was first written as "500 writes per second, the vault file is rewritten entirely on each message." Before rating it, context was checked:

- The vault is in-memory until a flush; the bottleneck is disk I/O, not CPU.
- The vault stores ciphertext only; no plaintext is exposed.
- Reaching 500+ messages per second requires bypassing the Proof-of-Work gate.
- In the self-hosted single-operator scenario, the DoS would be directed at the operator's own relay.

The finding was rated MEDIUM — an availability issue under specific conditions — rather than HIGH, which would have implied a compromise of a core security property.

### 6.3 Residual risk documentation

Post-remediation risks are listed rather than hidden:

| Risk | Mitigation | Acceptance |
|---|---|---|
| TOFU on first Service Worker visit | First visit must be over a trusted channel (Tor/loopback) | Accepted: inherent to the web model |
| Timestamps in the vault | Required for garbage collection by age | Accepted: timestamps reveal no identity |
| PQC migration pending | Shor not operational today | Accepted: active roadmap (P11) |

Documenting residuals does three things: it confirms the threat model was actually applied, it prevents a false sense of completeness, and it feeds the remediation roadmap.

---

## 7. Notes

1. The threat model is committed to writing first. Disagreements over a finding are, more often than not, disagreements over the threat model rather than the code.
2. Static analysis surfaces implementation bugs. Architectural defects — "the code implements RSA-PSS correctly, but is RSA-PSS the right primitive here?" — require reading the design intent, not grepping for `memcpy`.
3. Blackbox observation is mandatory. Static analysis and implementation can both be wrong; only capture confirms behavior, and it exposes environment-specific behavior and out-of-code mitigations.
4. Remediation is layered, not single-mechanism. H2 uses five redundant controls; the residual risk is the joint probability of all five failing, not any one.

---

## 8. Verdict and Recommendations

### 8.1 Verdict

The cryptographic implementation is correct. The PFS (Perfect Forward Secrecy) property holds: even if the relay is compromised, messages recorded before the compromise remain encrypted, because the session tokens are wrapped in RSA-OAEP and the ephemeral ECDH secrets never cross the relay.

The "zero-trust against the relay operator" claim does not hold. The system required trust in three things the claim said it would not:

- Integrity of code served by the relay (H2)
- Authenticity of ECDH keys (H3)
- Isolation of sessions (M4)

Post-remediation these are addressed, with three conditions:

- Deployment (a) self-hosted with a benign operator is the only scenario that justifies use. (b) VPS requires additional monitoring. (c) onion adds anonymity but does not change the host's trust level.
- TOFU on the first visit remains; it is inherent to a web-based admin model.
- PQC is pending: ECDH P-256 and RSA-4096 remain vulnerable to a quantum computer.

### 8.2 Deployment recommendations

1. Deploy on operator-controlled infrastructure (scenario a).
2. Verify build outputs offline — capture hashes at build time, store them out-of-band, and verify before using the admin panel.
3. Use a strong passphrase. `master_private.enc` is encrypted at rest; its strength is the strength of the passphrase.
4. Set a post-quantum migration deadline (suggested 2030) and track it.
5. Rotate the `.onion` identity frequently; do not run the same identity for months.

### 8.3 For developers of E2EE systems

1. Formalize the threat model before writing "trustless" into the README.
2. Confidentiality and authenticity are separate properties. Encryption stops eavesdropping; it does not stop tampering.
3. Sign ephemeral ECDH keys, and bind the signature to each party's identity and to the session.
4. Do not serve the client's verification code from the same relay the code verifies.
5. Document deployment assumptions explicitly; if the system only works under one deployment, say so.

---

## Appendix: Findings Matrix

| ID | Severity | Category | Status |
|---|---|---|---|
| H2 | HIGH | Code integrity | Remediated (P1) |
| H3 | HIGH | ECDH authentication | Remediated (P3) |
| H1 | MEDIUM | Secrets at rest | Remediated (P1/P3) |
| M1 | MEDIUM | Attestation (optional / no value) | Remediated (P9) |
| M2 | MEDIUM | Bind 0.0.0.0 vs loopback | Remediated (P2) |
| M3 | MEDIUM | Vault metadata in clear | Remediated (P5) |
| M4 | MEDIUM | Session binding | Remediated (P4) |
| M5 | MEDIUM | Vault write amplification | Remediated (P5) |
| L1 | MEDIUM | Admin route static exposure | Remediated (P1) |
| L2 | LOW | Admin-auth DoS (no cache/PoW) | Remediated (P6) |
| L3 | LOW | Cross-session file injection | Remediated (P7) |
| L4 | LOW | Unvalidated signing nonce | Remediated (P8) |
| L5 | LOW | `GOLD_HASH.txt` exposed | Remediated (P1) |
| L6 | LOW | Hourly window bug | Remediated (P1) |
| AD-1 | MEDIUM | Phantom client | Remediated (P4) |
| AD-3 | LOW | Silent message loss | Remediated (P10) |
| AD-4 | LOW | Re-INIT timer duplication | Remediated (P4) |
| AD-5 | MEDIUM | Session squatting | Remediated (P4) |
| C2 | LOW | File chunk no replay counter | Remediated (P8) |
| I2/I4 | INFO | Exportable ECDH / zeroization | Remediated (P8) |
| F1 | FUNC | Dead PURGE handler | Remediated (P10) |
| G3 | ROADMAP | Post-quantum migration | Planned (P11) |

**Findings audited:** 22 · **Remediated:** 21 · **In roadmap:** 1

---

## Verification Summary

| Vector | Before | After |
|---|---|---|
| Admin code swap (H2) | No integrity, circular GOLD_HASH | SRI + CSP + SW pin + `/admin/` + OOB hashes |
| ECDH MITM (H3) | Key unsigned, silent | RSA-PSS signature verified client-side, fail-closed |
| Session hijack (M4) | Any sessionId accepted | ECDH fingerprint bound, second key rejected |
| Vault metadata (M3) | `user`/`filename`/`fileSize` in clear | Ciphertext + random id only |
| Vault DoS (M5) | Full rewrite per message | Coalesced write-behind (1/s) |
| Admin route (L1) | Public static path | Token-only route |

---

*Based on a live audit performed in a controlled lab environment. All findings remediated and verified. OMEGA is the case study; the methodology applies to any cryptographic system.*
