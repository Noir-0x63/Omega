# Plan de Remediación — Protocolo OMEGA v1.0

**Versión:** 2.0 (revisada)
**Fecha:** 2026-08-12
**Base metodológica:** E-SWE v2.0 (Zero-Trust SE) · OWASP ASVS v4.0 · SEI CERT · ISO/IEC 25010
**Entradas:** Informe de auditoría consolidado v2 (H1–H3, M1–M5, L1–L6, AD-1/3/4/5, I1–I5, F1, C1–C2)

---

## 1. Resumen ejecutivo

OMEGA es un relay E2EE **self-hosted** donde el operador es a la vez propietario del relay y administrador del chat. El plan corrige los hallazgos **manteniendo ese modelo**: el panel admin sigue en el navegador, servido por el mismo relay, sin fricción adicional para el operador.

La criptografía de mensajes (E2EE + PFS) es sólida. Los fallos reales son:

1. **H2** — el panel admin se sirve sin verificación de integridad (un swape de código robaría la passphrase).
2. **H3** — el ECDH no está autenticado (un MITM del host es indetectable).
3. **M4** — el `sessionId` no está ligado a una clave (suplantación/secuestro de canal).
4. **M3/M5** — el vault persiste metadatos en claro y reescribe el archivo por mensaje.
5. **M1/M2/L1/L2/L3/L4/C2/I2/I4/F1/AD-3** — defectos menores de protocolo y operación.

**Estrategia:** cerrar cada causa raíz con el control más simple que la anula, sin cambiar el flujo de trabajo.

---

## 2. Modelo de amenaza (self-hosted)

| Propiedad | Amenaza que cubre | ¿Aplica? |
|---|---|---|
| **Relay ciego / zero-knowledge (E2EE)** | Host comprometido o red no debe leer mensajes | **Sí** — es el objetivo del producto |
| Relay no-adversarial (no swapea código) | Un tercero aloja el relay | **No** — el operador es el dueño |

**Escenarios reales:**

- **A. MITM de red en modo clearnet** (relay expuesto a la LAN/internet sin Tor): atacante lee metadatos y podría inyectar código en el panel admin.
- **B. Host comprometido** (malware, VPS administrado por un tercero, supply chain): el atacante escribe en `public/`, lee `vault.json` y puede MITM el handshake ECDH. **No** puede leer mensajes (E2EE) ni la clave privada (`master_private.enc` cifrado en reposo).
- **C. Atacante que conoce un `sessionId`** (sniffing en clearnet): suplanta la sesión.

**Precondición innegociable (inherente a self-hosting, no un bug):** proteger el host y usar passphrase fuerte. Si el host cae al punto de reescribir `public/`, ninguna defensa browser-side sobrevive — pero la clave sigue cifrada en reposo, que es exactamente lo que la passphrase protege.

---

## 3. Decisiones de arquitectura (ADR)

- **ADR-01:** el panel admin permanece en el navegador y servido por el relay (se rechaza separar en CLI/loopback como remediación principal).
- **ADR-02:** la integridad del código admin se garantiza con SRI + CSP estricto + Service Worker de pin (TOFU de una sola vez).
- **ADR-03:** el admin solo se sirve por canal confiable (Tor o loopback en clearnet).
- **ADR-04:** la identidad del admin se liga criptográficamente a `master_public.pem` (ancla generada offline).
- **ADR-05:** cripto-agilidad y migración PQC como roadmap (P11), no en esta iteración.

---

## 4. Paquetes de remediación

### P1 — Integridad del panel admin (H2, L1, L5)

**Causa raíz:** el admin se sirve sin integridad verificable; `admin.html` es accesible por `express.static`; `GOLD_HASH.txt` expuesto.

**4.1.1 — `src/admin.html`: SRI + CSP estricto**

```html
<head>
  <meta http-equiv="Content-Security-Policy"
    content="default-src 'none';
             script-src 'self' blob:;
             connect-src 'self' ws: wss:;
             style-src 'self';
             img-src 'self' data:;
             base-uri 'none'; form-action 'none'; frame-ancestors 'none'">
</head>
<!-- ... -->
<script src="admin-client.js"
        integrity="sha512-__HASH_ADMIN_CLIENT__"
        crossorigin="anonymous"></script>
```

> `__HASH_ADMIN_CLIENT__` se inyecta en `build` (SHA-512 del archivo). Un swape de `admin-client.js` es rechazado por el navegador automáticamente.

**4.1.2 — Service Worker de pin (TOFU una vez, cero fricción después)**

`src/admin-sw.js` (generado por el build con los hashes reales):

```js
const PINNED = {
  'admin.html':      'sha512-__HASH_HTML__',
  'admin-client.js': 'sha512-__HASH_CLIENT__',
  'master_public.pem': 'sha512-__HASH_PEM__'
};
self.addEventListener('install', e => e.skipWaiting());
self.addEventListener('activate', e => self.clients.claim());
self.addEventListener('fetch', e => {
  if (e.request.method !== 'GET') return;
  const url = new URL(e.request.url);
  const name = url.pathname.split('/').pop();
  if (PINNED[name]) {
    e.respondWith((async () => {
      const resp = await fetch(e.request);
      const buf = await resp.arrayBuffer();
      const digest = await crypto.subtle.digest('SHA-512', buf);
      const hex = Array.from(new Uint8Array(digest)).map(b => b.toString(16).padStart(2,'0')).join('');
      if (hex !== PINNED[name].replace(/^sha512-/, '')) {
        return new Response('INTEGRITY FAILURE', { status: 500 });
      }
      return new Response(buf, resp);
    })());
  }
});
```

- La primera visita (sobre canal confiable) instala el SW y fija los hashes. De ahí en adelante, **cualquier** alteración del admin (incluso del `admin.html` completo) es bloqueada sin interacción del operador.
- Registro en `admin.html`: `navigator.serviceWorker.register('admin-sw.js')`.

**4.1.3 — Servir el admin solo por la ruta HMAC (eliminar de static)**

`src/server.js`:

```js
// admin.html ya NO se copia a public/. Solo se sirve por la ruta token:
app.get('/:token', (req, res, next) => {
  if (isValidAdminPath(req.params.token))
    return res.sendFile(path.join(__dirname, '../admin/admin.html'));
  next();
});
// express.static solo sirve public/ (cliente); la carpeta admin/ queda fuera.
```

**4.1.4 — `omega.js` (`cmdBuild`):** dejar de escribir `GOLD_HASH.txt`; en su lugar imprimir por consola los hashes SRI y del SW para que el operador los archive fuera de banda.

**Garantía de cierre:**
- *H2 (swape de `admin-client.js`):* SRI lo rechaza; si el atacante también reescribe `admin.html`, el SW pin lo detecta (hash fijado) y bloquea. **Variante verificada:** inyección de `<script>` vía XSS → imposible por CSP sin `unsafe-inline/eval`.
- *L1:* `admin.html` ya no es estático; solo por ruta HMAC.
- *L5:* `GOLD_HASH.txt` eliminado del servido.

---

### P2 — Canal confiable (M2, L1)

**Causa raíz:** `server.listen` sin host expone el relay (y el admin) a la red en clearnet.

**`src/server.js`:**

```js
const BIND = process.env.OMEGA_BIND || '127.0.0.1';  // loopback por defecto
server.listen(process.env.PORT || 3000, BIND);
```

- **Con Tor:** el onion mapea a `127.0.0.1:3000`; no se necesita abrir a `0.0.0.0`.
- **Clearnet:** solo se abre a la red si el operador lo pide explícitamente (`OMEGA_BIND=0.0.0.0`), y en ese caso el admin sigue servido solo vía loopback/ruta HMAC (P1).

**Garantía de cierre:**
- *M2:* el relay no queda expuesto por defecto. **Variante:** VPS con onion → Tor conecta localmente; bind loopback es suficiente.

---

### P3 — ECDH autenticado (H3)

**Causa raíz:** claves ECDH retransmitidas sin firma ni vínculo con la identidad RSA.

**4.3.1 — `src/admin-client.js`: el admin firma su clave efímera (RSA-PSS, dominio `OMEGA_ECDH:`)**

```js
if (frame.type === 'ECDH_EXCHANGE' && frame.sessionId && frame.publicKey) {
  const { keyPair, publicKeyHex } = await generateAdminECDH();
  const sharedSecret = await computeAdminECDHSecret(keyPair, frame.publicKey);
  sessionECDHSecrets[frame.sessionId] = sharedSecret;
  const sig = await crypto.subtle.sign(
    { name: 'RSA-PSS', saltLength: 32 }, masterSignKey,
    new TextEncoder().encode('OMEGA_ECDH:' + frame.sessionId + ':' + publicKeyHex));
  sendStrictFrame({ type: 'ECDH_EXCHANGE', publicKey: publicKeyHex,
                    targetSession: frame.sessionId, signature: bufferToBase64(sig) });
}
```

**4.3.2 — `src/client.js`: el cliente verifica contra la ancla antes de derivar**

```js
let adminVerifyKey = null;
async function getAdminVerifyKey() {
  if (adminVerifyKey) return adminVerifyKey;
  const der = base64ToBuffer(MASTER_PUBLIC_KEY.replace(/-----(BEGIN|END) PUBLIC KEY-----|\s/g, ''));
  adminVerifyKey = await crypto.subtle.importKey('spki', der,
    { name: 'RSA-PSS', hash: 'SHA-256' }, false, ['verify']);
  return adminVerifyKey;
}
// en ECDH_EXCHANGE:
const ok = await crypto.subtle.verify({ name: 'RSA-PSS', saltLength: 32 },
  await getAdminVerifyKey(), base64ToBuffer(frame.signature).buffer,
  new TextEncoder().encode('OMEGA_ECDH:' + sessionId + ':' + frame.publicKey));
if (!ok) { ws.close(1008, 'ECDH_AUTH_FAIL'); return; }   // fail-closed
await computeECDHSharedSecret(frame.publicKey);
```

**4.3.3 — Bind token↔ECDH (cliente→admin):** el fingerprint del ECDH del cliente viaja dentro del RSA-OAEP del INIT.

```js
// client.js -> worker: pasar la clave pública ECDH
worker.postMessage({ type:'INIT', ..., ecdhSecret: ..., ecdhPubHex: clientPubHex });

// omega-worker.js: fingerprint = SHA-256(hex de la clave pública), base64
const ecdhFp = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(d.ecdhPubHex));
const initPayloadBuf = enc.encode(JSON.stringify({
  token: d.token, username: d.username, sessionId: d.sessionId,
  ecdhFingerprint: secureBufferToBase64(ecdhFp), ts: Date.now() }));

// admin-client.js: verificar que la clave ECDH recibida coincide con el fingerprint del INIT
// (se guarda el hex de la clave pública por sesión al recibirla, y se compara)
const expected = await sha256hex(sessionEcdhPubHex[sessId]);
if (initData.ecdhFingerprint !== expected) return;   // sustitución -> rechazo
```

**Garantía de cierre:**
- *H3:* sustituir la clave del admin rompe la firma (verificada contra la ancla) → detección + fail-closed. Sustituir la clave del cliente rompe el bind `fingerprint↔token` (el relay no re-cifra el INIT sin la privada) → rechazo. El MITM deja de ser silencioso.
- **Variante:** reutilizar una firma capturada en otra sesión → la firma liga `sessionId`, no coincide en otra sesión.

---

### P4 — Binding de sesión + anti-suplantación (M4, AD-1, AD-5)

**Causa raíz:** `sessionId` autodeclarado, re-INIT sobrescribe el binding, y el slot se reserva sin prueba de posesión.

**`src/server.js`:**

```js
const sessionEcdhFp = new Map();          // sessionId -> sha256(pub) del PRIMER registro
const ECDH_WINDOW_MS = 5000;

// ECDH_EXCHANGE (cliente->admin):
const fp = crypto.createHash('sha256').update(data.publicKey).digest('hex');
const prior = sessionEcdhFp.get(ws.sessionId);
if (prior && prior !== fp) return ws.close(1008, 'SESSION_KEY_MISMATCH');
sessionEcdhFp.set(ws.sessionId, fp);

// tras HANDSHAKE: ventana para completar ECDH (anti-squat)
ws.ecdhWindow = setTimeout(() => {
  if (!sessionEcdhFp.has(ws.sessionId)) ws.close(1008, 'NO_ECDH');
}, ECDH_WINDOW_MS);

// INIT: exigir clave ECDH ya registrada
if (!sessionEcdhFp.has(ws.sessionId)) return ws.close(1008, 'INIT_WITHOUT_ECDH');
```

**`src/admin-client.js` (sin sobrescribir, sin fantasma):**

```js
const key = sessId + ':' + initData.ecdhFingerprint;   // inmutable
if (users[key]) return;                                // ya registrado -> NO re-key
users[key] = { username, symmetricKey: await deriveKey(...), ... };
```

**Garantía de cierre:**
- *M4:* un atacante solo puede presentar su propio `token+fingerprint`; el binding es inmutable y un segundo fingerprint se rechaza → no puede re-keyear ni interceptar.
- *AD-5:* la ventana de 5 s libera slots sin ECDH; `SESSION_KEY_MISMATCH` bloquea la coexistencia con clave distinta.
- *AD-1:* `INIT_WITHOUT_ECDH` y una sola fingerprint por sesión eliminan el "cliente fantasma". **Variante:** atacante inicia INIT con su propio par antes que la víctima → sesión aislada (key distinta), nunca recibe tráfico ajeno.

---

### P5 — Metadatos + vault (M3, M5)

**Causa raíz:** persistencia de `user`/`filename`/`fileSize` en claro y reescritura total por mensaje.

**`src/server.js`:**

```js
// vault: SOLO ciphertext + id aleatorio + tipo + timestamp
const record = {
  id: crypto.randomBytes(16).toString('hex'),
  type: safeContent.type,
  payload: safeContent.payload ?? null,
  ts: Date.now()
};

// write-behind coalescente (1 escritura/s máx) + flush en shutdown
let vaultTimer = null, vaultDirty = false;
function saveVault() {
  vaultDirty = true;
  if (vaultTimer) return;
  vaultTimer = setTimeout(async () => {
    vaultTimer = null;
    const snap = messageVault.slice();
    try { await fs.writeFile(VAULT_FILE, JSON.stringify(snap)); } catch {}
    vaultDirty = false;
  }, 1000);
}
process.on('SIGTERM', flushAndExit); process.on('SIGINT', flushAndExit);
async function flushAndExit() {
  if (vaultDirty) { clearTimeout(vaultTimer);
    await fs.writeFile(VAULT_FILE, JSON.stringify(messageVault)); }
  process.exit();
}
```

**Nota:** el `sessionId` es efímero por carga de página, así que el historial cross-sesión era ya un no-op; se elimina explícitamente.

**Garantía de cierre:**
- *M3:* sin `user`/`filename`/`fileSize` en disco; IDs aleatorios por mensaje → sin linkabilidad. **Variante/residuo:** los `timestamp` persisten (necesarios para la purga por antigüedad); aceptado y documentado.
- *M5:* coalesce a 1 escritura/s + snapshot inmutable. **Variante:** ráfaga de 1000 msg/s → PoW + cap 5000 + una escritura por lote.

---

### P6 — Endurecimiento de admin-auth (L2)

**`src/server.js`:**

```js
// clave en caché (P1) — sin I/O por intento (getMasterPublicKey con memoización)

// PoW obligatorio ANTES de emitir challenge de admin
if (data.type === 'REQ_CHALLENGE') {
  if (!data.powNonce || !verifyPoW(ws, data.powNonce)) {
    const { challenge, difficulty } = generatePoWChallenge(ws);
    return sendStrictFrame(ws, { type:'POW_CHALLENGE', challenge, difficulty });
  }
  // ... emitir AUTH_CHALLENGE
}
```

- Controles de churn: `MAX_TOTAL_CONN=500` + PoW global. **En Tor no hay ban por IP** (toda IP es el daemon local); se elimina `ipBanList` por inútil.

**`src/admin-client.js`:** implementar `solvePoW` (portado del worker) para responder al challenge.

**Garantía de cierre:**
- *L2:* clave en caché + PoW antes del challenge. **Variante:** churn por conexiones nuevas → acotado por `MAX_TOTAL_CONN` + PoW; no se afirma ban que no se implementa.

---

### P7 — Control cross-sesión (L3)

```js
if (data.type === 'FILE_META' || data.type === 'FILE_CHUNK') {
  if (ws !== adminSocket) return;                    // solo admin envía archivos
}
if (!isFromAdmin && !ws.initData) return;           // no-admin sin INIT no envía mensajes
```

**Garantía:** el phishing cross-session desaparece. **Variante:** `FILE_CHUNK` a sesión ajena → rechazado en origen.

---

### P8 — Correcciones criptográficas menores (L4, C2, I2, I4)

- **L4** (`admin-client.js`): validar nonce antes de firmar:
  ```js
  if (typeof frame.nonce !== 'string' || !/^[a-f0-9]{64}$/.test(frame.nonce)) return;
  ```
- **C2** (`omega-worker.js`): contador por archivo en `FILE_CHUNK`; descartar `c <= counter[fileId]`.
- **I2**: ECDH con `extractable:false`.
- **I4**: `fill(0)` (no `getRandomValues`) para zeroizar buffers.

---

### P9 — Atestación con valor real (M1)

```js
// INIT exige attestKey válida y fail-closed <=30 s
if (!data.attestKey) return ws.close(1008, 'ATTEST_REQUIRED');
```
Documentar como anti-desconexión (continuidad de socket), **no** como autenticación; retirar la sobredeclaración del README.

---

### P10 — Integridad operativa (F1, I5, AD-3)

- **F1:** handler `PURGE` solo-admin → `messageVault=[]; flush; broadcast PURGE_EVENT`.
- **I5:** eliminar `MAX_INPUT_LENGTH`/`ws.authenticated` muertos.
- **AD-3:** throttle de 500 ms solo a broadcast; unicast sin descarte silencioso.

---

### P11 — Roadmap PQC (G3, ADR separado)

ECDH P-256 + RSA-4096 son vulnerables a Shor → un adversario "harvest now, decrypt later" rompe la confidencialidad a largo plazo prometida. Fases: (1) inventario criptográfico (CBoM) y crypto-agilidad (interfaces intercambiables); (2) híbrido `X25519 + ML-KEM-768` para intercambio; (3) `Ed25519 + ML-DSA-65` para firma. Prioridad: datos longevos primero.

---

## 5. Matriz de cierre

| Hallazgo | Severidad | Causa raíz | Remedio | Variante verificada |
|---|---|---|---|---|
| H2 | HIGH | Código admin sin integridad | P1 (SRI + CSP + SW pin) + P2 | swape total de `admin.html` → SW pin bloquea |
| H3 | HIGH | ECDH sin autenticar | P3 (firma + bind token↔ECDH) | firma reusada en otra sesión → no coincide |
| H1 | MEDIUM | `server_secrets.enc` en claro | Eliminar el secreto (ruta HMAC con passphrase derivada en arranque) | robo de disco → solo salt+nonce |
| M4 | MEDIUM | `sessionId` no ligado a clave | P4 (fingerprint inmutable + ventana) | INIT con par propio → sesión aislada |
| M2 | MEDIUM | bind 0.0.0.0 | P2 (loopback por defecto) | VPS+onion → Tor conecta local |
| M3 | MEDIUM | metadatos en claro | P5 (payload-only) | timestamps → residuo aceptado |
| M5 | MEDIUM | reescritura por mensaje | P5 (write-behind) | ráfaga 1000 msg/s → coalesce + PoW |
| L1 | MEDIUM | admin.html estático | P1 (solo ruta HMAC) | — |
| L2 | LOW | I/O por intento + sin PoW | P6 (caché + PoW) | churn → MAX_CONN + PoW |
| L3 | LOW | archivos sin INIT | P7 (admin-only) | FILE_CHUNK ajeno → rechazado |
| L4 | LOW | nonce sin validar | P8 | — |
| L5 | LOW | GOLD_HASH.txt | P1 | — |
| L6 | LOW | ventana horaria | (derivada de H1) | — |
| AD-3 | LOW | pérdida de mensajes | P10 (throttle solo broadcast) | — |
| AD-4 | LOW | re-INIT duplica timers | P4 (rechazo de re-key) | — |
| M1 | MEDIUM | atestación opt-in | P9 (obligatoria) | par ECDSA autogenerado → sin valor de identidad, documentado |
| C2 | INFO | FILE_CHUNK sin counter | P8 | replay de chunk → descartado |
| I2/I4 | INFO | claves exportables / zeroizar | P8 | — |
| F1 | FUNC | PURGE sin handler | P10 | — |
| G3 | — | P-256/RSA cuántico | P11 (roadmap) | — |

---

## 6. Plan de verificación

1. **Regresión de integridad:** modificar un byte de `admin-client.js` → el navegador rechaza (SRI) y el SW pin bloquea (INTEGRITY FAILURE).
2. **ECDH autenticado:** firmar con clave falsa → `ECDH_AUTH_FAIL`; sustituir clave del cliente → rechazo en admin (fingerprint).
3. **Binding de sesión:** re-INIT con segundo par → `SESSION_KEY_MISMATCH`; HANDSHAKE sin ECDH → cierre a los 5 s.
4. **Vault:** mensaje enviado → verificar que el JSON no contiene `user`/`filename`; ráfaga de N mensajes → ≤1 escritura/s.
5. **Admin-auth:** `REQ_CHALLENGE` sin PoW → `POW_CHALLENGE`; `getMasterPublicKey` se lee una sola vez (contador).
6. **Suite automatizada:** adaptar `test_audit.js` (44 assertions) + añadir los casos de arriba como assertions.
7. **Build:** `node --check` sobre todos los archivos tras el parche.

---

## 7. Precondiciones y residuos aceptados

- **Host protegido + passphrase fuerte** (inherente a self-hosting).
- **TOFU del SW pin:** una única confirmación inicial sobre canal confiable (Tor/loopback).
- **Timestamps en el vault** (necesarios para purga por antigüedad).
- **Atestación = continuidad de socket**, no autenticación (documentado).
- **PQC:** roadmap, no código en esta iteración.

---

*Fin del plan.*
