# Mapa del Proyecto — Protocolo OMEGA v3.1 (IRONCLAD)

> Documento de inventario neutral generado durante el reset documental.
> Última actualización: 2026-08-11.
> Propósito: conservar el mapa técnico del estado v3.1 antes de la reescritura
> de documentación. No contiene veredictos de auditoría.

## 1. Propósito del sistema

Relay de comunicación efímera E2EE operado sobre Tor Hidden Service. Un operador
(Admin) gestiona múltiples terminales (clientes) desde un panel web. Todo el
cifrado ocurre en el navegador (WebCrypto API) dentro de un Web Worker aislado;
el servidor Node.js actúa como relay sin acceso al material criptográfico de
los mensajes.

## 2. Inventario de archivos (estado HEAD)

### Raíz

| Archivo | Líneas | Rol |
|---------|--------|-----|
| `src/server.js` | 601 | Relay HTTP/WS: sesiones, PoW, relay ECDH, atestación, vault |
| `src/omega-worker.js` | 191 | Web Worker criptográfico (cliente) |
| `src/client.js` | 313 | Cliente web (terminal) |
| `src/admin-client.js` | 402 | Panel admin web |
| `src/index.html` | 160 | Vista cliente |
| `src/admin.html` | 173 | Vista admin |
| `launcher.js` | 119 | Arranque: rotación identidad Tor + build + spawn server/tor |
| `keygen.js` | 86 | Generación RSA-4096 + cifrado en reposo + secretos de servidor |
| `build.js` | 102 | Minifica assets, inyecta clave pública + GOLD_HASH |
| `run.bat` | 56 | Lanzador Windows (dev) |
| `off.bat` | 26 | Apagado forzado Windows |
| `package.json` | 38 | Manifiesto npm (Electron legacy + express/ws/cors) |
| `commit_msg.txt` | 77 | Mensaje de commit VULN-04 (archivado) |
| `README.md` | 199 | README v3.1 (archivado) |
| `LICENSE` | 675 | GPLv3 |
| `.gitignore` | 55 | Reglas de exclusión |

### OmegaTerminal (cliente desktop C#/WPF, net8.0-windows)

| Archivo | Líneas | Rol |
|---------|--------|-----|
| `ProcessManager.cs` | 272 | Spawn de node.exe/tor.exe, parseo de logs, Job Object |
| `MainWindow.xaml.cs` | 225 | Lógica de UI, keygen, transiciones de panel |
| `MainWindow.xaml` | 201 | UI WPF |
| `Job.cs` | 140 | Job Object Win32 (kill en cascada) |
| `App.xaml.cs` | 13 | Bootstrap app |
| `App.xaml` | 9 | Definición app |
| `AssemblyInfo.cs` | 10 | Atributos de ensamblado |
| `OmegaTerminal.csproj` | 17 | Proyecto .NET |
| `Resources/` | — | Copias de src/ + package.json + launcher/keygen/build.js (duplicados) |

### archive/

| Ruta | Contenido |
|------|-----------|
| `archive/audit_reports/` | 9 reportes de auditoría/pentest (archivados) |
| `archive/docs/` | README v3.1, commit_msg.txt, este mapa |

## 3. Stack tecnológico

- **Servidor:** Node.js, Express 5, ws (WebSocket), sin dependencias criptográficas
  de terceros.
- **Cliente web:** WebCrypto API (PBKDF2, HKDF, AES-GCM, RSA-OAEP, RSA-PSS, ECDH, ECDSA).
- **Desktop:** .NET 8 / WPF (Windows).
- **Transporte:** Tor Hidden Service (tor.exe embebido en `Tor/`).

## 4. Flujo de datos (nivel de protocolo)

1. Cliente conecta WebSocket → `HANDSHAKE` con `sessionId` (32 hex).
2. Servidor responde `HANDSHAKE_ACK`; cliente genera par ECDH P-256 y envía su
   clave pública (`ECDH_EXCHANGE`).
3. Servidor retransmite la clave al Admin (si está conectado) y la del Admin al
   cliente. Relay sin leer material.
4. Cliente y Admin derivan secreto compartido ECDH localmente.
5. Cliente resuelve PoW (`REQ_POW` → `POW_CHALLENGE` → `POW_SOLVED`), envía
   `INIT` con payload RSA-OAEP (token + username + sessionId) + clave pública
   de atestación ECDSA.
6. Admin descifra INIT con `master_private`, deriva clave AES
   `PBKDF2(600k, salt=sessionId) → HKDF(salt=ecdhSecret)`, registra usuario.
7. Mensajes: `ASYNC_MSG` (cliente→admin), `SERVER_MSG` (admin→cliente), en
   frames binarios fijos de 4096 B con padding aleatorio y ruido estocástico.
8. Atestación periódica: cada 30 s el servidor emite `ATTEST_CHALLENGE`; el
   cliente firma ECDSA desde el Worker; 3 fallos → desconexión.
9. Admin autentica con RSA-PSS sobre nonce con prefijo de dominio
   (`OMEGA_ADMIN_AUTH:`).

## 5. Gestión de llaves

- `master_public.pem` — clave pública RSA (distribuible, inyectada en client.js).
- `master_private.enc` — privada RSA-4096 cifrada AES-256-GCM (PBKDF2 600k) en
  reposo; se descifra en el navegador del admin.
- `server_secrets.enc` — JSON con `adminSecret` (HMAC) + `serverNonce`.
- Rutas admin: `HMAC-SHA256(dayNonce:hourlyNonce:serverNonce)` con rotación
  horaria y tolerancia de 1 hora de solapamiento.

## 6. Estado de build / despliegue

- `build.js` genera `public/` (worker minificado, client.js con clave inyectada
  y GOLD_HASH, HTML copiado). `public/`, `Tor/`, `node_modules/` no versionados.
- `launcher.js` rota la identidad `.onion` sobrescribiendo y borrando las llaves
  previas del hidden service en cada arranque.
- Rutas de ejecución: `node server.js` (solo relay) o `node launcher.js`
  (relay + Tor) o desktop WPF (`OmegaTerminal`).

## 7. Parámetros de configuración relevantes

| Constante | Valor | Ubicación |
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
| PoW | 16–24 bits adaptativo | server.js |
| Purge vault | 24 h | server.js |
| KDF | PBKDF2 600k → HKDF(SHA-256) | worker/admin-client |
| Frame | 4096 B fijo | server.js |

## 8. Referencias históricas (archivadas)

- `archive/audit_reports/` — informes previos de auditoría/pentest.
- `archive/docs/README_v3_1.md` — README original.
- `archive/docs/commit_msg.txt` — descripción del fix VULN-04.
