# Protocolo OMEGA

Relay de comunicaciones efímeras E2EE sobre Tor Hidden Services. El cifrado ocurre íntegramente en el navegador mediante la WebCrypto API; el servidor actúa como relay ciego sin acceso al material criptográfico de los mensajes.

## Cómo funciona

- **Cliente (navegador):** genera sus propias claves, cifra cada mensaje con AES-256-GCM y lo transmite en frames binarios de 4096 bytes con padding aleatorio.
- **Servidor (relay):** reenvía los mensajes sin poder leerlos. No almacena claves ni texto plano.
- **Operador (admin):** descifra los mensajes en su navegador. El relay nunca ve la clave privada.

La identidad del relay es **volátil**: se genera una nueva dirección `.onion` en cada arranque y las llaves previas se destruyen.

## Características de seguridad

- **Cifrado:** AES-256-GCM con IV único por mensaje.
- **Derivación de claves:** PBKDF2 (600 000 iteraciones) + HKDF con secreto ECDH efímero como salt (Perfect Forward Secrecy).
- **Intercambio de claves:** ECDH P-256 cliente↔admin a través del relay (relay ciego).
- **Autenticación del admin:** RSA-4096 con RSA-OAEP (INIT) y RSA-PSS (desafío-respuesta).
- **Atestación del cliente:** ECDSA P-256, verificada por el servidor cada 30 s.
- **Anti-DoS:** prueba de trabajo (PoW) adaptativa de 16–24 bits.
- **Anti-análisis de tráfico:** frames de tamaño fijo, padding y ruido estocástico.
- **Memoria:** los buffers de texto plano se sobrescriben tras su uso.

## Requisitos

- Node.js 18 o superior.
- Tor (binario de `Tor/` con configuración en `Tor/torrc.txt`) para operar como servicio oculto. Si no está disponible, el relay se ejecuta en modo local (`127.0.0.1:3000`).

## Uso

```bash
npm install
node omega.js keygen    # genera identidad RSA-4096 (una sola vez)
node omega.js build     # genera los assets del cliente en public/
node omega.js start     # arranca relay + Tor
```

O directamente con npm:

```bash
npm run keygen
npm run build
npm start
```

### Flujo de primer arranque

1. `start` detecta si no hay identidad y ejecuta `keygen` automáticamente.
2. Pide una frase de contraseña maestra (mínimo 12 caracteres). **Es irrecuperable**: si se pierde, la identidad no puede restaurarse.
3. Genera los assets, rota la identidad `.onion` y arranca el servidor y Tor.
4. Muestra la ruta admin rotativa y, al completar el bootstrap, la dirección `.onion`.

### Comandos

| Comando | Descripción |
|---------|-------------|
| `omega.js keygen` | Genera la identidad RSA-4096 y la cifra en reposo. |
| `omega.js build` | Minifica e inyecta los assets del cliente en `public/`. |
| `omega.js start` | Arranca el relay (y Tor si está disponible). |

## Arquitectura

```
┌──────────────┐        ┌──────────────────┐        ┌──────────────┐
│  Cliente A    │ ◄────► │  Relay (Node.js) │ ◄────► │  Admin        │
│  (navegador)  │  Tor   │  relay ciego      │  Tor   │  (navegador)  │
└──────────────┘        └──────────────────┘        └──────────────┘
     E2EE (ECDH + AES-GCM) entre cliente y admin
```

- `src/server.js` — relay HTTP/WebSocket: sesiones, PoW, relay ECDH, atestación, vault.
- `src/omega-worker.js` — worker criptográfico del cliente.
- `src/client.js`, `src/admin.html` — cliente y panel de administración.
- `omega.js` — CLI unificado (keygen, build, start).

## Gestión de claves

- `master_public.pem` — clave pública (distribuible; se inyecta en el cliente en el build).
- `master_private.enc` — clave privada cifrada en reposo con AES-256-GCM (PBKDF2). Se descifra solo en el navegador del admin.
- `server_secrets.enc` — secretos del servidor (HMAC del admin + nonce).

## Parámetros del relay

| Parámetro | Valor |
|-----------|-------|
| Tamaño de frame | 4096 bytes |
| Límite de conexiones por sesión | 2 |
| Conexiones globales máx. | 500 |
| Caducidad de sesión | 1 hora |
| PoW | 16–24 bits adaptativo |
| Purga del vault | cada 24 h |

## Licencia

GNU General Public License v3.0. Ver [LICENSE](LICENSE).
