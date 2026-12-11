# @justfeng/hh-secure-transport

Zero-dependency, isomorphic WebCrypto end-to-end encryption (E2EE) transport layer for **hi harness** multi-device Direct and Zero-Knowledge Hub connections.

## Architecture & Ecosystem Dependencies

```mermaid
flowchart TB
  subgraph Clients
    M["Mobile / Web Client (hi-harness-mobile-hub-client-demo)"]
  end
  subgraph SDK
    CS["@hh/client-sdk (ChatTransport + SyncTransport)"]
  end
  subgraph Core
    ST["@justfeng/hh-secure-transport (Ed25519 + X25519 + HKDF + AES-256-GCM)"]
  end
  subgraph Outer["Outer Plugins & Services"]
    QR["@justfeng/hh-mobile-qr-bridge (Direct HTTPS/HTTP + QR)"]
    HC["@justfeng/hh-hub-connector (Outbound Host -> Hub)"]
    HR["@justfeng/hh-hub-relay (Zero-Knowledge Stateless Hub)"]
  end
  RT["hi harness Runtime Service (loopback)"]

  M --> CS --> ST
  ST -->|Direct Channel| QR --> RT
  ST -->|Relay Channel| HR <--> HC --> RT
```

### Related Repositories (`hi-harness-*-plugins`)

| Repository | npm Package | Depends On | Role |
| :--- | :--- | :--- | :--- |
| `hi-harness-secure-transport-plugins` (this repo) | `@justfeng/hh-secure-transport` | *(zero runtime dependencies)* | Core E2EE cryptography, handshake, replay window, device registry, and `ChatTransport` / `SyncTransport` adapters |
| `hi-harness-mobile-qr-bridge-plugins` | `@justfeng/hh-mobile-qr-bridge` | `@justfeng/hh-secure-transport` | Standalone Runtime extension for direct LAN / public-domain HTTPS QR pairing + Mobile Web UI |
| `hi-harness-hub-connector-plugins` | `@justfeng/hh-hub-connector` | `@justfeng/hh-secure-transport` | Standalone Runtime extension that dials outbound to a Zero-Knowledge Hub Relay (NAT-friendly) |
| `hi-harness-hub-relay-server` | `@justfeng/hh-hub-relay` | `ws` | Standalone Zero-Knowledge Hub Relay server with `/admin` metadata dashboard |
| `hi-harness-mobile-hub-client-demo` | *(static bundle)* | `@hh/client-sdk`, `@justfeng/hh-secure-transport/browser` | Standalone Mobile/Web client demo (works with both Direct and Hub Relay channels) |

## Security & Resilience Properties

- **Identity**: Long-term `Ed25519` signing keys + `X25519` static keys (`hostId = SHA-256(hostSignPublic)[0..24]`).
- **One-Time Pairing & Client-Only Host Name**: Pairing invites expire after 3 minutes, are single-use, optionally carry a client-only `hostName` (never exposed to Hub relays), and **rotating/re-issuing a QR code immediately invalidates all previous pairing codes** (`clearPairInvites()` is also available to invalidate immediately).
- **Forward Secrecy & Anti-Replay**: Ephemeral `X25519` per session + mutual `Ed25519` signatures + `HKDF-SHA256` directional `AES-256-GCM` keys + monotonic sequence windows + serialized sync stream queues.
- **Heartbeat & OS Sleep/Wake Reconnect**: Outbound Hub tunnels (`connectHostToHub`) run a 15-second WebSocket `ping/pong` heartbeat, 10-second connect timeout, bounded exponential backoff (`1.5s–10s`), and wall-clock jump detection to immediately terminate half-open zombie sockets and reconnect after laptop sleep/wake.
- **DoS Protection**: Per-IP failure escalation (3 failures → 1h block, 5 failures → 24h block) with manual unblock.
- **Browser / RN Safe**: Import from `@justfeng/hh-secure-transport/browser` for zero `node:*` imports.

## Installation & Usage

```bash
npm install @justfeng/hh-secure-transport
```

### Host Side (Node.js >= 22)

```js
import { createSecureHost, connectHostToHub } from '@justfeng/hh-secure-transport';

const host = await createSecureHost({
  stateDir: '/path/to/state',
  dispatchRpc: async ({ method, path, body }) => runtimeClient.request(method, path, body),
  openUpstreamSync: ({ cursor, onEvent, onClose }) => runtimeClient.openSync({ cursor, onEvent, onClose }),
});

// Mint a one-time pairing invite (immediately invalidates any previous invite; hostName is client-only)
const invite = host.createPairInvite({
  directUrl: 'https://your.domain:8443',
  hostName: 'My-Workstation',
});
```

### Client Side (Browser / Mobile Web)

```js
import { createChatClient, createSyncConnection } from '@hh/client-sdk';
import {
  createDirectChannel,
  createSecureTransport,
  generateIdentity,
  pairDevice,
} from '@justfeng/hh-secure-transport/browser';

const deviceIdentity = await generateIdentity();
const channel = createDirectChannel({ baseUrl: invite.directUrl });
await pairDevice({ ...invite, deviceIdentity, deviceName: 'My Phone', channel });

const transport = await createSecureTransport({
  hostId: invite.hostId,
  hostSignPublic: invite.hostSignPublic,
  deviceIdentity,
  channel,
  createSyncConnection,
});
const chat = createChatClient(transport.chat);
```

## Testing

```bash
npm test
```

## License

Apache-2.0
