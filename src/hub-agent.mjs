/**
 * Outbound Host-side Zero-Knowledge Hub Relay connector.
 * Allows a Runtime Host behind NAT/firewall to stay reachable via a public/private Hub
 * without exposing any plaintext, pairing codes, or Runtime tokens to the Hub.
 *
 * Resilience:
 * - WebSocket ping/pong heartbeat detects half-open/zombie TCP sockets.
 * - Sleep/wake wall-clock jump detector immediately probes & reconnects after OS sleep.
 * - Connect timeout prevents indefinite hangs when network interfaces are still waking.
 * - Bounded exponential backoff avoids reconnect storms while recovering fast.
 */
export function connectHostToHub({
  relayUrl,
  secureHost,
  relayAuthToken,
  WebSocketImpl = globalThis.WebSocket,
  reconnectDelayMs = 1500,
  maxReconnectDelayMs = 10_000,
  heartbeatMs = 15_000,
  connectTimeoutMs = 10_000,
  wakeCheckMs = 5_000,
  onState,
  onError,
}) {
  const wsBase = relayUrl.replace(/\/+$/, '').replace(/^http/, 'ws');
  const qs = new URLSearchParams({ role: 'host', hostId: secureHost.hostId });
  if (relayAuthToken) qs.set('token', relayAuthToken);
  const targetUrl = `${wsBase}/v1/relay/host?${qs.toString()}`;

  let socket = null;
  let stopped = false;
  let reconnectTimer = null;
  let heartbeatTimer = null;
  let connectTimer = null;
  let wakeProbeTimer = null;
  let retryAttempt = 0;
  let alive = false;
  let lastWakeTick = Date.now();
  const streams = new Map(); // streamId -> { onFrame, close }

  function clearSocketTimers() {
    if (heartbeatTimer) {
      clearInterval(heartbeatTimer);
      heartbeatTimer = null;
    }
    if (connectTimer) {
      clearTimeout(connectTimer);
      connectTimer = null;
    }
    if (wakeProbeTimer) {
      clearTimeout(wakeProbeTimer);
      wakeProbeTimer = null;
    }
  }

  function sendJson(obj) {
    if (socket && socket.readyState === 1) {
      socket.send(JSON.stringify(obj));
    }
  }

  function sendPing(ws) {
    if (!ws || ws.readyState !== 1) return;
    try {
      if (typeof ws.ping === 'function') {
        ws.ping();
      } else {
        ws.send(JSON.stringify({ kind: 'ping', ts: Date.now() }));
      }
    } catch {
      forceKillSocket(ws);
    }
  }

  function forceKillSocket(ws) {
    if (!ws) return;
    try {
      if (typeof ws.terminate === 'function') ws.terminate();
      else ws.close();
    } catch {}
  }

  function closeAllStreams() {
    for (const st of [...streams.values()]) st.close();
    streams.clear();
  }

  function connect() {
    if (stopped) return;
    clearSocketTimers();
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    onState?.(retryAttempt > 0 ? 'reconnecting' : 'connecting');

    let ws;
    try {
      ws = new WebSocketImpl(targetUrl);
    } catch (err) {
      onError?.(err instanceof Error ? err : new Error(String(err)));
      scheduleReconnect();
      return;
    }
    socket = ws;
    alive = false;
    let closedThisSocket = false;

    const cleanupAndReconnect = () => {
      if (closedThisSocket) return;
      closedThisSocket = true;
      if (socket === ws) {
        clearSocketTimers();
        socket = null;
      }
      closeAllStreams();
      if (stopped) {
        onState?.('disconnected');
        return;
      }
      onState?.('reconnecting');
      scheduleReconnect();
    };

    const reportError = (err) => {
      if (stopped || closedThisSocket) return;
      const msg = err instanceof Error ? err.message : String(err ?? 'Hub WebSocket error');
      onError?.(new Error(msg));
    };

    if (connectTimeoutMs > 0) {
      connectTimer = setTimeout(() => {
        if (!closedThisSocket && ws.readyState !== 1) {
          reportError(new Error('Hub connection timed out'));
          forceKillSocket(ws);
          cleanupAndReconnect();
        }
      }, connectTimeoutMs);
    }

    const onOpen = () => {
      if (stopped || closedThisSocket) return;
      if (connectTimer) {
        clearTimeout(connectTimer);
        connectTimer = null;
      }
      retryAttempt = 0;
      alive = true;
      onError?.(null);
      onState?.('connected');

      if (heartbeatMs > 0) {
        heartbeatTimer = setInterval(() => {
          if (stopped || closedThisSocket || socket !== ws) return;
          if (!alive) {
            reportError(new Error('Hub heartbeat timeout; reconnecting'));
            forceKillSocket(ws);
            cleanupAndReconnect();
            return;
          }
          alive = false;
          sendPing(ws);
        }, heartbeatMs);
      }
    };

    const onPong = () => {
      if (socket === ws) {
        alive = true;
        if (wakeProbeTimer) {
          clearTimeout(wakeProbeTimer);
          wakeProbeTimer = null;
        }
      }
    };

    const onMessage = async (raw) => {
      if (stopped || closedThisSocket) return;
      alive = true;
      let packet;
      try {
        const text = typeof raw === 'string' ? raw : raw?.data ? String(raw.data) : String(raw);
        packet = JSON.parse(text);
      } catch {
        return;
      }

      if (packet.kind === 'pong') {
        onPong();
        return;
      }
      if (packet.kind === 'ping') {
        sendJson({ kind: 'pong', ts: packet.ts ?? Date.now() });
        return;
      }

      if (packet.kind === 'rpc_req' && packet.reqId) {
        const result = await secureHost.handleRpcEnvelope(packet.envelope, packet.clientIp ?? '');
        sendJson({
          kind: 'rpc_res',
          reqId: packet.reqId,
          status: result.status,
          envelope: result.body,
        });
        return;
      }

      if (packet.kind === 'stream_open' && packet.streamId) {
        const streamId = packet.streamId;
        const attached = secureHost.attachSyncStream({
          clientIp: packet.clientIp ?? '',
          send(envelope) {
            sendJson({ kind: 'stream_frame', streamId, envelope });
          },
          close() {
            if (streams.delete(streamId)) {
              sendJson({ kind: 'stream_close', streamId });
            }
          },
        });
        streams.set(streamId, attached);
        return;
      }

      if (packet.kind === 'stream_frame' && packet.streamId) {
        const st = streams.get(packet.streamId);
        if (st) await st.onFrame(packet.envelope);
        return;
      }

      if (packet.kind === 'stream_close' && packet.streamId) {
        const st = streams.get(packet.streamId);
        if (st) {
          streams.delete(packet.streamId);
          st.close();
        }
      }
    };

    if (typeof ws.on === 'function') {
      ws.on('open', onOpen);
      ws.on('pong', onPong);
      ws.on('message', onMessage);
      ws.on('close', cleanupAndReconnect);
      ws.on('unexpected-response', (_req, res) => {
        const status = res?.statusCode ?? 0;
        const label =
          status === 401 || status === 403
            ? `Hub rejected authentication (HTTP ${status})`
            : `Hub rejected WebSocket upgrade (HTTP ${status})`;
        reportError(new Error(label));
        try {
          res?.resume?.();
        } catch {}
        cleanupAndReconnect();
      });
      ws.on('error', (err) => {
        reportError(err);
      });
    } else {
      ws.onopen = onOpen;
      ws.onmessage = onMessage;
      ws.onclose = cleanupAndReconnect;
      ws.onerror = () => reportError(new Error('Hub WebSocket connection error'));
    }
  }

  function scheduleReconnect() {
    if (stopped) return;
    if (reconnectTimer) clearTimeout(reconnectTimer);
    const delay = Math.min(reconnectDelayMs * 2 ** Math.min(retryAttempt, 4), maxReconnectDelayMs);
    retryAttempt++;
    reconnectTimer = setTimeout(connect, delay);
  }

  // Sleep / wake detector: if wall-clock jumps forward by > 3x wakeCheckMs (OS slept),
  // immediately probe the active socket and force reconnect within 3s if half-open.
  const wakeWatcher =
    wakeCheckMs > 0
      ? setInterval(() => {
          const now = Date.now();
          const elapsed = now - lastWakeTick;
          lastWakeTick = now;
          if (stopped) return;
          if (elapsed > wakeCheckMs * 3) {
            if (socket && socket.readyState === 1) {
              const target = socket;
              alive = false;
              sendPing(target);
              if (wakeProbeTimer) clearTimeout(wakeProbeTimer);
              wakeProbeTimer = setTimeout(() => {
                if (!stopped && socket === target && !alive) {
                  onError?.(new Error('Resumed from sleep; reconnecting to Hub'));
                  forceKillSocket(target);
                }
              }, 3_000);
            } else if (!socket || socket.readyState !== 0) {
              retryAttempt = 0;
              connect();
            }
          }
        }, wakeCheckMs)
      : null;

  connect();

  return {
    reconnect() {
      if (stopped) return;
      retryAttempt = 0;
      if (socket) forceKillSocket(socket);
      else connect();
    },
    close() {
      stopped = true;
      if (wakeWatcher) clearInterval(wakeWatcher);
      if (reconnectTimer) clearTimeout(reconnectTimer);
      clearSocketTimers();
      closeAllStreams();
      if (socket) forceKillSocket(socket);
      socket = null;
      onState?.('disconnected');
    },
  };
}
