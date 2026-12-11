/**
 * Outbound Host-side Zero-Knowledge Hub Relay connector.
 * Allows a Runtime Host behind NAT/firewall to stay reachable via a public/private Hub
 * without exposing any plaintext, pairing codes, or Runtime tokens to the Hub.
 */
export function connectHostToHub({
  relayUrl,
  secureHost,
  relayAuthToken,
  WebSocketImpl = globalThis.WebSocket,
  reconnectDelayMs = 1500,
  onState,
  onError,
}) {
  const wsBase = relayUrl.replace(/\/+$/, '').replace(/^http/, 'ws');
  const qs = new URLSearchParams({ role: 'host', hostId: secureHost.hostId });
  if (relayAuthToken) qs.set('token', relayAuthToken);
  const targetUrl = `${wsBase}/v1/relay/host?${qs.toString()}`;

  let socket = null;
  let stopped = false;
  let timer = null;
  const streams = new Map(); // streamId -> { onFrame, close }

  function sendJson(obj) {
    if (socket && socket.readyState === 1) {
      socket.send(JSON.stringify(obj));
    }
  }

  function closeAllStreams() {
    for (const st of [...streams.values()]) st.close();
    streams.clear();
  }

  function connect() {
    if (stopped) return;
    onState?.('connecting');
    socket = new WebSocketImpl(targetUrl);

    let closedThisSocket = false;
    const onOpen = () => {
      if (stopped) return;
      onError?.(null);
      onState?.('connected');
    };

    const onMessage = async (raw) => {
      if (stopped) return;
      let packet;
      try {
        const text = typeof raw === 'string' ? raw : raw?.data ? String(raw.data) : String(raw);
        packet = JSON.parse(text);
      } catch {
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

    const onClose = () => {
      if (closedThisSocket) return;
      closedThisSocket = true;
      closeAllStreams();
      if (stopped) {
        onState?.('disconnected');
        return;
      }
      onState?.('reconnecting');
      if (timer) clearTimeout(timer);
      timer = setTimeout(connect, reconnectDelayMs);
    };

    const reportError = (err) => {
      if (stopped) return;
      const msg = err instanceof Error ? err.message : String(err ?? 'Hub WebSocket error');
      onError?.(new Error(msg));
    };

    if (typeof socket.on === 'function') {
      socket.on('open', onOpen);
      socket.on('message', onMessage);
      socket.on('close', onClose);
      socket.on('unexpected-response', (_req, res) => {
        const status = res?.statusCode ?? 0;
        const label =
          status === 401 || status === 403
            ? `Hub rejected authentication (HTTP ${status})`
            : `Hub rejected WebSocket upgrade (HTTP ${status})`;
        reportError(new Error(label));
        try {
          res?.resume?.();
        } catch {}
        onClose();
      });
      socket.on('error', (err) => {
        reportError(err);
      });
    } else {
      socket.onopen = onOpen;
      socket.onmessage = onMessage;
      socket.onclose = onClose;
      socket.onerror = () => reportError(new Error('Hub WebSocket connection error'));
    }
  }

  connect();

  return {
    close() {
      stopped = true;
      if (timer) clearTimeout(timer);
      closeAllStreams();
      try {
        socket?.close();
      } catch {}
      onState?.('disconnected');
    },
  };
}
