/**
 * Pluggable physical WireChannel adapters beneath @hh/secure-transport.
 * All adapters carry opaque JSON envelopes; neither HTTP proxies nor Hub relays
 * ever possess session keys or see plaintext payloads.
 */

export function createDirectChannel({
  baseUrl,
  fetchImpl = globalThis.fetch,
  WebSocketImpl = globalThis.WebSocket,
}) {
  const normalized = baseUrl.replace(/\/+$/, '');
  const wsBase = normalized.replace(/^http/, 'ws');

  return {
    kind: 'direct',
    async exchange(envelope, signal) {
      const response = await fetchImpl(`${normalized}/e2ee/rpc`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(envelope),
        signal,
      });
      const body = await response.json().catch(() => ({}));
      if (!response.ok) {
        const err = new Error(body.error ?? `direct_http_${response.status}`);
        err.status = response.status;
        err.code = body.error;
        throw err;
      }
      return body;
    },

    openStream({ onFrame, onOpen, onClose, onError }) {
      const socket = new WebSocketImpl(`${wsBase}/e2ee/sync`);
      let closed = false;
      socket.onopen = () => {
        if (!closed) onOpen?.();
      };
      socket.onmessage = (event) => {
        if (closed) return;
        try {
          const text = typeof event.data === 'string' ? event.data : String(event.data);
          onFrame(JSON.parse(text));
        } catch (err) {
          onError?.(err);
        }
      };
      socket.onerror = () => {
        if (!closed) onError?.(new Error('Direct WebSocket error'));
      };
      socket.onclose = () => {
        if (!closed) {
          closed = true;
          onClose?.();
        }
      };
      return {
        send(envelope) {
          if (!closed && socket.readyState === 1) {
            socket.send(JSON.stringify(envelope));
          }
        },
        close() {
          if (closed) return;
          closed = true;
          try {
            socket.close();
          } catch {}
        },
      };
    },
  };
}

/**
 * Zero-Knowledge Hub Relay channel.
 * Wraps the opaque E2EE envelope with only a routing header { targetHostId, deviceId }.
 * The Hub forwards ciphertext bytes blindly and cannot decrypt any payload.
 */
export function createRelayChannel({
  relayUrl,
  hostId,
  deviceId,
  relayAuthToken,
  fetchImpl = globalThis.fetch,
  WebSocketImpl = globalThis.WebSocket,
}) {
  const normalized = relayUrl.replace(/\/+$/, '');
  const wsBase = normalized.replace(/^http/, 'ws');

  return {
    kind: 'hub_relay',
    async exchange(envelope, signal) {
      const response = await fetchImpl(`${normalized}/v1/relay/rpc`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          ...(relayAuthToken ? { authorization: `Bearer ${relayAuthToken}` } : {}),
        },
        body: JSON.stringify({ targetHostId: hostId, deviceId, envelope }),
        signal,
      });
      const body = await response.json().catch(() => ({}));
      if (!response.ok) {
        const err = new Error(body.error ?? `relay_http_${response.status}`);
        err.status = response.status;
        err.code = body.error;
        throw err;
      }
      return body.envelope ?? body;
    },

    openStream({ onFrame, onOpen, onClose, onError }) {
      const qs = new URLSearchParams({ role: 'client', hostId, deviceId });
      if (relayAuthToken) qs.set('token', relayAuthToken);
      const socket = new WebSocketImpl(`${wsBase}/v1/relay/stream?${qs.toString()}`);
      let closed = false;
      socket.onopen = () => {
        if (!closed) onOpen?.();
      };
      socket.onmessage = (event) => {
        if (closed) return;
        try {
          const text = typeof event.data === 'string' ? event.data : String(event.data);
          const packet = JSON.parse(text);
          onFrame(packet.envelope ?? packet);
        } catch (err) {
          onError?.(err);
        }
      };
      socket.onerror = () => {
        if (!closed) onError?.(new Error('Relay WebSocket error'));
      };
      socket.onclose = () => {
        if (!closed) {
          closed = true;
          onClose?.();
        }
      };
      return {
        send(envelope) {
          if (!closed && socket.readyState === 1) {
            socket.send(JSON.stringify({ targetHostId: hostId, deviceId, envelope }));
          }
        },
        close() {
          if (closed) return;
          closed = true;
          try {
            socket.close();
          } catch {}
        },
      };
    },
  };
}

/**
 * Automatic channel failover: tries channels in priority order (e.g. [Direct, HubRelay]).
 * If the primary channel fails with a network/availability error, falls back seamlessly.
 */
export function createAutoChannel(channels) {
  if (!Array.isArray(channels) || channels.length === 0) {
    throw new Error('createAutoChannel requires at least one channel');
  }
  let activeIndex = 0;

  return {
    get kind() {
      return channels[activeIndex].kind;
    },
    async exchange(envelope, signal) {
      let lastError;
      for (let offset = 0; offset < channels.length; offset++) {
        const idx = (activeIndex + offset) % channels.length;
        try {
          const result = await channels[idx].exchange(envelope, signal);
          activeIndex = idx;
          return result;
        } catch (err) {
          lastError = err;
          // Do not mask application/auth rejections (401/403/429) as transport outages.
          if (err?.status && err.status >= 400 && err.status < 500 && err.status !== 408) {
            throw err;
          }
        }
      }
      throw lastError;
    },

    openStream(handlers) {
      let currentStream;
      let stopped = false;
      let opened = false;
      let attemptOffset = 0;

      const tryConnect = () => {
        if (stopped) return;
        const idx = (activeIndex + attemptOffset) % channels.length;
        let failedBeforeOpen = false;
        currentStream = channels[idx].openStream({
          onOpen() {
            opened = true;
            activeIndex = idx;
            handlers.onOpen?.();
          },
          onFrame: handlers.onFrame,
          onError(err) {
            if (!opened && attemptOffset + 1 < channels.length) {
              failedBeforeOpen = true;
              currentStream?.close();
              attemptOffset++;
              tryConnect();
              return;
            }
            handlers.onError?.(err);
          },
          onClose() {
            if (failedBeforeOpen || stopped) return;
            if (!opened && attemptOffset + 1 < channels.length) {
              attemptOffset++;
              tryConnect();
              return;
            }
            handlers.onClose?.();
          },
        });
      };

      tryConnect();
      return {
        send(envelope) {
          currentStream?.send(envelope);
        },
        close() {
          stopped = true;
          currentStream?.close();
        },
      };
    },
  };
}
