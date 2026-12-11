import {
  createClientHello,
  finishClientHandshake,
  openEnvelope,
  openPairingAck,
  ReplayWindow,
  sealEnvelope,
  sealPairingRequest,
} from './crypto.mjs';

/**
 * Pair a new device with a Runtime Host over any WireChannel (Direct or Zero-Knowledge Hub).
 * The pairCode and device identity are sealed under the host's pinned X25519 public key.
 */
export async function pairDevice({
  hostId,
  hostSignPublic,
  hostDhPublic,
  pairCode,
  deviceIdentity,
  deviceName = 'Mobile Device',
  channel,
  signal,
}) {
  const { envelope, ephPrivateKey } = await sealPairingRequest({
    hostId,
    hostDhPublic,
    pairCode,
    deviceIdentity,
    deviceName,
  });
  const response = await channel.exchange(envelope, signal);
  const ack = await openPairingAck({
    hostId,
    hostSignPublic,
    hostDhPublic,
    ephPrivateKey,
    ephPub: envelope.ephPub,
    envelope: response,
  });
  if (!ack.ok) {
    throw new Error(ack.error ?? 'pairing_rejected');
  }
  return {
    hostId,
    hostSignPublic,
    hostDhPublic,
    deviceId: deviceIdentity.id,
  };
}

/**
 * Create an E2EE SecureTransport implementing @hh/client-sdk's ChatTransport and SyncTransport.
 * Works identically over Direct LAN channels and untrusted Hub relay channels.
 */
export async function createSecureTransport({
  hostId,
  hostSignPublic,
  deviceIdentity,
  channel,
  createSyncConnection,
  rekeyEvery = 10_000,
}) {
  let sessionId = null;
  let keys = null;
  let rpcSendSeq = 0;
  let rpcReplay = new ReplayWindow(64);
  let closed = false;
  let handshaking = null;
  const activeStreams = new Set();

  async function handshake(signal) {
    if (closed) throw new Error('transport_closed');
    if (handshaking) return handshaking;
    handshaking = (async () => {
      const { message, state } = await createClientHello({ deviceIdentity, hostId });
      const serverHello = await channel.exchange(message, signal);
      const established = await finishClientHandshake({
        hostId,
        hostSignPublic,
        deviceIdentity,
        clientState: state,
        serverHello,
      });
      sessionId = established.sessionId;
      keys = established.keys;
      rpcSendSeq = 0;
      rpcReplay = new ReplayWindow(64);
      return established;
    })().finally(() => {
      handshaking = null;
    });
    return handshaking;
  }

  await handshake();

  async function request(path, method = 'GET', body) {
    if (closed) throw new Error('transport_closed');
    if (!keys || rpcSendSeq >= rekeyEvery) {
      await handshake();
    }
    const seq = ++rpcSendSeq;
    const envelope = await sealEnvelope({
      key: keys.c2sKey,
      type: 'rpc_req',
      sessionId,
      hostId,
      deviceId: deviceIdentity.id,
      direction: 'c2s',
      seq,
      payload: { method, path, ...(body === undefined ? {} : { body }) },
    });

    let responseEnvelope;
    try {
      responseEnvelope = await channel.exchange(envelope);
    } catch (err) {
      if (err?.code === 'session_unknown' || err?.status === 401) {
        // Session rotated or host restarted; re-handshake once for idempotent GETs.
        if (method === 'GET') {
          await handshake();
          const retrySeq = ++rpcSendSeq;
          const retryEnv = await sealEnvelope({
            key: keys.c2sKey,
            type: 'rpc_req',
            sessionId,
            hostId,
            deviceId: deviceIdentity.id,
            direction: 'c2s',
            seq: retrySeq,
            payload: { method, path },
          });
          responseEnvelope = await channel.exchange(retryEnv);
        } else {
          throw err;
        }
      } else {
        throw err;
      }
    }

    const res = await openEnvelope({
      key: keys.s2cKey,
      envelope: responseEnvelope,
      expectedType: 'rpc_res',
      expectedSessionId: sessionId,
      expectedHostId: hostId,
      expectedDeviceId: deviceIdentity.id,
      expectedDirection: 's2c',
      replayWindow: rpcReplay,
    });
    if (!res.ok) {
      const err = new Error(res.error ?? `gateway_http_${res.status ?? 500}`);
      err.status = res.status;
      throw err;
    }
    return res.body;
  }

  /** @hh/client-sdk SyncTransport implementation over E2EE stream frames. */
  const sync = (cursor, receiver) => {
    let streamClosed = false;
    let streamSessionId = null;
    let streamKeys = null;
    let streamSendSeq = 0;
    const streamReplay = new ReplayWindow(1); // Strict monotonic on ordered sync stream
    let clientState = null;

    let sendQueue = Promise.resolve();
    const sendEncrypted = (payload) => {
      sendQueue = sendQueue
        .then(async () => {
          if (streamClosed || !streamKeys) return;
          const seq = ++streamSendSeq;
          const env = await sealEnvelope({
            key: streamKeys.c2sKey,
            type: 'sync_frame',
            sessionId: streamSessionId,
            hostId,
            deviceId: deviceIdentity.id,
            direction: 'c2s',
            seq,
            payload,
          });
          if (!streamClosed) rawStream.send(env);
        })
        .catch(() => {});
      return sendQueue;
    };

    let recvQueue = Promise.resolve();
    const handleStreamFrame = async (frame) => {
      if (streamClosed) return;
      try {
        if (!streamKeys && frame?.type === 'server_hello') {
          const established = await finishClientHandshake({
            hostId,
            hostSignPublic,
            deviceIdentity,
            clientState,
            serverHello: frame,
          });
          streamSessionId = established.sessionId;
          streamKeys = established.keys;
          await sendEncrypted({ type: 'auth', ...(cursor ? { cursor } : {}) });
          return;
        }
        if (!streamKeys && frame?.type === 'error') {
          receiver.message({ type: 'error', code: frame.code ?? 'auth_failed', message: frame.message ?? 'Sync auth failed' });
          rawStream.close();
          return;
        }
        if (!streamKeys) return;
        const event = await openEnvelope({
          key: streamKeys.s2cKey,
          envelope: frame,
          expectedType: 'sync_frame',
          expectedSessionId: streamSessionId,
          expectedHostId: hostId,
          expectedDeviceId: deviceIdentity.id,
          expectedDirection: 's2c',
          replayWindow: streamReplay,
        });
        receiver.message(event);
      } catch (err) {
        receiver.error(err instanceof Error ? err : new Error(String(err)));
        rawStream.close();
      }
    };

    const rawStream = channel.openStream({
      async onOpen() {
        try {
          const hello = await createClientHello({ deviceIdentity, hostId });
          clientState = hello.state;
          if (!streamClosed) rawStream.send({ ...hello.message, cursor: cursor ?? undefined });
        } catch (err) {
          receiver.error(err instanceof Error ? err : new Error(String(err)));
          rawStream.close();
        }
      },
      onFrame(frame) {
        recvQueue = recvQueue.then(() => handleStreamFrame(frame));
      },
      onError(err) {
        if (!streamClosed) receiver.error(err instanceof Error ? err : new Error(String(err)));
      },
      onClose() {
        if (!streamClosed) {
          streamClosed = true;
          activeStreams.delete(handle);
          receiver.close();
        }
      },
    });

    const handle = {
      ping() {
        void sendEncrypted({ type: 'ping' });
      },
      close() {
        if (streamClosed) return;
        streamClosed = true;
        activeStreams.delete(handle);
        rawStream.close();
      },
    };
    activeStreams.add(handle);
    return handle;
  };

  const chat = {
    request,
    ...(createSyncConnection ? { connect: (options) => createSyncConnection(sync, options) } : {}),
  };

  return {
    hostId,
    deviceId: deviceIdentity.id,
    get sessionId() {
      return sessionId;
    },
    get channelKind() {
      return channel.kind;
    },
    chat,
    sync,
    async rekey() {
      await handshake();
    },
    close() {
      closed = true;
      keys = null;
      sessionId = null;
      for (const s of [...activeStreams]) s.close();
      activeStreams.clear();
    },
  };
}
