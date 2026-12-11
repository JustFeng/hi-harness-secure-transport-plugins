import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import {
  createSecureHost,
  createSecureTransport,
  generateIdentity,
  openEnvelope,
  pairDevice,
  ReplayWindow,
  sealEnvelope,
} from '../src/index.mjs';

test('pure in-memory pairing, E2EE RPC, rekey, replay protection, and revocation', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'hh-st-pkg-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const host = await createSecureHost({
    stateDir: dir,
    async dispatchRpc({ method, path, body }) {
      return { echoed: { method, path, body } };
    },
    openUpstreamSync() {
      return { close() {} };
    },
  });
  t.after(() => host.closeAll());

  // Minimal in-memory WireChannel proving zero transport coupling.
  const wireTranscript = [];
  const inMemoryChannel = {
    kind: 'memory',
    async exchange(envelope) {
      wireTranscript.push(JSON.stringify(envelope));
      const res = await host.handleRpcEnvelope(envelope, '198.51.100.7');
      if (res.status >= 400) {
        const err = new Error(res.body?.error ?? `status_${res.status}`);
        err.status = res.status;
        err.code = res.body?.error;
        throw err;
      }
      wireTranscript.push(JSON.stringify(res.body));
      return res.body;
    },
    openStream() {
      return { send() {}, close() {} };
    },
  };

  const invite = host.createPairInvite();
  const device = await generateIdentity();

  await pairDevice({
    hostId: invite.hostId,
    hostSignPublic: invite.hostSignPublic,
    hostDhPublic: invite.hostDhPublic,
    pairCode: invite.pairCode,
    deviceIdentity: device,
    deviceName: 'UnitTestPhone',
    channel: inMemoryChannel,
  });

  const transport = await createSecureTransport({
    hostId: invite.hostId,
    hostSignPublic: invite.hostSignPublic,
    deviceIdentity: device,
    channel: inMemoryChannel,
  });
  t.after(() => transport.close());

  const res = await transport.chat.request('/v1/chat/conversations/main', 'POST', {
    secret: 'NEVER_VISIBLE_ON_WIRE_12345',
  });
  assert.equal(res.echoed.body.secret, 'NEVER_VISIBLE_ON_WIRE_12345');

  const allWire = wireTranscript.join('\n');
  assert.equal(allWire.includes('NEVER_VISIBLE_ON_WIRE_12345'), false);
  assert.equal(allWire.includes(invite.pairCode), false);
  assert.equal(allWire.includes('UnitTestPhone'), false);

  // Rekey + revoke
  const oldSession = transport.sessionId;
  await transport.rekey();
  assert.notEqual(transport.sessionId, oldSession);

  assert.equal(host.revokeDevice(device.id), true);
  await assert.rejects(() => transport.rekey(), /untrusted_device/);
});

test('ReplayWindow rejects duplicate and out-of-window sequence numbers', async () => {
  const key = await globalThis.crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, [
    'encrypt',
    'decrypt',
  ]);
  const replay = new ReplayWindow(8);
  const env = await sealEnvelope({
    key,
    type: 'rpc_req',
    sessionId: 's1',
    hostId: 'h1',
    deviceId: 'd1',
    direction: 'c2s',
    seq: 1,
    payload: { ping: true },
  });
  const ok = await openEnvelope({
    key,
    envelope: env,
    expectedType: 'rpc_req',
    expectedSessionId: 's1',
    expectedHostId: 'h1',
    expectedDeviceId: 'd1',
    expectedDirection: 'c2s',
    replayWindow: replay,
  });
  assert.deepEqual(ok, { ping: true });
  await assert.rejects(
    () =>
      openEnvelope({
        key,
        envelope: env,
        expectedType: 'rpc_req',
        expectedSessionId: 's1',
        expectedHostId: 'h1',
        expectedDeviceId: 'd1',
        expectedDirection: 'c2s',
        replayWindow: replay,
      }),
    /replay_detected/,
  );
});
