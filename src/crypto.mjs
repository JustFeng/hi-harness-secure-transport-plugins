const subtle = globalThis.crypto.subtle;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function toBase64Url(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (typeof Buffer !== 'undefined') return Buffer.from(u8).toString('base64url');
  let binary = '';
  for (let i = 0; i < u8.length; i++) binary += String.fromCharCode(u8[i]);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function fromBase64Url(str) {
  if (typeof str !== 'string') throw new Error('Expected base64url string');
  if (typeof Buffer !== 'undefined') return new Uint8Array(Buffer.from(str, 'base64url'));
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

export function randomBytes(length) {
  const bytes = new Uint8Array(length);
  globalThis.crypto.getRandomValues(bytes);
  return bytes;
}

export async function sha256Hex(bytes) {
  const digest = await subtle.digest('SHA-256', bytes);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export async function computeIdentityId(signPublicBase64Url) {
  return (await sha256Hex(fromBase64Url(signPublicBase64Url))).slice(0, 24);
}

/** Generate a persistent Ed25519 (signing) + X25519 (key agreement) identity. */
export async function generateIdentity() {
  const signPair = await subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const dhPair = await subtle.generateKey('X25519', true, ['deriveBits']);
  const signPublic = toBase64Url(await subtle.exportKey('raw', signPair.publicKey));
  const dhPublic = toBase64Url(await subtle.exportKey('raw', dhPair.publicKey));
  const signPrivateJwk = await subtle.exportKey('jwk', signPair.privateKey);
  const dhPrivateJwk = await subtle.exportKey('jwk', dhPair.privateKey);
  const id = await computeIdentityId(signPublic);
  return {
    v: 1,
    id,
    signPublic,
    dhPublic,
    signPrivateJwk,
    dhPrivateJwk,
  };
}

export function publicIdentity(identity) {
  return {
    id: identity.id,
    signPublic: identity.signPublic,
    dhPublic: identity.dhPublic,
  };
}

async function importSignPrivate(jwk) {
  return subtle.importKey('jwk', jwk, 'Ed25519', false, ['sign']);
}

async function importSignPublic(rawBase64Url) {
  return subtle.importKey('raw', fromBase64Url(rawBase64Url), 'Ed25519', false, ['verify']);
}

async function importDhPrivate(jwk) {
  return subtle.importKey('jwk', jwk, 'X25519', false, ['deriveBits']);
}

async function importDhPublic(rawBase64Url) {
  return subtle.importKey('raw', fromBase64Url(rawBase64Url), 'X25519', false, []);
}

async function deriveAesKeyFromShared(sharedBits, saltBytes, infoString) {
  const hkdfBase = await subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: saltBytes,
      info: encoder.encode(infoString),
    },
    hkdfBase,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

export async function deriveSessionKeys({
  myEphPrivateKey,
  peerEphPublicBase64Url,
  nonceC,
  nonceS,
  hostId,
  deviceId,
  sessionId,
}) {
  const peerKey = await importDhPublic(peerEphPublicBase64Url);
  const shared = await subtle.deriveBits(
    { name: 'X25519', public: peerKey },
    myEphPrivateKey,
    256,
  );
  const salt = encoder.encode(`${nonceC}|${nonceS}`);
  const prefix = `hh-e2ee-v1|${hostId}|${deviceId}|${sessionId}`;
  const [c2sKey, s2cKey] = await Promise.all([
    deriveAesKeyFromShared(shared, salt, `${prefix}|c2s`),
    deriveAesKeyFromShared(shared, salt, `${prefix}|s2c`),
  ]);
  return { c2sKey, s2cKey };
}

/** Seal a pairing request so even an untrusted Hub cannot read pairCode or device info. */
export async function sealPairingRequest({
  hostId,
  hostDhPublic,
  pairCode,
  deviceIdentity,
  deviceName = 'Mobile Device',
}) {
  const eph = await subtle.generateKey('X25519', true, ['deriveBits']);
  const ephPub = toBase64Url(await subtle.exportKey('raw', eph.publicKey));
  const signKey = await importSignPrivate(deviceIdentity.signPrivateJwk);
  const canonical = `pair-v1|${hostId}|${pairCode}|${deviceIdentity.id}|${deviceIdentity.signPublic}|${deviceIdentity.dhPublic}|${deviceName}`;
  const sig = toBase64Url(await subtle.sign('Ed25519', signKey, encoder.encode(canonical)));

  const hostDhKey = await importDhPublic(hostDhPublic);
  const shared = await subtle.deriveBits({ name: 'X25519', public: hostDhKey }, eph.privateKey, 256);
  const key = await deriveAesKeyFromShared(
    shared,
    encoder.encode('hh-pair-req-v1'),
    `${hostId}|${ephPub}`,
  );
  const iv = randomBytes(12);
  const aad = encoder.encode(`hh-pair-req|${hostId}|${ephPub}`);
  const payload = encoder.encode(
    JSON.stringify({
      pairCode,
      deviceId: deviceIdentity.id,
      deviceSignPublic: deviceIdentity.signPublic,
      deviceDhPublic: deviceIdentity.dhPublic,
      deviceName,
      sig,
    }),
  );
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, payload);
  return {
    envelope: {
      v: 1,
      type: 'pair_req',
      hostId,
      ephPub,
      iv: toBase64Url(iv),
      ciphertext: toBase64Url(ct),
    },
    ephPrivateKey: eph.privateKey,
  };
}

export async function openPairingRequest({ hostIdentity, envelope }) {
  if (envelope?.v !== 1 || envelope?.type !== 'pair_req' || envelope.hostId !== hostIdentity.id) {
    throw new Error('invalid_pairing_envelope');
  }
  const hostDhPriv = await importDhPrivate(hostIdentity.dhPrivateJwk);
  const clientEphPub = await importDhPublic(envelope.ephPub);
  const shared = await subtle.deriveBits(
    { name: 'X25519', public: clientEphPub },
    hostDhPriv,
    256,
  );
  const key = await deriveAesKeyFromShared(
    shared,
    encoder.encode('hh-pair-req-v1'),
    `${hostIdentity.id}|${envelope.ephPub}`,
  );
  const aad = encoder.encode(`hh-pair-req|${hostIdentity.id}|${envelope.ephPub}`);
  const plain = await subtle.decrypt(
    { name: 'AES-GCM', iv: fromBase64Url(envelope.iv), additionalData: aad },
    key,
    fromBase64Url(envelope.ciphertext),
  );
  const data = JSON.parse(decoder.decode(plain));
  const expectedId = await computeIdentityId(data.deviceSignPublic);
  if (expectedId !== data.deviceId) throw new Error('device_id_mismatch');
  const devSignKey = await importSignPublic(data.deviceSignPublic);
  const canonical = `pair-v1|${hostIdentity.id}|${data.pairCode}|${data.deviceId}|${data.deviceSignPublic}|${data.deviceDhPublic}|${data.deviceName}`;
  const valid = await subtle.verify(
    'Ed25519',
    devSignKey,
    fromBase64Url(data.sig),
    encoder.encode(canonical),
  );
  if (!valid) throw new Error('invalid_device_signature');
  return { ...data, clientEphPub: envelope.ephPub };
}

export async function sealPairingAck({ hostIdentity, clientEphPub, deviceId, ok, error }) {
  const hostDhPriv = await importDhPrivate(hostIdentity.dhPrivateJwk);
  const peerKey = await importDhPublic(clientEphPub);
  const shared = await subtle.deriveBits({ name: 'X25519', public: peerKey }, hostDhPriv, 256);
  const key = await deriveAesKeyFromShared(
    shared,
    encoder.encode('hh-pair-ack-v1'),
    `${hostIdentity.id}|${clientEphPub}`,
  );
  const hostSignKey = await importSignPrivate(hostIdentity.signPrivateJwk);
  const canonical = `pair-ack-v1|${hostIdentity.id}|${deviceId}|${ok ? '1' : '0'}|${error ?? ''}`;
  const sig = toBase64Url(await subtle.sign('Ed25519', hostSignKey, encoder.encode(canonical)));
  const iv = randomBytes(12);
  const aad = encoder.encode(`hh-pair-ack|${hostIdentity.id}|${clientEphPub}`);
  const ct = await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    key,
    encoder.encode(JSON.stringify({ hostId: hostIdentity.id, deviceId, ok: Boolean(ok), error: error ?? null, sig })),
  );
  return {
    v: 1,
    type: 'pair_ack',
    hostId: hostIdentity.id,
    iv: toBase64Url(iv),
    ciphertext: toBase64Url(ct),
  };
}

export async function openPairingAck({
  hostId,
  hostSignPublic,
  hostDhPublic,
  ephPrivateKey,
  ephPub,
  envelope,
}) {
  if (envelope?.v !== 1 || envelope?.type !== 'pair_ack' || envelope.hostId !== hostId) {
    throw new Error('invalid_pairing_ack');
  }
  const hostDhKey = await importDhPublic(hostDhPublic);
  const shared = await subtle.deriveBits({ name: 'X25519', public: hostDhKey }, ephPrivateKey, 256);
  const key = await deriveAesKeyFromShared(
    shared,
    encoder.encode('hh-pair-ack-v1'),
    `${hostId}|${ephPub}`,
  );
  const aad = encoder.encode(`hh-pair-ack|${hostId}|${ephPub}`);
  const plain = await subtle.decrypt(
    { name: 'AES-GCM', iv: fromBase64Url(envelope.iv), additionalData: aad },
    key,
    fromBase64Url(envelope.ciphertext),
  );
  const data = JSON.parse(decoder.decode(plain));
  const hostSignKey = await importSignPublic(hostSignPublic);
  const canonical = `pair-ack-v1|${hostId}|${data.deviceId}|${data.ok ? '1' : '0'}|${data.error ?? ''}`;
  const valid = await subtle.verify(
    'Ed25519',
    hostSignKey,
    fromBase64Url(data.sig),
    encoder.encode(canonical),
  );
  if (!valid) throw new Error('invalid_host_signature');
  return data;
}

/** Step 1 of PFS E2EE handshake: client creates signed ClientHello. */
export async function createClientHello({ deviceIdentity, hostId }) {
  const eph = await subtle.generateKey('X25519', true, ['deriveBits']);
  const ephPubC = toBase64Url(await subtle.exportKey('raw', eph.publicKey));
  const nonceC = toBase64Url(randomBytes(16));
  const ts = Date.now();
  const signKey = await importSignPrivate(deviceIdentity.signPrivateJwk);
  const canonical = `hello-c-v1|${hostId}|${deviceIdentity.id}|${ephPubC}|${nonceC}|${ts}`;
  const sigC = toBase64Url(await subtle.sign('Ed25519', signKey, encoder.encode(canonical)));
  return {
    message: {
      v: 1,
      type: 'client_hello',
      hostId,
      deviceId: deviceIdentity.id,
      ephPubC,
      nonceC,
      ts,
      sigC,
    },
    state: {
      ephPrivateKey: eph.privateKey,
      ephPubC,
      nonceC,
    },
  };
}

/** Step 2 of PFS E2EE handshake: host verifies trusted device and returns signed ServerHello + keys. */
export async function acceptClientHello({
  hostIdentity,
  trustedDevice,
  clientHello,
  maxClockSkewMs = 5 * 60_000,
}) {
  if (
    clientHello?.v !== 1 ||
    clientHello?.type !== 'client_hello' ||
    clientHello.hostId !== hostIdentity.id ||
    clientHello.deviceId !== trustedDevice.deviceId
  ) {
    throw new Error('invalid_client_hello');
  }
  if (typeof clientHello.ts !== 'number' || Math.abs(Date.now() - clientHello.ts) > maxClockSkewMs) {
    throw new Error('handshake_clock_skew');
  }
  const devSignKey = await importSignPublic(trustedDevice.signPublic);
  const canonicalC = `hello-c-v1|${hostIdentity.id}|${trustedDevice.deviceId}|${clientHello.ephPubC}|${clientHello.nonceC}|${clientHello.ts}`;
  const validC = await subtle.verify(
    'Ed25519',
    devSignKey,
    fromBase64Url(clientHello.sigC),
    encoder.encode(canonicalC),
  );
  if (!validC) throw new Error('invalid_client_signature');

  const ephS = await subtle.generateKey('X25519', true, ['deriveBits']);
  const ephPubS = toBase64Url(await subtle.exportKey('raw', ephS.publicKey));
  const nonceS = toBase64Url(randomBytes(16));
  const sessionId = toBase64Url(randomBytes(16));
  const hostSignKey = await importSignPrivate(hostIdentity.signPrivateJwk);
  const canonicalS = `hello-s-v1|${hostIdentity.id}|${trustedDevice.deviceId}|${sessionId}|${clientHello.ephPubC}|${ephPubS}|${clientHello.nonceC}|${nonceS}`;
  const sigS = toBase64Url(await subtle.sign('Ed25519', hostSignKey, encoder.encode(canonicalS)));

  const keys = await deriveSessionKeys({
    myEphPrivateKey: ephS.privateKey,
    peerEphPublicBase64Url: clientHello.ephPubC,
    nonceC: clientHello.nonceC,
    nonceS,
    hostId: hostIdentity.id,
    deviceId: trustedDevice.deviceId,
    sessionId,
  });

  return {
    sessionId,
    keys,
    serverHello: {
      v: 1,
      type: 'server_hello',
      hostId: hostIdentity.id,
      deviceId: trustedDevice.deviceId,
      sessionId,
      ephPubS,
      nonceS,
      sigS,
    },
  };
}

/** Step 3 of PFS E2EE handshake: client verifies pinned host signature and derives matching session keys. */
export async function finishClientHandshake({
  hostId,
  hostSignPublic,
  deviceIdentity,
  clientState,
  serverHello,
}) {
  if (
    serverHello?.v !== 1 ||
    serverHello?.type !== 'server_hello' ||
    serverHello.hostId !== hostId ||
    serverHello.deviceId !== deviceIdentity.id ||
    typeof serverHello.sessionId !== 'string'
  ) {
    throw new Error('invalid_server_hello');
  }
  const hostSignKey = await importSignPublic(hostSignPublic);
  const canonicalS = `hello-s-v1|${hostId}|${deviceIdentity.id}|${serverHello.sessionId}|${clientState.ephPubC}|${serverHello.ephPubS}|${clientState.nonceC}|${serverHello.nonceS}`;
  const validS = await subtle.verify(
    'Ed25519',
    hostSignKey,
    fromBase64Url(serverHello.sigS),
    encoder.encode(canonicalS),
  );
  if (!validS) throw new Error('invalid_host_signature');

  const keys = await deriveSessionKeys({
    myEphPrivateKey: clientState.ephPrivateKey,
    peerEphPublicBase64Url: serverHello.ephPubS,
    nonceC: clientState.nonceC,
    nonceS: serverHello.nonceS,
    hostId,
    deviceId: deviceIdentity.id,
    sessionId: serverHello.sessionId,
  });
  return { sessionId: serverHello.sessionId, keys };
}

function makeNonce(direction, seq) {
  if (!Number.isSafeInteger(seq) || seq <= 0) throw new Error('invalid_sequence');
  const iv = new Uint8Array(12);
  iv[0] = direction === 'c2s' ? 1 : 2;
  const view = new DataView(iv.buffer);
  view.setBigUint64(4, BigInt(seq), false);
  return iv;
}

function makeAad({ v, type, sessionId, hostId, deviceId, direction, seq }) {
  return encoder.encode(`hh-e2ee-v${v}|${type}|${sessionId}|${hostId}|${deviceId}|${direction}|${seq}`);
}

/** Sliding-window anti-replay tracker (supports strict monotonic or bounded out-of-order RPC). */
export class ReplayWindow {
  constructor(windowSize = 64) {
    this.windowSize = windowSize;
    this.maxSeq = 0;
    this.seen = new Set();
  }

  accept(seq) {
    if (!Number.isSafeInteger(seq) || seq <= 0) return false;
    if (this.windowSize <= 1) {
      if (seq <= this.maxSeq) return false;
      this.maxSeq = seq;
      return true;
    }
    if (seq > this.maxSeq) {
      const floor = seq - this.windowSize;
      for (const old of this.seen) {
        if (old <= floor) this.seen.delete(old);
      }
      this.maxSeq = seq;
      this.seen.add(seq);
      return true;
    }
    if (seq <= this.maxSeq - this.windowSize || this.seen.has(seq)) return false;
    this.seen.add(seq);
    return true;
  }
}

export async function sealEnvelope({
  key,
  type,
  sessionId,
  hostId,
  deviceId,
  direction,
  seq,
  payload,
}) {
  const header = { v: 1, type, sessionId, hostId, deviceId, direction, seq };
  const iv = makeNonce(direction, seq);
  const aad = makeAad(header);
  const ct = await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    key,
    encoder.encode(JSON.stringify(payload)),
  );
  return { ...header, ciphertext: toBase64Url(ct) };
}

export async function openEnvelope({
  key,
  envelope,
  expectedType,
  expectedSessionId,
  expectedHostId,
  expectedDeviceId,
  expectedDirection,
  replayWindow,
}) {
  if (
    envelope?.v !== 1 ||
    (expectedType && envelope.type !== expectedType) ||
    envelope.sessionId !== expectedSessionId ||
    envelope.hostId !== expectedHostId ||
    envelope.deviceId !== expectedDeviceId ||
    envelope.direction !== expectedDirection
  ) {
    throw new Error('envelope_header_mismatch');
  }
  if (replayWindow && !replayWindow.accept(envelope.seq)) {
    throw new Error('replay_detected');
  }
  const iv = makeNonce(envelope.direction, envelope.seq);
  const aad = makeAad(envelope);
  const plain = await subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    key,
    fromBase64Url(envelope.ciphertext),
  );
  return JSON.parse(decoder.decode(plain));
}
