const {
  crypto,
  randHex,
  sha256,
  b64,
  unb64,
  hkdfLike,
  aesGcmEncrypt,
  aesGcmDecrypt,
  wait,
} = require("./crypto_utils");
const { makeCert } = require("./cert");

class Node {
  constructor(id, rootCA, { trace = true, showSecrets = false } = {}) {
    this.id = id;
    this.rootCA = rootCA;
    this.trace = trace;
    this.showSecrets = showSecrets; 

    const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    this.publicKeyPem = publicKey.export({ type: "pkcs1", format: "pem" });
    this.privateKeyPem = privateKey.export({ type: "pkcs1", format: "pem" });

    this.cert = makeCert({
      subject: `NODE-${id}`,
      issuer: rootCA.issuerName,
      publicKeyPem: this.publicKeyPem,
      caSignFn: (bytes) => rootCA.sign(bytes),
    });

    this.network = null;

    this._inboxFrags = new Map();

    this._bcastForwardedFrags = new Set();
    this._bcastDelivered = new Set();
    this._bcastForwardLogged = new Set();

    this.sessions = new Map();
    this.handshakeWaiters = new Map();

    this.handlers = {
      CLIENT_HELLO: this._onClientHello.bind(this),
      SERVER_HELLO: this._onServerHello.bind(this),
      CLIENT_KEY_EXCHANGE: this._onClientKeyExchange.bind(this),
      READY: this._onReady.bind(this),
      APP_DATA: this._onAppData.bind(this),
    };
  }

  _log(...args) {
    if (!this.trace) return;
    console.log(`[${this.id}]`, ...args);
  }

  _preview(obj, max = 120) {
    const s = typeof obj === "string" ? obj : JSON.stringify(obj);
    return s.length > max ? s.slice(0, max) + "..." : s;
  }

  _shortHash(buf) {
    return crypto.createHash("sha256").update(buf).digest("hex").slice(0, 12);
  }

  _getSession(peerId, role = "client") {
    let st = this.sessions.get(peerId);
    if (!st) {
      st = { role, peer: peerId, established: false };
      this.sessions.set(peerId, st);
    }
    return st;
  }

  _deriveKey(premaster, clientRandom, serverRandom) {
    const salt = sha256(Buffer.from(clientRandom + serverRandom));
    return hkdfLike(premaster, salt, Buffer.from("SESSION_KEY"), 32);
  }

  _send(to, obj) {
    return this.network.sendRouted(this.id, to, obj);
  }

  _encryptPacket(kind, to, key, aadStr, plaintextObj) {
    const aad = Buffer.from(aadStr);
    const pt = Buffer.from(JSON.stringify(plaintextObj));
    const enc = aesGcmEncrypt(key, pt, aad);
    return {
      kind,
      from: this.id,
      to,
      iv: b64(enc.iv),
      ct: b64(enc.ct),
      tag: b64(enc.tag),
    };
  }

  _decryptPacket(key, aadStr, { iv, ct, tag }) {
    const aad = Buffer.from(aadStr);
    const pt = aesGcmDecrypt(key, unb64(iv), unb64(ct), unb64(tag), aad);
    return JSON.parse(pt.toString("utf8"));
  }

  _collectFrags({ msgId, idx, total, chunkB64 }, meta = {}) {
    let entry = this._inboxFrags.get(msgId);
    if (!entry) entry = { total, got: new Map(), ...meta };

    if (!entry.got.has(idx)) entry.got.set(idx, unb64(chunkB64));
    this._inboxFrags.set(msgId, entry);

    if (entry.got.size !== total) return null;

    const chunks = [];
    for (let i = 0; i < total; i++) chunks.push(entry.got.get(i));
    this._inboxFrags.delete(msgId);
    return Buffer.concat(chunks);
  }

  _onPacket(packet, fromNeighbor) {
    if (packet.type === "FRAG") return this._onFrag(packet);
    if (packet.type === "BCAST_FRAG") return this._onBcastFrag(packet, fromNeighbor);
  }

  _onFrag(packet) {
    if (packet.to !== this.id) return;

    const bytes = this._collectFrags(packet, { from: packet.from });
    if (!bytes) return;

    const obj = JSON.parse(bytes.toString("utf8"));
    this._handleMessage(obj);
  }

  _onBcastFrag(packet, fromNeighbor) {
    const { msgId, idx, ttl, origin } = packet;

    const fragKey = `${msgId}:${idx}`;
    if (ttl > 0 && !this._bcastForwardedFrags.has(fragKey)) {
      this._bcastForwardedFrags.add(fragKey);

      const targets = this.network.neighbors(this.id).filter((nb) => nb !== fromNeighbor);

      if (!this._bcastForwardLogged.has(msgId)) {
        this._bcastForwardLogged.add(msgId);
        const src = fromNeighbor ?? "ORIGIN";
        this._log(`broadcast forward: from=${src} to=${this.id} ttl=${ttl} next=[${targets.join(", ")}]`);
      }

      const nextTtl = ttl - 1;
      for (const nb of targets) {
        const forwardPkt = { ...packet, ttl: nextTtl };
        wait(this.network.perHopDelayMs).then(() => {
          this.network.nodes.get(nb)._onPacket(forwardPkt, this.id);
        });
      }
    }

    if (this._bcastDelivered.has(msgId)) return;

    const bytes = this._collectFrags(packet, { origin, bcast: true });
    if (!bytes) return;

    this._bcastDelivered.add(msgId);
    const obj = JSON.parse(bytes.toString("utf8"));
    this._handleBroadcast(obj, origin);
  }

  _handleBroadcast(obj, origin) {
    this._log(`broadcast deliver: origin=${origin} kind=${obj.kind} data=${this._preview(obj, 160)}`);
  }

  async _handleMessage(obj) {
    const handler = this.handlers[obj?.kind];
    if (!handler) return this._log("unknown message kind:", obj?.kind);
    return handler(obj);
  }

  async tlsHandshake(peerId, timeoutMs = 5000) {
    this._log(`handshake start: peer=${peerId}`);

    const st = this._getSession(peerId, "client");
    st.clientRandom = randHex(16);
    st.established = false;

    this._log(`client_random generated: len=${st.clientRandom.length} hex=${st.clientRandom}`);

    if (!this.handshakeWaiters.has(peerId)) {
      let resolve, reject;
      const promise = new Promise((res, rej) => (resolve = res, reject = rej));
      const timer = setTimeout(() => {
        this.handshakeWaiters.delete(peerId);
        reject(new Error(`Handshake timeout ${this.id} -> ${peerId}`));
      }, timeoutMs);
      this.handshakeWaiters.set(peerId, { resolve, reject, timer, promise });
    }

    this._log(`send CLIENT_HELLO: to=${peerId} clientRandom(len=${st.clientRandom.length})`);
    await this._send(peerId, {
      kind: "CLIENT_HELLO",
      from: this.id,
      to: peerId,
      clientRandom: st.clientRandom,
    });

    return this.handshakeWaiters.get(peerId).promise;
  }

  async sendSecure(peerId, plaintextObj) {
    const st = this.sessions.get(peerId);
    if (!st?.established) throw new Error(`No TLS session with ${peerId}`);

    this._log(`app_send plaintext: to=${peerId} data=${this._preview(plaintextObj, 160)}`);

    const pkt = this._encryptPacket(
      "APP_DATA",
      peerId,
      st.key,
      `TLS-AAD:${this.id}->${peerId}`,
      plaintextObj
    );

    this._log(`app_send encrypted: to=${peerId} ivLen=${unb64(pkt.iv).length} ctLen=${unb64(pkt.ct).length} tagLen=${unb64(pkt.tag).length}`);

    await this._send(peerId, pkt);
  }

  async sendSecureFile(peerId, filename, text) {
    return this.sendSecure(peerId, {
      type: "FILE",
      filename,
      size: text.length,
      content: text,
    });
  }

  async _onClientHello({ from, clientRandom }) {
    const st = this._getSession(from, "server");
    st.clientRandom = clientRandom;
    st.serverRandom = randHex(16);
    st.established = false;

    this._log(`recv CLIENT_HELLO: from=${from} clientRandom(len=${clientRandom.length})`);
    this._log(`server_random generated: len=${st.serverRandom.length} hex=${st.serverRandom}`);

    const certSize = Buffer.from(JSON.stringify(this.cert), "utf8").length;
    this._log(`send SERVER_HELLO: to=${from} serverRandom(len=${st.serverRandom.length}) certBytes=${certSize}`);

    await this._send(from, {
      kind: "SERVER_HELLO",
      from: this.id,
      to: from,
      serverRandom: st.serverRandom,
      cert: this.cert,
    });
  }

  async _onServerHello({ from, serverRandom, cert }) {
    this._log(`recv SERVER_HELLO: from=${from} serverRandom(len=${serverRandom.length}) cert=present`);

    this._log("verify certificate using RootCA");
    if (!this.rootCA.verifyServerCert(cert)) {
      this._log("certificate verification failed; abort");
      return;
    }
    this._log("certificate verification OK");

    const st = this._getSession(from, "client");
    if (!st.clientRandom) st.clientRandom = randHex(16);
    st.serverRandom = serverRandom;

    const premaster = crypto.randomBytes(32);
    this._log(`premaster generated: len=${premaster.length} sha256_prefix=${this._shortHash(premaster)}`);

    const encryptedPremaster = crypto.publicEncrypt(
      { key: cert.payload.publicKeyPem, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING },
      premaster
    );
    this._log(`premaster encrypted with RSA: cipherLen=${encryptedPremaster.length} b64Len=${b64(encryptedPremaster).length}`);

    st.key = this._deriveKey(premaster, st.clientRandom, st.serverRandom);
    this._log(`session_key derived (client side): keyLen=${st.key.length} sha256_prefix=${this._shortHash(st.key)}`);

    this._log(`send CLIENT_KEY_EXCHANGE: to=${from} encryptedPremaster(b64Len=${b64(encryptedPremaster).length})`);
    await this._send(from, {
      kind: "CLIENT_KEY_EXCHANGE",
      from: this.id,
      to: from,
      encryptedPremaster: b64(encryptedPremaster),
      clientRandom: st.clientRandom,
    });

    await this._sendReady(from);
  }

  async _onClientKeyExchange({ from, encryptedPremaster, clientRandom }) {
    const st = this._getSession(from, "server");
    st.clientRandom = clientRandom;

    this._log(`recv CLIENT_KEY_EXCHANGE: from=${from} encryptedPremaster(b64Len=${encryptedPremaster.length})`);

    const premaster = crypto.privateDecrypt(
      { key: this.privateKeyPem, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING },
      unb64(encryptedPremaster)
    );

    this._log(`premaster decrypted: len=${premaster.length} sha256_prefix=${this._shortHash(premaster)}`);

    st.key = this._deriveKey(premaster, st.clientRandom, st.serverRandom);
    this._log(`session_key derived (server side): keyLen=${st.key.length} sha256_prefix=${this._shortHash(st.key)}`);

    await this._sendReady(from);
  }

  async _sendReady(peerId) {
    const st = this.sessions.get(peerId);
    if (!st?.key) return;

    const plaintext = { msg: "ready", who: this.id };
    this._log(`send READY plaintext: to=${peerId} data=${JSON.stringify(plaintext)}`);

    const readyPkt = this._encryptPacket(
      "READY",
      peerId,
      st.key,
      `READY-AAD:${this.id}->${peerId}`,
      plaintext
    );

    this._log(`send READY encrypted: to=${peerId} ivLen=${unb64(readyPkt.iv).length} ctLen=${unb64(readyPkt.ct).length} tagLen=${unb64(readyPkt.tag).length}`);

    await this._send(peerId, readyPkt);
  }

  async _onReady({ from, iv, ct, tag }) {
    const st = this.sessions.get(from);
    if (!st?.key) return this._log(`recv READY: from=${from} but no key`);

    this._log(`recv READY encrypted: from=${from} ivLen=${unb64(iv).length} ctLen=${unb64(ct).length} tagLen=${unb64(tag).length}`);

    try {
      const obj = this._decryptPacket(st.key, `READY-AAD:${from}->${this.id}`, { iv, ct, tag });
      this._log(`recv READY decrypted: from=${from} data=${JSON.stringify(obj)}`);

      st.established = true;
      this._log(`handshake complete: session established with ${from}`);

      const w = this.handshakeWaiters.get(from);
      if (w) {
        clearTimeout(w.timer);
        this.handshakeWaiters.delete(from);
        w.resolve(st);
      }
    } catch (e) {
      this._log("READY decrypt failed:", e.message);
    }
  }

  async _onAppData({ from, iv, ct, tag }) {
    const st = this.sessions.get(from);
    if (!st?.established) return this._log(`recv APP_DATA: from=${from} but session not established`);

    this._log(`recv APP_DATA encrypted: from=${from} ivLen=${unb64(iv).length} ctLen=${unb64(ct).length} tagLen=${unb64(tag).length}`);

    try {
      const obj = this._decryptPacket(st.key, `TLS-AAD:${from}->${this.id}`, { iv, ct, tag });
      this._log(`recv APP_DATA decrypted: from=${from} data=${this._preview(obj, 220)}`);

      if (obj.type === "FILE") {
        this._log(`file received: name=${obj.filename} sizeChars=${obj.size}`);
      }
    } catch (e) {
      this._log("APP_DATA decrypt failed:", e.message);
    }
  }
}

module.exports = { Node };