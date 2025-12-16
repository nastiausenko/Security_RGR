const { EventEmitter } = require("events");
const { wait, randHex, b64 } = require("./crypto_utils");

class Network extends EventEmitter {
  constructor({
    maxPacketBytes = 220,
    perHopDelayMs = 40,
    trace = true,        
    showPackets = true,  
    showChunkText = false, 
  } = {}) {
    super();
    this.maxPacketBytes = maxPacketBytes;
    this.perHopDelayMs = perHopDelayMs;
    this.trace = trace;
    this.showPackets = showPackets;
    this.showChunkText = showChunkText;

    this.adj = new Map();
    this.nodes = new Map();
  }

  addNode(node) {
    this.nodes.set(node.id, node);
    this.adj.set(node.id, new Set());
    node.network = this;
  }

  connect(a, b) {
    this.adj.get(a).add(b);
    this.adj.get(b).add(a);
  }

  neighbors(id) {
    return [...(this.adj.get(id) || [])];
  }

  findRoute(from, to) {
    if (from === to) return [from];
    const q = [from];
    const prev = new Map([[from, null]]);

    while (q.length) {
      const cur = q.shift();
      for (const nb of this.neighbors(cur)) {
        if (!prev.has(nb)) {
          prev.set(nb, cur);
          if (nb === to) {
            const path = [];
            let x = to;
            while (x !== null) {
              path.push(x);
              x = prev.get(x);
            }
            return path.reverse();
          }
          q.push(nb);
        }
      }
    }
    return null;
  }

  _maxPayloadUnicast() {
    return Math.max(32, this.maxPacketBytes - 120);
  }

  _maxPayloadBcast() {
    return Math.max(32, this.maxPacketBytes - 140);
  }

  _traceHeaderUnicast({ from, to, route, msgId, total, bytesLen }) {
    if (!this.trace) return;
    console.log(
      `[NET] route ${from} -> ${to} via ${route.join(" -> ")} | msgId=${msgId} | frags=${total} | bytes=${bytesLen} | maxPacket=${this.maxPacketBytes}`
    );
  }

  _traceHeaderBcast({ from, msgId, total, bytesLen, ttl }) {
    if (!this.trace) return;
    console.log(
      `[NET] broadcast origin=${from} | msgId=${msgId} | frags=${total} | bytes=${bytesLen} | ttl=${ttl} | maxPacket=${this.maxPacketBytes}`
    );
  }

  _tracePacketLine(i, total, chunk) {
    if (!this.trace || !this.showPackets) return;
    const size = chunk.length;
    if (this.showChunkText) {
      console.log(`  [packet ${i + 1}/${total}] (${size} bytes) ${chunk.toString("utf8")}`);
    } else {
      console.log(`  [packet ${i + 1}/${total}] (${size} bytes)`);
    }
  }

  async sendRouted(from, to, obj) {
    const route = this.findRoute(from, to);
    if (!route) throw new Error(`No route from ${from} to ${to}`);

    const msgId = randHex(8);
    const bytes = Buffer.from(JSON.stringify(obj), "utf8");
    const maxPayload = this._maxPayloadUnicast();
    const total = Math.ceil(bytes.length / maxPayload);

    this._traceHeaderUnicast({ from, to, route, msgId, total, bytesLen: bytes.length });

    for (let i = 0; i < total; i++) {
      const chunk = bytes.slice(i * maxPayload, (i + 1) * maxPayload);
      this._tracePacketLine(i, total, chunk);

      const packet = {
        type: "FRAG",
        msgId,
        idx: i,
        total,
        from,
        to,
        route,
        chunkB64: b64(chunk),
      };
      await this._deliverAlongRoute(packet);
    }
  }

  async _deliverAlongRoute(packet) {
    const route = packet.route;
    for (let hop = 0; hop < route.length - 1; hop++) {
      const a = route[hop];
      const b = route[hop + 1];
      if (!this.adj.get(a)?.has(b)) throw new Error(`Invalid hop ${a} -> ${b}`);
      await wait(this.perHopDelayMs);
      const nodeB = this.nodes.get(b);
      nodeB._onPacket(packet, a);
    }
  }

  async broadcast(from, obj, { ttl = 8 } = {}) {
    const msgId = randHex(8);
    const bytes = Buffer.from(JSON.stringify(obj), "utf8");
    const maxPayload = this._maxPayloadBcast();
    const total = Math.ceil(bytes.length / maxPayload);

    this._traceHeaderBcast({ from, msgId, total, bytesLen: bytes.length, ttl });

    for (let i = 0; i < total; i++) {
      const chunk = bytes.slice(i * maxPayload, (i + 1) * maxPayload);
      this._tracePacketLine(i, total, chunk);

      const packet = {
        type: "BCAST_FRAG",
        msgId,
        idx: i,
        total,
        origin: from,
        ttl,
        chunkB64: b64(chunk),
      };
      this.nodes.get(from)._onPacket(packet, null);
    }
  }
}

module.exports = { Network };