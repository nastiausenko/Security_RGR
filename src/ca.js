const { crypto } = require("./crypto_utils");
const { verifyCert } = require("./cert");

class RootCA {
  constructor() {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    this.publicKeyPem = publicKey.export({ type: "pkcs1", format: "pem" });
    this.privateKeyPem = privateKey.export({ type: "pkcs1", format: "pem" });
    this.issuerName = "ROOT-CA";
  }

  sign(payloadBytes) {
    const sign = crypto.createSign("RSA-SHA256");
    sign.update(payloadBytes);
    sign.end();
    return sign.sign(this.privateKeyPem);
  }

  verifyServerCert(cert) {
    const ok = verifyCert(cert, this.publicKeyPem);
    const now = Date.now();
    const validTime = cert.payload.notBefore <= now && now <= cert.payload.notAfter;
    return ok && validTime && cert.payload.issuer === this.issuerName;
  }
}

module.exports = { RootCA };