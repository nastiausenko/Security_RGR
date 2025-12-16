const { crypto, randHex, b64, unb64 } = require("./crypto_utils");

function makeCert({ subject, publicKeyPem, issuer, caSignFn }) {
  const payload = {
    subject,
    issuer,
    publicKeyPem,
    serial: randHex(8),
    notBefore: Date.now(),
    notAfter: Date.now() + 1000 * 60 * 60 * 24 * 365,
  };
  const payloadBytes = Buffer.from(JSON.stringify(payload));
  const signature = caSignFn(payloadBytes);
  return { payload, signature: b64(signature) };
}

function verifyCert(cert, issuerPublicKeyPem) {
  const payloadBytes = Buffer.from(JSON.stringify(cert.payload));
  const sig = unb64(cert.signature);
  const verify = crypto.createVerify("RSA-SHA256");
  verify.update(payloadBytes);
  verify.end();
  return verify.verify(issuerPublicKeyPem, sig);
}

module.exports = { makeCert, verifyCert };