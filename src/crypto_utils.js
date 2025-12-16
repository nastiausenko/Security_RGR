const crypto = require("crypto");

const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const randHex = (nBytes) => crypto.randomBytes(nBytes).toString("hex");
const sha256 = (buf) => crypto.createHash("sha256").update(buf).digest();
const b64 = (buf) => Buffer.from(buf).toString("base64");
const unb64 = (s) => Buffer.from(s, "base64");

function hkdfLike(secret, salt, info, len = 32) {
  const prk = crypto.createHmac("sha256", salt).update(secret).digest();
  let t = Buffer.alloc(0);
  let okm = Buffer.alloc(0);
  let i = 0;
  while (okm.length < len) {
    i++;
    t = crypto.createHmac("sha256", prk).update(Buffer.concat([t, info, Buffer.from([i])])).digest();
    okm = Buffer.concat([okm, t]);
  }
  return okm.slice(0, len);
}

function aesGcmEncrypt(key, plaintextBuf, aadBuf = Buffer.alloc(0)) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(aadBuf);
  const ct = Buffer.concat([cipher.update(plaintextBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { iv, ct, tag };
}

function aesGcmDecrypt(key, iv, ct, tag, aadBuf = Buffer.alloc(0)) {
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAAD(aadBuf);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}

module.exports = {
  crypto,
  wait,
  randHex,
  sha256,
  b64,
  unb64,
  hkdfLike,
  aesGcmEncrypt,
  aesGcmDecrypt,
};