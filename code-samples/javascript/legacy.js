// Planted findings for code scanners (see code-ground-truth.yaml).
const crypto = require('crypto');

// JS-RSA: RSA key generation
function rsaKeys() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
}

// JS-ECDH: ECDH key agreement
function ecdh() {
  const a = crypto.createECDH('prime256v1');
  a.generateKeys();
  return a;
}

module.exports = { rsaKeys, ecdh };
