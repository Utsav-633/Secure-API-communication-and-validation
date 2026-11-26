/**
 * Automated Cryptographic Provisioning Script
 * Generates:
 * 1. 2048-bit RSA Key Pair (keys/jwtRS256.key & keys/jwtRS256.key.pub)
 * 2. Self-Signed X.509 Server Certificate & Private Key (certs/server.crt & certs/server.key)
 */
const crypto = require('crypto');
const { execSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const keysDir = path.join(__dirname, '../keys');
const certsDir = path.join(__dirname, '../certs');

fs.mkdirSync(keysDir, { recursive: true });
fs.mkdirSync(certsDir, { recursive: true });

console.log('1. Generating 2048-bit RSA Keypair for RS256 JWT Signing & JWKS...');
const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
});

fs.writeFileSync(path.join(keysDir, 'jwtRS256.key'), privateKey, { mode: 0o600 });
fs.writeFileSync(path.join(keysDir, 'jwtRS256.key.pub'), publicKey, { mode: 0o644 });
console.log('   [OK] Saved keys/jwtRS256.key and keys/jwtRS256.key.pub');

console.log('2. Generating X.509 TLS Certificate (certs/server.crt & certs/server.key)...');
const keyFile = path.join(certsDir, 'server.key');
const certFile = path.join(certsDir, 'server.crt');

try {
  execSync(
    `openssl req -x509 -newkey rsa:2048 -nodes -keyout "${keyFile}" -out "${certFile}" -days 365 -subj "/C=IN/ST=Uttarakhand/L=Dehradun/O=SentinelGate/OU=CyberSecurity/CN=localhost"`,
    { stdio: 'ignore' }
  );
  console.log('   [OK] Saved certs/server.key and certs/server.crt via OpenSSL');
} catch (err) {
  console.error('   [WARN] OpenSSL CLI not found on PATH. Please install OpenSSL to generate TLS certificates.');
}
