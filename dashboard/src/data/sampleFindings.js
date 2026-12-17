/**
 * Sample cryptographic findings following the exact CryptoBOM-Guard common JSON schema:
 * {
 *   source: "ast" | "binary" | "tls",
 *   algorithm: string,
 *   key_size: number | null,
 *   location: string,
 *   service: string | null,
 *   confidence: "high" | "medium" | "low",
 *   tls_version?: string,   // optional TLS metadata
 *   cipher_suite?: string   // optional TLS metadata
 * }
 *
 * NOTE: These are curated sample findings for UI demonstration and schema validation.
 * They are not live scan results unless imported via Settings / Load JSON.
 */
export const SAMPLE_FINDINGS = [
  {
    source: 'ast',
    algorithm: 'DES',
    key_size: 56,
    location: 'testbed/payment/CryptoDemo.java:56',
    service: 'payment',
    confidence: 'high',
  },
  {
    source: 'ast',
    algorithm: 'RSA',
    key_size: 1024,
    location: 'testbed/payment/CryptoDemo.java:80',
    service: 'payment',
    confidence: 'high',
  },
  {
    source: 'ast',
    algorithm: 'MD5',
    key_size: null,
    location: 'testbed/auth/app.py:26',
    service: 'auth',
    confidence: 'high',
  },
  {
    source: 'ast',
    algorithm: 'SHA-1',
    key_size: null,
    location: 'testbed/auth/app.py:38',
    service: 'auth',
    confidence: 'high',
  },
  {
    source: 'binary',
    algorithm: 'MD5',
    key_size: null,
    location: 'testbed/binary/crypto_demo.c:44',
    service: 'binary-demo',
    confidence: 'high',
  },
  {
    source: 'binary',
    algorithm: 'AES',
    key_size: 128,
    location: 'testbed/binary/crypto_demo.c:81',
    service: 'binary-demo',
    confidence: 'high',
  },
  {
    source: 'tls',
    algorithm: 'TLSv1.3 TLS_AES_256_GCM_SHA384',
    key_size: 256,
    location: '127.0.0.1:4433',
    service: 'localhost',
    confidence: 'high',
    tls_version: 'TLSv1.3',
    cipher_suite: 'TLS_AES_256_GCM_SHA384',
  },
  {
    source: 'tls',
    algorithm: 'TLSv1.2 TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
    key_size: 128,
    location: '127.0.0.1:4433',
    service: 'localhost',
    confidence: 'high',
    tls_version: 'TLSv1.2',
    cipher_suite: 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
  },
  {
    source: 'tls',
    algorithm: 'OFFERED TLS_RSA_WITH_3DES_EDE_CBC_SHA',
    key_size: 168,
    location: '127.0.0.1:4433',
    service: null,
    confidence: 'medium',
    tls_version: 'TLSv1.2',
    cipher_suite: 'TLS_RSA_WITH_3DES_EDE_CBC_SHA',
  },
  {
    source: 'tls',
    algorithm: 'OFFERED TLSv1.2 TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384',
    key_size: 256,
    location: '10.0.4.18:8443',
    service: 'gateway-lab',
    confidence: 'low',
    tls_version: 'TLSv1.2',
    cipher_suite: 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384',
  },
];

export const RECENT_ACTIVITY = [
  {
    id: 'act-1',
    type: 'ast',
    title: 'Deprecated DES cipher flagged in payment service',
    detail: 'DES/ECB/PKCS5Padding (56-bit key) detected in testbed/payment/CryptoDemo.java:56',
    badge: 'Weak Cipher',
    severity: 'critical',
    timestamp: 'Sample Event · T-02m',
  },
  {
    id: 'act-2',
    type: 'ast',
    title: 'Weak 1024-bit RSA key generation detected',
    detail: 'KeyPairGenerator("RSA").initialize(1024) in testbed/payment/CryptoDemo.java:80',
    badge: 'Key < 2048b',
    severity: 'critical',
    timestamp: 'Sample Event · T-05m',
  },
  {
    id: 'act-3',
    type: 'ast',
    title: 'MD5 & SHA-1 password hashing detected in auth testbed',
    detail: 'hashlib.md5() and hashlib.sha1() calls found in testbed/auth/app.py',
    badge: 'Broken Hash',
    severity: 'warning',
    timestamp: 'Sample Event · T-09m',
  },
  {
    id: 'act-4',
    type: 'binary',
    title: 'OpenSSL ELF symbols identified in crypto_demo binary',
    detail: 'EVP_md5 and EVP_aes_128_cbc symbols mapped in testbed/binary/crypto_demo.c',
    badge: 'ELF Symbols',
    severity: 'info',
    timestamp: 'Sample Event · T-14m',
  },
  {
    id: 'act-5',
    type: 'tls',
    title: 'TLS 1.3 & TLS 1.2 loopback test traffic on port 4433',
    detail: 'Negotiated TLS_AES_256_GCM_SHA384 & TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256; 3DES client offer observed',
    badge: 'TLS Probe',
    severity: 'info',
    timestamp: 'Sample Event · T-18m',
  },
];

export const TESTBED_MODULES = [
  {
    id: 'payment',
    name: 'Java Payment Testbed',
    owner: 'Member 1 Target (AST)',
    path: 'testbed/payment/CryptoDemo.java',
    service: 'payment',
    algorithms: ['DES (56-bit)', 'RSA (1024-bit)'],
    summary:
      'Executes JCA symmetric DES/ECB/PKCS5Padding encryption and 1024-bit RSA key generation & PKCS#1 v1.5 encryption over sample payment tokens.',
    commands: [
      'cd testbed/payment',
      'javac -d . CryptoDemo.java',
      'java payment.CryptoDemo',
    ],
  },
  {
    id: 'auth',
    name: 'Python Authentication Testbed',
    owner: 'Member 1 Target (AST)',
    path: 'testbed/auth/app.py',
    service: 'auth',
    algorithms: ['MD5 (128-bit digest)', 'SHA-1 (160-bit digest)'],
    summary:
      'Demonstrates intentionally vulnerable unsalted password hashing using direct hashlib.md5() and hashlib.sha1() calls for Tree-sitter AST matching.',
    commands: ['cd testbed/auth', 'python3 app.py'],
  },
  {
    id: 'binary',
    name: 'C / OpenSSL ELF Binary',
    owner: 'Member 2 Target (Binary)',
    path: 'testbed/binary/crypto_demo.c',
    service: 'binary-demo',
    algorithms: ['OpenSSL EVP_md5', 'OpenSSL EVP_aes_128_cbc'],
    summary:
      'Compiles to a Linux ELF binary invoking real OpenSSL EVP_DigestInit_ex(EVP_md5()) and EVP_EncryptInit_ex(EVP_aes_128_cbc()) symbols.',
    commands: [
      'cd testbed/binary',
      'gcc -Wall -Wextra -O2 crypto_demo.c -o crypto_demo -lcrypto',
      './crypto_demo',
      'nm -D crypto_demo | grep -E "EVP_md5|EVP_aes"',
    ],
  },
  {
    id: 'tls',
    name: 'TLS 1.2 / 1.3 Test Server',
    owner: 'Member 3 Target (Go TLS Sniffer)',
    path: 'testbed/tls/start-tls-server.sh',
    service: 'localhost:4433',
    algorithms: ['TLSv1.2', 'TLSv1.3', 'RSA-2048 self-signed cert'],
    summary:
      'Generates a local self-signed cert if missing and launches openssl s_server on port 4433 for passive loopback capture by Member 3.',
    commands: [
      'cd testbed/tls',
      'chmod +x start-tls-server.sh',
      './start-tls-server.sh',
      '# In another terminal:',
      'echo | openssl s_client -connect localhost:4433 -tls1_3',
    ],
  },
];

/**
 * Determine whether a finding represents a weak, deprecated, or undersized algorithm.
 */
export function isWeakFinding(finding) {
  const alg = (finding.algorithm || '').toUpperCase();
  const cipher = (finding.cipher_suite || '').toUpperCase();
  const combined = `${alg} ${cipher}`;

  if (
    combined.includes('MD5') ||
    combined.includes('SHA-1') ||
    combined.includes('SHA1') ||
    combined.includes('RC4') ||
    combined.includes('3DES') ||
    combined.includes('NULL') ||
    combined.includes('EXPORT')
  ) {
    return true;
  }

  // Match standalone DES without falsely flagging 3DES (already handled) or AES
  if (/(^|[^A-Z0-9])DES([^A-Z0-9]|$)/.test(combined)) {
    return true;
  }

  if (alg.includes('RSA') && typeof finding.key_size === 'number' && finding.key_size < 2048) {
    return true;
  }

  return false;
}

/**
 * Extract TLS version & cipher suite cleanly, supporting both explicit optional fields
 * and Member 3's Go TLS Sniffer `algorithm` string format (`TLSv1.3 TLS_AES_256_GCM_SHA384`).
 */
export function extractTlsInfo(finding) {
  if (finding.source !== 'tls') {
    return { tlsVersion: null, cipherSuite: null };
  }

  let tlsVersion = finding.tls_version || null;
  let cipherSuite = finding.cipher_suite || null;
  const alg = finding.algorithm || '';

  if (!tlsVersion) {
    const verMatch = alg.match(/TLSv1\.[0-3]|SSLv[23]/i);
    if (verMatch) {
      tlsVersion = verMatch[0];
    }
  }

  if (!cipherSuite) {
    const tokens = alg.trim().split(/\s+/);
    const tlsToken = tokens.find((t) => t.startsWith('TLS_'));
    if (tlsToken) {
      cipherSuite = tlsToken;
    }
  }

  return { tlsVersion, cipherSuite };
}

/**
 * Group algorithm strings into clean buckets for charts.
 */
export function normalizeAlgorithmFamily(finding) {
  const alg = (finding.algorithm || '').toUpperCase();
  if (alg.includes('AES_256') || alg.includes('AES_128') || alg === 'AES') return 'AES';
  if (alg.includes('3DES')) return '3DES';
  if (/(^|[^A-Z0-9])DES([^A-Z0-9]|$)/.test(alg)) return 'DES';
  if (alg.includes('RSA')) return 'RSA';
  if (alg.includes('MD5')) return 'MD5';
  if (alg.includes('SHA-1') || alg.includes('SHA1')) return 'SHA-1';
  if (alg.includes('CHACHA20')) return 'ChaCha20';
  if (alg.includes('RC4')) return 'RC4';
  return finding.algorithm || 'Unknown';
}

/**
 * Validate an imported JSON array against the common team CBOM schema.
 */
export function validateFindingsPayload(data) {
  if (!Array.isArray(data)) {
    return { valid: false, error: 'JSON root must be an array of finding objects.' };
  }

  const validSources = new Set(['ast', 'binary', 'tls']);
  const validConfidence = new Set(['high', 'medium', 'low']);

  for (let i = 0; i < data.length; i += 1) {
    const item = data[i];
    if (!item || typeof item !== 'object') {
      return { valid: false, error: `Item at index ${i} is not an object.` };
    }
    if (!validSources.has(item.source)) {
      return {
        valid: false,
        error: `Item ${i}: "source" must be "ast", "binary", or "tls" (received "${item.source}").`,
      };
    }
    if (typeof item.algorithm !== 'string' || !item.algorithm.trim()) {
      return { valid: false, error: `Item ${i}: "algorithm" must be a non-empty string.` };
    }
    if (item.key_size !== null && typeof item.key_size !== 'number') {
      return { valid: false, error: `Item ${i}: "key_size" must be a number or null.` };
    }
    if (typeof item.location !== 'string') {
      return { valid: false, error: `Item ${i}: "location" must be a string.` };
    }
    if (item.service !== null && typeof item.service !== 'string') {
      return { valid: false, error: `Item ${i}: "service" must be a string or null.` };
    }
    if (!validConfidence.has(item.confidence)) {
      return {
        valid: false,
        error: `Item ${i}: "confidence" must be "high", "medium", or "low".`,
      };
    }
  }

  return { valid: true, error: null };
}
