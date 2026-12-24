/**
 * Client-side normalization, risk scoring, ground-truth validation, and export helpers.
 * Mirrors the Python backend services so JSON import, validation, and exports also work
 * accurately when running the dashboard standalone without the FastAPI server.
 */

export const GROUND_TRUTH_ANSWERS = [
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
];

export const SCANNER_META = [
  {
    id: 'ast',
    name: 'Member 1 AST Scanner',
    member: 'Member 1',
    language: 'Rust (tree-sitter)',
    repository: 'https://github.com/Ayush-Sonwane/CryptoBOM-Guard/tree/main/ast-scanner',
    command_template: 'ast-scanner <folder-or-file>',
    install_hint: 'cd CryptoBOM-Guard/ast-scanner && cargo build --release && export CRYPTOBOM_AST_BIN=$PWD/target/release/ast-scanner',
  },
  {
    id: 'binary',
    name: 'Member 2 Binary Scanner',
    member: 'Member 2',
    language: 'Rust (goblin)',
    repository: 'https://github.com/Ayush-Sonwane/CryptoBOM-Guard/tree/main/binary-scanner',
    command_template: 'binary-scanner <file>',
    install_hint: 'cd CryptoBOM-Guard/binary-scanner && cargo build --release && export CRYPTOBOM_BINARY_BIN=$PWD/target/release/binary-scanner',
  },
  {
    id: 'tls',
    name: 'Member 3 TLS Sniffer',
    member: 'Member 3',
    language: 'Go (gopacket / libpcap)',
    repository: 'https://github.com/Ayush-Sonwane/CryptoBOM-Guard/tree/TLS-Sniffer',
    command_template: 'tls-sniffer -r <capture.pcap> -port 4433 -o tls_findings.json',
    install_hint: 'git clone -b TLS-Sniffer https://github.com/Ayush-Sonwane/CryptoBOM-Guard.git && cd CryptoBOM-Guard && go build -o tls-sniffer .',
  },
];

export const FALLBACK_TESTBED_TARGETS = [
  {
    id: 'payment',
    name: 'Java Payment Testbed',
    owner: 'Member 1 Target (AST)',
    service: 'payment',
    path: 'testbed/payment/CryptoDemo.java',
    environment_label: 'Local Educational Testbed Only',
    algorithms: ['DES (56-bit, ECB)', 'RSA (1024-bit, PKCS#1 v1.5)'],
    expected_findings: GROUND_TRUTH_ANSWERS.filter((f) => f.service === 'payment'),
    commands: ['cd testbed/payment', 'javac -d . CryptoDemo.java', 'java payment.CryptoDemo'],
    summary: 'Executes weak DES-56/ECB encryption and 1024-bit RSA key generation using standard Java JCA APIs.',
    supported_actions: ['check', 'compile', 'run'],
  },
  {
    id: 'auth',
    name: 'Python Authentication Testbed',
    owner: 'Member 1 Target (AST)',
    service: 'auth',
    path: 'testbed/auth/app.py',
    environment_label: 'Local Educational Testbed Only',
    algorithms: ['MD5 (128-bit digest)', 'SHA-1 (160-bit digest)'],
    expected_findings: GROUND_TRUTH_ANSWERS.filter((f) => f.service === 'auth'),
    commands: ['cd testbed/auth', 'python3 app.py'],
    summary: 'Demonstrates unsalted MD5 and SHA-1 password hashing with local-only sample credentials.',
    supported_actions: ['check', 'run'],
  },
  {
    id: 'binary',
    name: 'C / OpenSSL ELF Binary',
    owner: 'Member 2 Target (Binary)',
    service: 'binary-demo',
    path: 'testbed/binary/crypto_demo.c',
    environment_label: 'Local Educational Testbed Only',
    algorithms: ['OpenSSL EVP_md5', 'OpenSSL EVP_aes_128_cbc'],
    expected_findings: GROUND_TRUTH_ANSWERS.filter((f) => f.service === 'binary-demo'),
    commands: [
      'cd testbed/binary',
      'gcc -Wall -Wextra -O2 crypto_demo.c -o crypto_demo -lcrypto',
      './crypto_demo',
      'nm -D crypto_demo | grep -E "EVP_md5|EVP_aes_128_cbc"',
    ],
    summary: 'Real OpenSSL EVP_md5() and EVP_aes_128_cbc() C target compiled into a Linux ELF executable.',
    compatibility_note:
      'Member 2 current binary-scanner checks MD5_Init/EVP_sha1/DES_ecb_encrypt/RSA_generate_key_ex and AES/RSA byte patterns; EVP_md5 and EVP_aes_128_cbc are documented honestly as a current detection gap.',
    supported_actions: ['check', 'compile', 'run'],
  },
  {
    id: 'tls',
    name: 'TLS 1.2 / 1.3 Test Server',
    owner: 'Member 3 Target (Go TLS Sniffer)',
    service: 'localhost:4433',
    path: 'testbed/tls/start-tls-server.sh',
    environment_label: 'Local Loopback Test Server (Port 4433)',
    algorithms: ['TLSv1.2', 'TLSv1.3', 'RSA-2048 self-signed cert'],
    expected_findings: [],
    commands: [
      'cd testbed/tls',
      'chmod +x start-tls-server.sh',
      './start-tls-server.sh',
      'echo | openssl s_client -connect localhost:4433 -tls1_2',
      'echo | openssl s_client -connect localhost:4433 -tls1_3',
    ],
    summary: 'Launches OpenSSL s_server on port 4433 for passive loopback capture with Member 3 Go TLS Sniffer.',
    supported_actions: ['check'],
  },
];

export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'safe'];

export const SEVERITY_COLORS = {
  critical: '#f87171',
  high: '#fb923c',
  medium: '#facc15',
  low: '#38bdf8',
  safe: '#34d399',
};

export function normalizeLocation(loc) {
  return String(loc || '')
    .trim()
    .replace(/\\/g, '/')
    .replace(/^(\.\/)+/, '');
}

export function extractTlsMetadata(finding) {
  const alg = String(finding.algorithm || '');
  let tlsVersion = finding.tls_version || null;
  let cipherSuite = finding.cipher_suite || null;
  if (!tlsVersion) {
    const m = alg.match(/TLSv1\.[0-3]|SSLv[23]/i);
    if (m) tlsVersion = m[0];
  }
  if (!cipherSuite) {
    const m = alg.match(/TLS_[A-Z0-9_]+/);
    if (m) cipherSuite = m[0];
  }
  return { tlsVersion, cipherSuite };
}

export function algorithmFamily(algorithm) {
  const upper = String(algorithm || '').toUpperCase();
  if (upper.includes('AES_256') || upper.includes('AES-256') || upper.includes('AES_128') || upper.includes('AES-128') || upper === 'AES') return 'AES';
  if (upper.includes('3DES') || upper.includes('DESEDE') || upper.includes('TRIPLEDES')) return '3DES';
  if (/(^|[^A-Z0-9])DES([^A-Z0-9]|$)/.test(upper)) return 'DES';
  if (upper.includes('ML-KEM') || upper.includes('MLKEM')) return 'ML-KEM';
  if (upper.includes('ML-DSA') || upper.includes('MLDSA')) return 'ML-DSA';
  if (upper.includes('CHACHA20')) return 'CHACHA20';
  if (upper.includes('RC4') || upper.includes('ARC4')) return 'RC4';
  if (upper.includes('MD5')) return 'MD5';
  if (upper.includes('SHA-1') || upper.includes('SHA1')) return 'SHA-1';
  if (upper.includes('SHA-256') || upper.includes('SHA256')) return 'SHA-256';
  if (upper.includes('SHA-384') || upper.includes('SHA384')) return 'SHA-384';
  if (upper.includes('SHA-512') || upper.includes('SHA512')) return 'SHA-512';
  if (upper.includes('RSA')) return 'RSA';
  if (upper.includes('ECDSA')) return 'ECDSA';
  if (upper.includes('ED25519')) return 'Ed25519';
  if (upper.includes('ECDH')) return 'ECDH';
  if (/(^|[^A-Z0-9])DH([^A-Z0-9]|$)/.test(upper)) return 'DH';
  if (upper.includes('TLSV1.0')) return 'TLSv1.0';
  if (upper.includes('TLSV1.1')) return 'TLSv1.1';
  if (upper.includes('TLSV1.2')) return 'TLSv1.2';
  if (upper.includes('TLSV1.3')) return 'TLSv1.3';
  if (upper.includes('SSLV3')) return 'SSLv3';
  if (upper.includes('NULL')) return 'NULL';
  return String(algorithm || 'UNKNOWN');
}

export function scoreRisk(algorithm, keySize, location = '') {
  const upper = String(algorithm || '').toUpperCase();
  const fam = algorithmFamily(algorithm);
  const ks = typeof keySize === 'number' ? keySize : null;
  const pwdPath = /(^|[/\\._-])(password|passwd|pwd|auth|login)($|[/\\._:-])/i.test(location);

  if (upper.includes('RC4')) return { severity: 'critical', reason: 'RC4 is cryptographically broken.', replacement: 'Use AES-256-GCM or ChaCha20-Poly1305.' };
  if (upper.includes('EXPORT') || /(^|[_ ])NULL($|[_ ])/.test(upper)) return { severity: 'critical', reason: 'NULL/EXPORT cipher offers no confidentiality.', replacement: 'Use AES-256-GCM.' };
  if (upper.includes('SSLV3')) return { severity: 'critical', reason: 'SSLv3 is deprecated (POODLE).', replacement: 'Upgrade to TLS 1.3.' };
  if (fam === 'DES') return { severity: 'critical', reason: 'DES uses a 56-bit key and is trivially brute-forceable.', replacement: 'Use AES-256-GCM.' };
  if (fam === 'RSA' && ks !== null && ks < 2048) return { severity: 'critical', reason: `RSA key size (${ks} bits) is below 2048 bits.`, replacement: 'Upgrade to RSA-3072 or ML-KEM / ML-DSA.' };
  if ((fam === 'MD5' || fam === 'SHA-1') && pwdPath) return { severity: 'high', reason: `${fam} is unsafe for password hashing.`, replacement: 'Use Argon2id, bcrypt, or scrypt.' };
  if (fam === 'MD5' || fam === 'SHA-1') return { severity: 'high', reason: `${fam} is vulnerable to practical collision attacks.`, replacement: 'Use SHA-256 or SHA-3.' };
  if (fam === '3DES' || upper.includes('DES_EDE')) return { severity: 'high', reason: '3DES is deprecated (Sweet32).', replacement: 'Use AES-256-GCM.' };
  if (fam === 'TLSv1.0' || fam === 'TLSv1.1') return { severity: 'high', reason: `${fam} is deprecated.`, replacement: 'Upgrade to TLS 1.3.' };
  if (fam === 'RSA' || fam === 'ECDSA' || fam === 'Ed25519' || fam === 'ECDH' || fam === 'DH') {
    return { severity: 'medium', reason: `${fam} is quantum-vulnerable (Shor's algorithm).`, replacement: 'Plan migration to ML-KEM / ML-DSA.' };
  }
  if (upper.includes('AES_256') && (upper.includes('TLSV1.3') || upper.includes('TLSV1.2'))) {
    return { severity: 'safe', reason: 'Modern TLS with strong 256-bit AEAD suite.', replacement: 'No change required.' };
  }
  if (upper.includes('AES_128') || (fam === 'AES' && (ks === null || ks < 256))) {
    return { severity: 'low', reason: 'AES below 256 bits has a smaller margin against Grover’s algorithm.', replacement: 'Prefer AES-256 for long-term protection.' };
  }
  if (fam === 'AES' && ks >= 256) return { severity: 'safe', reason: 'AES-256 is quantum-resistant symmetric encryption.', replacement: 'No change required.' };
  if (['SHA-256', 'SHA-384', 'SHA-512', 'CHACHA20', 'ML-KEM', 'ML-DSA', 'TLSv1.2', 'TLSv1.3'].includes(fam)) {
    return { severity: 'safe', reason: 'Modern recommended primitive/protocol.', replacement: 'No change required.' };
  }
  return { severity: 'medium', reason: 'No explicit policy rule matched; review manually.', replacement: 'Classify in policy.yaml.' };
}

function stableId(source, algorithm, keySize, location, index) {
  const clean = `${source}-${algorithm}-${keySize ?? 'na'}-${location}-${index}`;
  let h = 2166136261;
  for (let i = 0; i < clean.length; i += 1) {
    h ^= clean.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return `CB-${source.toUpperCase()}-${(h >>> 0).toString(16).toUpperCase().padStart(8, '0')}`;
}

export function normalizeClientPayload(payload, origin = 'import') {
  const now = new Date().toISOString();

  // Member 2 binary-scanner report object
  if (payload && typeof payload === 'object' && !Array.isArray(payload) && Array.isArray(payload.findings) && ('is_elf' in payload || 'file' in payload)) {
    const file = String(payload.file || 'unknown-binary');
    const items = payload.findings.map((f, idx) => {
      const loc = typeof f.offset === 'number' ? `${file}@0x${f.offset.toString(16)}` : file;
      const risk = scoreRisk(f.algorithm, null, file);
      return {
        id: stableId('binary', f.algorithm, null, loc, idx),
        source: 'binary',
        algorithm: String(f.algorithm),
        canonical_algorithm: algorithmFamily(f.algorithm),
        key_size: null,
        location: normalizeLocation(loc),
        service: file.toLowerCase().includes('binary') ? 'binary-demo' : null,
        severity: risk.severity,
        confidence: ['high', 'medium', 'low'].includes(f.confidence) ? f.confidence : 'medium',
        description: `${risk.reason}${f.indicator ? ` [Binary ${f.category || 'indicator'}: ${f.indicator}]` : ''}`,
        replacement: risk.replacement,
        evidence: { raw: { ...f, file, is_elf: payload.is_elf }, indicator: f.indicator, offset: f.offset },
        scanner: 'Member 2 Binary Scanner',
        timestamp: now,
        origin,
      };
    });
    return { findings: items, schema: 'member2-binary-report' };
  }

  // CycloneDX 1.6 CBOM
  if (payload && typeof payload === 'object' && String(payload.bomFormat || '').toLowerCase() === 'cyclonedx' && Array.isArray(payload.components)) {
    const items = payload.components
      .filter((c) => !c.type || c.type === 'cryptographic-asset')
      .map((c, idx) => {
        const props = Object.fromEntries((c.properties || []).map((p) => [p.name, p.value]));
        const cp = c.cryptoProperties || {};
        const src = ['ast', 'binary', 'tls'].includes(props['cryptobom:source']) ? props['cryptobom:source'] : cp.protocolProperties ? 'tls' : 'ast';
        const ksRaw = cp.algorithmProperties?.parameterSetIdentifier;
        const ks = ksRaw && /^\d+$/.test(String(ksRaw)) ? Number(ksRaw) : null;
        const occ = c.evidence?.occurrences?.[0];
        const loc = occ ? (typeof occ.line === 'number' ? `${occ.location}:${occ.line}` : String(occ.location)) : 'unknown';
        const alg = String(c.name || cp.protocolProperties?.version || 'UNKNOWN');
        const risk = scoreRisk(alg, ks, loc);
        return {
          id: c['bom-ref'] || stableId(src, alg, ks, loc, idx),
          source: src,
          algorithm: alg,
          canonical_algorithm: algorithmFamily(alg),
          key_size: ks,
          location: normalizeLocation(loc),
          service: props['cryptobom:service'] || null,
          severity: props['cryptobom:risk'] || risk.severity,
          confidence: props['cryptobom:confidence'] || 'high',
          description: props['cryptobom:reason'] || risk.reason,
          replacement: props['cryptobom:replacement'] || risk.replacement,
          evidence: { raw: c },
          scanner: src === 'ast' ? 'Member 1 AST Scanner' : src === 'binary' ? 'Member 2 Binary Scanner' : 'Member 3 TLS Sniffer',
          timestamp: now,
          origin,
        };
      });
    return { findings: items, schema: 'cyclonedx-1.6-cbom' };
  }

  // Wrapper object with findings array
  if (payload && typeof payload === 'object' && !Array.isArray(payload) && Array.isArray(payload.findings)) {
    return normalizeClientPayload(payload.findings, origin);
  }

  if (!Array.isArray(payload)) {
    throw new Error('Unsupported JSON schema. Expected a findings array, Member 2 binary report, or CycloneDX 1.6 CBOM.');
  }

  let detected = 'frozen-6-field';
  const items = payload.map((item, idx) => {
    if (!item || typeof item !== 'object') {
      throw new Error(`Item at index ${idx} is not an object.`);
    }
    if ('file' in item && 'indicator' in item && !('source' in item)) {
      detected = 'member1-ast-extended';
      const loc = typeof item.line === 'number' ? `${item.file}:${item.line}` : String(item.file);
      const ks = typeof item.key_size === 'number' ? item.key_size : null;
      const risk = scoreRisk(item.algorithm, ks, loc);
      return {
        id: stableId('ast', item.algorithm, ks, loc, idx),
        source: 'ast',
        algorithm: String(item.algorithm),
        canonical_algorithm: algorithmFamily(item.algorithm),
        key_size: ks,
        location: normalizeLocation(loc),
        service: item.service || null,
        severity: risk.severity,
        confidence: 'high',
        description: `${risk.reason} [AST indicator: ${item.indicator}]`,
        replacement: risk.replacement,
        evidence: { raw: item, indicator: item.indicator, mode: item.mode, padding: item.padding },
        scanner: 'Member 1 AST Scanner',
        timestamp: now,
        origin,
      };
    }

    if (!['ast', 'binary', 'tls'].includes(item.source)) {
      throw new Error(`Item ${idx}: "source" must be "ast", "binary", or "tls".`);
    }
    if (typeof item.algorithm !== 'string' || !item.algorithm.trim()) {
      throw new Error(`Item ${idx}: "algorithm" must be a non-empty string.`);
    }
    if (item.key_size !== null && item.key_size !== undefined && typeof item.key_size !== 'number') {
      throw new Error(`Item ${idx}: "key_size" must be a number or null.`);
    }
    if (typeof item.location !== 'string') {
      throw new Error(`Item ${idx}: "location" must be a string.`);
    }
    if (item.service !== null && item.service !== undefined && typeof item.service !== 'string') {
      throw new Error(`Item ${idx}: "service" must be a string or null.`);
    }
    if (!['high', 'medium', 'low'].includes(item.confidence || 'high')) {
      throw new Error(`Item ${idx}: "confidence" must be "high", "medium", or "low".`);
    }

    const ks = typeof item.key_size === 'number' ? item.key_size : null;
    const risk = scoreRisk(item.algorithm, ks, item.location);
    const { tlsVersion, cipherSuite } = extractTlsMetadata(item);
    return {
      id: item.id || stableId(item.source, item.algorithm, ks, item.location, idx),
      source: item.source,
      algorithm: item.algorithm.trim(),
      canonical_algorithm: item.canonical_algorithm || algorithmFamily(item.algorithm),
      key_size: ks,
      location: normalizeLocation(item.location),
      service: item.service || null,
      severity: item.severity || item.risk || risk.severity,
      confidence: item.confidence || 'high',
      description: item.description || item.reason || risk.reason,
      replacement: item.replacement || risk.replacement,
      evidence: item.evidence || { raw: item },
      scanner:
        item.scanner ||
        (item.source === 'ast' ? 'Member 1 AST Scanner' : item.source === 'binary' ? 'Member 2 Binary Scanner' : 'Member 3 TLS Sniffer'),
      timestamp: item.timestamp || now,
      tls_version: tlsVersion,
      cipher_suite: cipherSuite,
      origin,
    };
  });

  return { findings: items, schema: detected };
}

export function computeLocalValidation(actualFindings) {
  const expected = GROUND_TRUTH_ANSWERS.map((e, i) => ({
    ...e,
    id: `EXP-${i + 1}`,
  }));

  const seen = new Set();
  const uniqueActual = [];
  const duplicates = [];
  for (const f of actualFindings) {
    const key = `${f.source}|${algorithmFamily(f.algorithm)}|${f.key_size ?? 'null'}|${normalizeLocation(f.location)}`;
    if (seen.has(key)) duplicates.push(f);
    else {
      seen.add(key);
      uniqueActual.push(f);
    }
  }

  const matchedExp = new Set();
  const matchedAct = new Set();
  const detected = [];
  const uncertain = [];

  const pairs = [];
  expected.forEach((exp, ei) => {
    uniqueActual.forEach((act, ai) => {
      if (exp.source !== act.source) return;
      if (algorithmFamily(exp.algorithm) !== algorithmFamily(act.algorithm)) return;
      if (exp.key_size !== null && act.key_size !== null && exp.key_size !== act.key_size) return;

      const expLoc = normalizeLocation(exp.location);
      const actLoc = normalizeLocation(act.location);
      if (actLoc === expLoc || actLoc.endsWith(`/${expLoc}`)) {
        pairs.push({ ei, ai, score: 100, match_type: 'exact' });
        return;
      }
      const expBase = expLoc.split(':')[0].split('/').pop().toLowerCase();
      const actBase = actLoc.split('@')[0].split(':')[0].split('/').pop().toLowerCase();
      const expStem = expBase.replace(/\.[^.]+$/, '');
      const actStem = actBase.replace(/\.[^.]+$/, '');
      if (exp.source === 'binary' && expStem === actStem) {
        pairs.push({ ei, ai, score: 55, match_type: 'binary_target_match' });
      }
    });
  });

  pairs.sort((a, b) => b.score - a.score);
  for (const p of pairs) {
    if (matchedExp.has(p.ei) || matchedAct.has(p.ai)) continue;
    matchedExp.add(p.ei);
    matchedAct.add(p.ai);
    const entry = { expected: expected[p.ei], actual: uniqueActual[p.ai], match_type: p.match_type, match_score: p.score };
    detected.push(entry);
    if (p.match_type !== 'exact') uncertain.push(entry);
  }

  const missed = expected.filter((_, i) => !matchedExp.has(i));
  const unexpected = uniqueActual.filter((_, i) => !matchedAct.has(i));
  const inScopeUnx = unexpected.filter((u) => u.source === 'ast' || u.source === 'binary');

  const prf = (tp, fp, fn) => {
    const precision = tp + fp > 0 ? Number((tp / (tp + fp)).toFixed(4)) : null;
    const recall = tp + fn > 0 ? Number((tp / (tp + fn)).toFixed(4)) : null;
    const f1_score = precision !== null && recall !== null && precision + recall > 0 ? Number(((2 * precision * recall) / (precision + recall)).toFixed(4)) : null;
    return { precision, recall, f1_score, detection_rate: tp + fn > 0 ? Number(((tp / (tp + fn)) * 100).toFixed(1)) : null };
  };

  const scanner_breakdown = {};
  for (const src of ['ast', 'binary', 'tls']) {
    const se = expected.filter((e) => e.source === src);
    const sd = detected.filter((d) => d.expected.source === src);
    const sm = missed.filter((m) => m.source === src);
    const su = unexpected.filter((u) => u.source === src);
    scanner_breakdown[src] = {
      expected: se.length,
      detected: sd.length,
      missed: sm.length,
      unexpected: su.length,
      duplicates: duplicates.filter((d) => d.source === src).length,
      metrics: se.length > 0 ? prf(sd.length, su.length, sm.length) : { precision: null, recall: null, f1_score: null, detection_rate: null },
    };
  }

  return {
    answers_file: 'answers.json',
    has_actual_findings: actualFindings.length > 0,
    summary: {
      expected: expected.length,
      actual_total: actualFindings.length,
      actual_unique: uniqueActual.length,
      detected: detected.length,
      missed: missed.length,
      unexpected: unexpected.length,
      in_scope_unexpected: inScopeUnx.length,
      duplicates: duplicates.length,
      uncertain_matches: uncertain.length,
      ...prf(detected.length, inScopeUnx.length, missed.length),
    },
    scanner_breakdown,
    expected_findings: expected,
    detected_findings: detected,
    missed_findings: missed,
    unexpected_findings: unexpected,
    duplicate_findings: duplicates,
    uncertain_matches: uncertain,
  };
}

export function triggerDownload(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export function findingsToCsv(findings) {
  const cols = ['id', 'source', 'algorithm', 'key_size', 'severity', 'confidence', 'location', 'service', 'scanner', 'description', 'replacement', 'timestamp'];
  const esc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  return [cols.join(','), ...findings.map((f) => cols.map((c) => esc(f[c])).join(','))].join('\n');
}
