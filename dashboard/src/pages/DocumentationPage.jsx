import React from 'react';
import { BookOpen, Terminal } from 'lucide-react';

const SCHEMA_EXAMPLE = `[
  {
    "source": "ast",
    "algorithm": "RSA",
    "key_size": 1024,
    "location": "testbed/payment/CryptoDemo.java:80",
    "service": "payment",
    "confidence": "high"
  },
  {
    "source": "tls",
    "algorithm": "TLSv1.3 TLS_AES_256_GCM_SHA384",
    "key_size": 256,
    "location": "127.0.0.1:4433",
    "service": "localhost",
    "confidence": "high",
    "tls_version": "TLSv1.3",
    "cipher_suite": "TLS_AES_256_GCM_SHA384"
  }
]`;

export default function DocumentationPage() {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 22 }}>
      <div className="split-grid animate-in">
        <article className="card">
          <div className="card-header">
            <div>
              <h3 className="card-title">Common Team JSON Schema</h3>
              <p className="card-subtitle">Shared contract across Members 1, 2, 3, and 4</p>
            </div>
            <BookOpen size={19} color="var(--accent)" />
          </div>
          <ul style={{ margin: 0, paddingLeft: 18, fontSize: '0.86rem', color: 'var(--text-secondary)', lineHeight: 1.7 }}>
            <li><strong>source:</strong> strictly <code>"ast"</code>, <code>"binary"</code>, or <code>"tls"</code></li>
            <li><strong>algorithm:</strong> standardized cipher, hash, or TLS cipher suite string</li>
            <li><strong>key_size:</strong> integer bit length or <code>null</code> when unknown / keyless</li>
            <li><strong>location:</strong> <code>file:line</code> for static findings or <code>ip:port</code> for TLS</li>
            <li><strong>service:</strong> logical service name, SNI hostname, or <code>null</code></li>
            <li><strong>confidence:</strong> strictly <code>"high"</code>, <code>"medium"</code>, or <code>"low"</code></li>
          </ul>
          <pre className="code-block">{SCHEMA_EXAMPLE}</pre>
        </article>

        <article className="card">
          <div className="card-header">
            <div>
              <h3 className="card-title">Testing with Member 3 Go TLS Sniffer</h3>
              <p className="card-subtitle">Loopback interface (lo) &amp; port 4433 workflow</p>
            </div>
            <Terminal size={19} color="var(--accent)" />
          </div>
          <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', marginTop: 0 }}>
            Run Member 4&apos;s OpenSSL test server and Member 3&apos;s unmodified Go sniffer in
            parallel terminals on Ubuntu / WSL2:
          </p>
          <pre className="code-block">{`# Terminal 1: Start TLS test server on port 4433 (Member 4)
cd testbed/tls
./start-tls-server.sh

# Terminal 2: Start Go TLS Sniffer (Member 3)
sudo ./tls-sniffer -i lo -port 4433 -o tls_findings.json

# Terminal 3: Send TLS 1.2 and TLS 1.3 test handshakes
echo | openssl s_client -connect localhost:4433 -tls1_2
echo | openssl s_client -connect localhost:4433 -tls1_3`}</pre>
          <p style={{ fontSize: '0.82rem', color: 'var(--text-muted)', marginBottom: 0 }}>
            Once <code>tls_findings.json</code> is generated, you can load it directly into this
            dashboard via the <strong>Settings</strong> page without any backend server.
          </p>
        </article>
      </div>
    </div>
  );
}
