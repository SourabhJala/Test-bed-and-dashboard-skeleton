# CryptoBOM-Guard — Member 4 Implementation (Testbed & Dashboard Skeleton)

Member 4 provides an independent, intentionally vulnerable cryptographic testbed, a local TLS 1.2/1.3 test server compatible with **Member 3's Go TLS Sniffer**, ground-truth expectations (`answers.json`), and a **React + Vite** Cryptographic Intelligence Dashboard.

> **Module Isolation:** Member 4 is organized independently from Member 3's Go TLS Sniffer (`TLS-Sniffer` branch). Member 3's Go source code has not been modified or combined into this module.

---

## Folder Structure

```text
.
├── testbed/
│   ├── payment/
│   │   ├── CryptoDemo.java        # DES (56-bit) & RSA-1024 Java testbed
│   │   └── README.md
│   ├── auth/
│   │   ├── app.py                 # MD5 & SHA-1 Python auth testbed
│   │   ├── requirements.txt
│   │   └── README.md
│   ├── binary/
│   │   ├── crypto_demo.c          # OpenSSL EVP_md5 & EVP_aes_128_cbc ELF target
│   │   └── README.md
│   └── tls/
│       ├── start-tls-server.sh    # OpenSSL s_server on port 4433 (TLS 1.2 & 1.3)
│       └── README.md
├── dashboard/                     # React + Vite + Recharts + Lucide dashboard
│   ├── index.html
│   ├── package.json
│   ├── vite.config.js
│   └── src/
│       ├── components/
│       ├── data/
│       ├── pages/
│       ├── styles/
│       ├── App.jsx
│       └── main.jsx
├── answers.json                   # Ground-truth planted findings for scanner benchmarking
└── member4_README.md              # This guide
```

---

## 1. Project Requirements

- **OS:** Ubuntu 22.04 / 24.04 LTS or Windows 11/10 with **WSL2 (Ubuntu)**
- **Java:** OpenJDK 17+ (`javac`, `java`)
- **Python:** Python 3.8+ (`python3`)
- **C / ELF Toolchain:** GCC (`build-essential`), OpenSSL development headers (`libssl-dev`), ELF inspection tools (`binutils`: `nm`, `readelf`, `file`)
- **TLS Tools:** `openssl` CLI (`s_server`, `s_client`, `req`)
- **Frontend:** Node.js 18+ / 20+ and `npm`
- **Member 3 Integration (separate repo/branch):** Go 1.21+ and `libpcap-dev`

---

## 2. Dependencies & Installation (Ubuntu / WSL2)

```bash
sudo apt update
sudo apt install -y \
  openjdk-17-jdk \
  python3 \
  build-essential \
  libssl-dev \
  binutils \
  openssl \
  curl
```

Install Node.js 20 LTS (if not already installed):

```bash
curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
sudo apt install -y nodejs
node -v && npm -v
```

---

## 3. Running the Java Payment Testbed (`testbed/payment/`)

Contains intentionally weak **DES (56-bit, ECB)** and **RSA-1024** implementations using standard `javax.crypto` and `java.security` APIs.

```bash
cd testbed/payment
javac -d . CryptoDemo.java
java payment.CryptoDemo
```

Expected highlights:
- Generates a 56-bit DES key and encrypts/decrypts a sample payment payload.
- Generates a 1024-bit RSA key pair and encrypts/decrypts a sample session token.

---

## 4. Running the Python Authentication Testbed (`testbed/auth/`)

Contains intentionally weak **MD5** (`hashlib.md5`) and **SHA-1** (`hashlib.sha1`) password hashing with local testbed credentials only (matching Member 1's Tree-sitter AST query).

```bash
cd testbed/auth
python3 app.py
```

No external PyPI packages are required (documented in `testbed/auth/requirements.txt`).

---

## 5. Compiling & Inspecting the C/OpenSSL Binary (`testbed/binary/`)

Demonstrates real OpenSSL `EVP_md5()` and `EVP_aes_128_cbc()` calls compiled into a Linux ELF executable for Member 2's Rust ELF binary scanner.

```bash
cd testbed/binary
gcc -Wall -Wextra -O2 crypto_demo.c -o crypto_demo -lcrypto
./crypto_demo
```

Verify ELF format and detectable OpenSSL symbols:

```bash
file crypto_demo
nm -D crypto_demo | grep -E "EVP_md5|EVP_aes_128_cbc|EVP_Digest|EVP_Encrypt"
readelf -Ws crypto_demo | grep -E "EVP_md5|EVP_aes"
```

---

## 6. Starting the Local TLS Test Server (`testbed/tls/`)

Generates a self-signed RSA-2048 certificate (`cert.pem`, `key.pem`) if absent and starts `openssl s_server` on port `4433` with TLS 1.2 and TLS 1.3 enabled.

```bash
cd testbed/tls
chmod +x start-tls-server.sh
./start-tls-server.sh
```

To stop the server:
- Press `Ctrl+C` in the server terminal, or run:
  ```bash
  pkill -f "openssl s_server -accept 4433"
  ```

---

## 7. Testing TLS 1.2 & TLS 1.3 with Member 3's Go TLS Sniffer

Member 3's Go TLS Sniffer (on the `TLS-Sniffer` branch) captures loopback traffic (`-i lo`) on port `4433` and writes `tls_findings.json`.

**Terminal 1 — Start Member 4 TLS Test Server:**
```bash
cd testbed/tls
./start-tls-server.sh
```

**Terminal 2 — Start Member 3 Go TLS Sniffer (from the `TLS-Sniffer` repo directory):**
```bash
go build -o tls-sniffer .
sudo ./tls-sniffer -i lo -port 4433 -o tls_findings.json
```

**Terminal 3 — Trigger TLS 1.2 & TLS 1.3 Handshakes:**
```bash
# TLS 1.2 handshake
(printf "GET / HTTP/1.0\r\n\r\n"; sleep 0.5) | openssl s_client -connect localhost:4433 -tls1_2

# TLS 1.3 handshake
(printf "GET / HTTP/1.0\r\n\r\n"; sleep 0.5) | openssl s_client -connect localhost:4433 -tls1_3
```

**Stop the Go Sniffer (`Ctrl+C` in Terminal 2)** and inspect `tls_findings.json`:
```bash
cat tls_findings.json
```

You can also upload `tls_findings.json` inside the React dashboard under **Settings -> Load Local CBOM JSON**.

---

## 8. Starting the React + Vite Dashboard (`dashboard/`)

```bash
cd dashboard
npm install
npm run dev
```

Open the printed local Vite URL (default: `http://localhost:5173`).

To create a production bundle:

```bash
npm run build
npm run preview
```

---

## 9. How `answers.json` Works

`answers.json` at the repository root is the ground-truth manifest for every intentionally planted static/binary cryptographic finding in `testbed/`:

- `testbed/payment/CryptoDemo.java:56` → `DES` (`56`-bit, `ast`, service `payment`)
- `testbed/payment/CryptoDemo.java:80` → `RSA` (`1024`-bit, `ast`, service `payment`)
- `testbed/auth/app.py:26` → `MD5` (`null` key size, `ast`, service `auth`)
- `testbed/auth/app.py:38` → `SHA-1` (`null` key size, `ast`, service `auth`)
- `testbed/binary/crypto_demo.c:44` → `MD5` (`null` key size, `binary`, service `binary-demo`)
- `testbed/binary/crypto_demo.c:81` → `AES` (`128`-bit, `binary`, service `binary-demo`)

All records follow the common team schema:
`source` (`ast` | `binary` | `tls`), `algorithm`, `key_size` (`number` | `null`), `location`, `service` (`string` | `null`), `confidence` (`high` | `medium` | `low`).

---

## 10. Expected Output & Troubleshooting

### Expected Testbed Outputs
- **Java:** Prints Base64 ciphertext and decrypted plaintext for both DES and RSA-1024.
- **Python:** Prints `AUTHENTICATED` / `REJECTED` verification results alongside MD5/SHA-1 hex digest prefixes.
- **C Binary:** Prints hex digests for OpenSSL MD5 and hex ciphertext + decrypted plaintext for OpenSSL AES-128-CBC.
- **TLS Server:** Prints `ACCEPT` and serves an OpenSSL status page over HTTPS on port `4433`.

### Troubleshooting
1. **`permission denied` when running `tls-sniffer`:** Use `sudo ./tls-sniffer -i lo -port 4433` or grant capabilities with `sudo setcap cap_net_raw,cap_net_admin=eip ./tls-sniffer`.
2. **`port 4433 already in use`:** Check existing processes with `ss -tulpn | grep 4433` or stop an old server with `pkill -f "openssl s_server -accept 4433"`.
3. **`fatal error: openssl/evp.h: No such file or directory`:** Install OpenSSL headers via `sudo apt install -y libssl-dev`.
4. **Line-ending errors running `start-tls-server.sh` (`\r: command not found`):** Run `sed -i 's/\r$//' testbed/tls/start-tls-server.sh` or `dos2unix testbed/tls/start-tls-server.sh`.
5. **WSL2 `lo` capture sees no packets:** Ensure both `openssl s_server` and `openssl s_client` run inside the same WSL2 Ubuntu instance as `tls-sniffer` (not across Windows host/WSL boundary).
