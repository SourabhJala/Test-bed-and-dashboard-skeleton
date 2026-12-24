# CryptoBOM-Guard — Member 4: Testbed, Integration & Cryptographic Intelligence Dashboard

Member 4 is the central **testbed, integration backend, ground-truth validation engine, and Cryptographic Intelligence Dashboard** for **CryptoBOM-Guard**.

It integrates the independent scanners developed by Members 1, 2, and 3 **without modifying or duplicating their scanner implementations**:

- **Member 1 — AST Scanner** (`main` branch, Rust / `tree-sitter`): [`ast-scanner`](https://github.com/Ayush-Sonwane/CryptoBOM-Guard/tree/main/ast-scanner)
- **Member 2 — Binary Scanner** (`main` branch, Rust / `goblin`): [`binary-scanner`](https://github.com/Ayush-Sonwane/CryptoBOM-Guard/tree/main/binary-scanner)
- **Member 3 — TLS Sniffer** (`TLS-Sniffer` branch, Go / `gopacket`): [`TLS-Sniffer`](https://github.com/Ayush-Sonwane/CryptoBOM-Guard/tree/TLS-Sniffer)

---

## Architecture

```text
User → React + Vite Dashboard (8 pages)
            │  /api/* (Vite proxy or CORS)
            ▼
       FastAPI Integration Backend (backend/app/)
            ├── Adapters:
            │     ├── AstScannerAdapter    ──► Member 1 `ast-scanner` (Rust)
            │     ├── BinaryScannerAdapter ──► Member 2 `binary-scanner` (Rust)
            │     └── TlsSnifferAdapter    ──► Member 3 `tls-sniffer` (Go)
            ├── Normalization Engine       ──► Unified Finding Schema + Original Evidence
            ├── Risk Engine                ──► Aligned with Member 3 `policy.yaml`
            ├── Validation Engine          ──► Strict matching vs. `answers.json` (P/R/F1)
            ├── Testbed Controller         ──► Safe allowlisted execution (`shell=False`)
            └── Report & Export Engine     ──► JSON, CSV, CycloneDX 1.6 CBOM, HTML
```

---

## Repository Structure

```text
.
├── answers.json                      # Ground-truth manifest for scanner benchmarking
├── .gitignore                        # Ignores generated private keys, certs, build artifacts
├── backend/
│   ├── .env.example
│   ├── requirements.txt
│   ├── app/
│   │   ├── main.py                   # FastAPI entry point & CORS setup
│   │   ├── config.py                 # Env-driven scanner paths, timeouts, allowed roots
│   │   ├── models/schemas.py         # Pydantic request/response contracts
│   │   ├── routes/api.py             # /api/* REST endpoints
│   │   ├── adapters/
│   │   │   ├── base.py               # BaseScannerAdapter & honest availability discovery
│   │   │   ├── ast_adapter.py        # Member 1 Rust AST scanner adapter
│   │   │   ├── binary_adapter.py     # Member 2 Rust ELF scanner adapter
│   │   │   └── tls_adapter.py        # Member 3 Go TLS sniffer adapter
│   │   ├── services/
│   │   │   ├── normalization.py      # Multi-schema parser (4 supported input formats)
│   │   │   ├── risk_engine.py        # Policy rules matching Member 3 `policy.yaml`
│   │   │   ├── validation.py         # Ground-truth P/R/F1 engine vs. answers.json
│   │   │   ├── storage.py            # Local thread-safe JSON state store
│   │   │   ├── testbed.py            # Safe allowlisted testbed inspector/runner
│   │   │   └── reporting.py          # JSON / CSV / CycloneDX 1.6 / HTML exports
│   │   └── utils/
│   │       ├── crypto_names.py       # Canonical algorithm aliases & location splitter
│   │       └── security.py           # Path traversal guard, subprocess wrapper, redaction
│   └── tests/
│       └── test_backend.py           # 13 unit & integration tests (unittest / pytest)
├── dashboard/                        # Dark SOC-grade React + Vite + Recharts UI
│   ├── .env.example
│   ├── package.json
│   ├── vite.config.js                # Proxies /api to http://127.0.0.1:8000
│   └── src/
│       ├── services/api.js           # Backend REST client
│       ├── utils/crypto.js           # Client-side normalization, validation & CSV/JSON export
│       ├── data/sampleFindings.js    # Clearly labeled DEMO DATA snapshot
│       ├── components/               # Sidebar, Topbar, UnifiedFindingsTable, FindingDetailDrawer
│       ├── pages/                    # Overview, ScannerPage, TlsPage, TestbedPage, ReportsPage, SettingsPage
│       ├── styles/theme.css          # Deep navy/charcoal theme with cyan/blue accents
│       └── App.jsx
└── testbed/
    ├── payment/CryptoDemo.java       # DES (56-bit, ECB) & RSA-1024
    ├── auth/app.py                   # MD5 & SHA-1 password hashing
    ├── binary/crypto_demo.c          # OpenSSL EVP_md5 & EVP_aes_128_cbc
    └── tls/start-tls-server.sh       # OpenSSL s_server on port 4433 (TLS 1.2 & 1.3)
```

---

## Verified Scanner Schemas & Compatibility Notes

Audited directly from `Ayush-Sonwane/CryptoBOM-Guard`:

| Member | Branch | Language | Actual CLI | Output Format | Known Compatibility Note |
| --- | --- | --- | --- | --- | --- |
| **Member 1 (`ast-scanner`)** | `main` | Rust (`tree-sitter`) | `ast-scanner <folder-or-file>` | Writes `ast_findings.json` with `{file, service, language, line, category, algorithm, mode, padding, key_size, indicator}` | Adapter isolates runs in a temp dir. Also supports `TLS-Sniffer` branch 6-field stdout output. |
| **Member 2 (`binary-scanner`)** | `main` | Rust (`goblin`) | `binary-scanner <file>` | Writes `binary_findings.json` with `{file, is_elf, findings: [{category, algorithm, indicator, confidence, offset}]}` | **Real gap documented honestly:** Member 2 currently checks `MD5_Init`, `EVP_sha1`, `DES_ecb_encrypt`, `RSA_generate_key_ex`, AES S-box, and RSA OID. `testbed/binary/crypto_demo.c` links OpenSSL `EVP_md5` and `EVP_aes_128_cbc`. |
| **Member 3 (`tls-sniffer`)** | `TLS-Sniffer` | Go (`gopacket`) | `tls-sniffer -r <pcap> -port 4433 -o tls_findings.json` (or `-i lo`) | Frozen 6-field JSON array: `{source, algorithm, key_size, location, service, confidence}` | Live capture requires root/`CAP_NET_RAW`; offline `-r` pcap replay requires no elevated privileges. TLS 1.3 leaf certs are encrypted. |

---

## Unified Finding Schema

Every normalized finding preserves original evidence inside `evidence.raw` and exposes:

```json
{
  "id": "CB-AST-4F19C0A21B",
  "source": "ast",
  "algorithm": "DES",
  "canonical_algorithm": "DES",
  "key_size": 56,
  "location": "testbed/payment/CryptoDemo.java:56",
  "service": "payment",
  "severity": "critical",
  "confidence": "high",
  "description": "DES uses only a 56-bit key and can be brute-forced trivially.",
  "replacement": "Use AES-256-GCM.",
  "evidence": { "raw": { } },
  "scanner": "Member 1 AST Scanner",
  "timestamp": "2026-12-24T15:30:00+00:00",
  "origin": "scan"
}
```

Valid `source` values: `"ast"`, `"binary"`, `"tls"`.
Valid `severity` values: `"critical"`, `"high"`, `"medium"`, `"low"`, `"safe"`.
Valid `confidence` values: `"high"`, `"medium"`, `"low"`.

---

## Quick Start

### 1. Backend (FastAPI)

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Interactive OpenAPI documentation is available at `http://127.0.0.1:8000/api/docs`.

### 2. Frontend (React + Vite)

```bash
cd dashboard
npm install
npm run dev
```

Open `http://localhost:5173`. Requests to `/api/*` are proxied automatically to `http://127.0.0.1:8000`.
When the backend is offline, the dashboard remains usable in **Standalone Mode** for JSON import, normalization, filtering, validation against `answers.json`, and CSV/JSON/CBOM exports.

### 3. Configuring External Scanners

Set environment variables before starting the backend (or place compiled binaries in `bin/` or on `PATH`):

```bash
export CRYPTOBOM_AST_BIN=/path/to/CryptoBOM-Guard/ast-scanner/target/release/ast-scanner
export CRYPTOBOM_BINARY_BIN=/path/to/CryptoBOM-Guard/binary-scanner/target/release/binary-scanner
export CRYPTOBOM_TLS_BIN=/path/to/CryptoBOM-Guard/tls-sniffer
```

If an executable is missing, its adapter honestly returns `status: "unavailable"` (HTTP `503`) with exact build instructions—no scan results are fabricated.

---

## Running the Testbed Suite

> **Warning:** Intentionally vulnerable local educational testbed. Do not deploy to production.

### Payment (Java — DES-56 & RSA-1024)
```bash
cd testbed/payment
javac -d . CryptoDemo.java
java payment.CryptoDemo
```

### Authentication (Python — MD5 & SHA-1)
```bash
cd testbed/auth
python3 app.py
```

### Binary (C / OpenSSL — `EVP_md5` & `EVP_aes_128_cbc`)
```bash
cd testbed/binary
gcc -Wall -Wextra -O2 crypto_demo.c -o crypto_demo -lcrypto
./crypto_demo
nm -D crypto_demo | grep -E "EVP_md5|EVP_aes_128_cbc"
```

### TLS Server (OpenSSL — TLS 1.2 & TLS 1.3 on port 4433)
```bash
cd testbed/tls
chmod +x start-tls-server.sh
./start-tls-server.sh
# Separate terminal:
echo | openssl s_client -connect localhost:4433 -tls1_2
echo | openssl s_client -connect localhost:4433 -tls1_3
```

---

## REST API Reference

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/api/health` | Service health, `answers.json` presence, scanner availability, counts |
| `GET` | `/api/scanners` | Detailed status, CLI template, schema variant & install hints for Members 1–3 |
| `POST` | `/api/scans/ast` | Execute Member 1 `ast-scanner` on an allowlisted workspace path |
| `POST` | `/api/scans/binary` | Execute Member 2 `binary-scanner` on an allowlisted binary file |
| `POST` | `/api/scans/tls` | Execute Member 3 `tls-sniffer` (`pcap` or bounded `live` capture) |
| `GET` | `/api/scans` | List persisted scan execution records |
| `GET` | `/api/findings` | Query normalized findings (`source`, `severity`, `confidence`, `algorithm`, `search`) |
| `GET` | `/api/findings/{id}` | Retrieve single finding with full raw evidence |
| `DELETE` | `/api/findings` | Clear stored findings |
| `GET` | `/api/validation` | Run ground-truth benchmark against `answers.json` |
| `GET` | `/api/testbed` | List the 4 testbeds, tool readiness, and expected findings |
| `POST` | `/api/testbed/{target_id}/execute` | Safely run `check`, `compile`, or `run` on an allowlisted target |
| `GET` | `/api/reports?format=json\|csv\|cbom\|html` | Consolidated report and downloadable exports |
| `POST` | `/api/import` | Import JSON payload (auto-detects all supported schemas) |
| `POST` | `/api/import/file` | Multipart JSON file upload (max 10 MB) |

---

## Ground-Truth Validation Methodology

`backend/app/services/validation.py` compares actual normalized findings against `answers.json`:

1. Deduplicates exact duplicates in actual output and reports them explicitly.
2. Performs greedy highest-score bipartite matching requiring:
   - identical `source` (`ast`, `binary`, `tls`)
   - identical canonical algorithm family (`DES`, `RSA`, `MD5`, `SHA-1`, `AES`, ...)
   - compatible `key_size` whenever specified by both expected and actual
   - matching normalized location (exact `file:line`, near-line within 5 lines flagged as uncertain, or same binary target stem when byte offsets are reported).
3. Computes **Precision**, **Recall**, **F1-score**, and **Detection Rate** over in-scope sources (`ast`, `binary`). TLS findings are tracked separately until TLS ground-truth entries are added to `answers.json`.

---

## Running Backend Unit Tests

```bash
python -m unittest discover -s backend/tests -v
```

---

## Known Limitations

- External scanner binaries (Rust `ast-scanner`, Rust `binary-scanner`, Go `tls-sniffer`) must be compiled locally from Members 1–3's repositories and pointed to via `CRYPTOBOM_*_BIN` or `PATH`.
- `testbed/binary/crypto_demo.c` requires Linux/WSL2 GCC + `libssl-dev` to compile to ELF.
- `testbed/payment/CryptoDemo.java` requires OpenJDK (`javac`/`java`).
- `testbed/tls/start-tls-server.sh` requires `openssl` (and bash on Linux/WSL2/Git Bash).
- Member 2's current `binary-scanner` symbol list does not yet match OpenSSL `EVP_md5` or `EVP_aes_128_cbc`; this gap is reported transparently in the UI and validation engine rather than masked.
- Live TLS packet capture requires elevated capture permissions on Linux/WSL2.
