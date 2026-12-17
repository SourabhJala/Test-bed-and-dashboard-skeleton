# Python Authentication Testbed (`testbed/auth`)

Intentionally vulnerable Python authentication demonstration for **CryptoBOM-Guard** AST/source-code scanning (`Member 1`) and ground-truth validation (`answers.json`).

> **Warning:** Uses deliberately insecure password hashing (**MD5** and **SHA-1**) with dummy local credentials only. Never use MD5 or SHA-1 for real authentication or production data.

## Planted Cryptographic Weaknesses

| Algorithm | Digest Size | Python API Used | Location | Reason Flagged |
| --- | --- | --- | --- | --- |
| `MD5` | 128-bit | `hashlib.md5(...)` | `testbed/auth/app.py` | Collision-broken, fast unsalted hash vulnerable to GPU brute-force and rainbow tables |
| `SHA-1` | 160-bit | `hashlib.sha1(...)` | `testbed/auth/app.py` | Deprecated by NIST; collision-vulnerable and lacks password work-factor / memory hardness |

## Prerequisites

- Python 3.8+ (uses standard library only; see `requirements.txt`):
  ```bash
  sudo apt update && sudo apt install -y python3
  ```

## Run

From `testbed/auth/`:

```bash
python3 app.py
```

Or from the project root:

```bash
python3 testbed/auth/app.py
```
