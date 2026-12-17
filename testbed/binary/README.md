# C / OpenSSL Binary Testbed (`testbed/binary`)

Minimal Linux ELF test program calling real OpenSSL cryptographic functions (`EVP_md5` and `EVP_aes_128_cbc`) so **Member 2's** Rust ELF scanner can validate symbol-based and library-based detection.

## Planted OpenSSL Calls

| Algorithm | Key / Digest Size | OpenSSL Symbols | Source File |
| --- | --- | --- | --- |
| `MD5` (weak) | 128-bit digest | `EVP_md5`, `EVP_DigestInit_ex`, `EVP_DigestUpdate`, `EVP_DigestFinal_ex` | `testbed/binary/crypto_demo.c` |
| `AES` (`AES-128-CBC`) | 128-bit key | `EVP_aes_128_cbc`, `EVP_EncryptInit_ex`, `EVP_DecryptInit_ex` | `testbed/binary/crypto_demo.c` |

## Required Packages (Ubuntu / WSL2)

```bash
sudo apt update
sudo apt install -y build-essential libssl-dev binutils
```

## Compile to Linux ELF Binary (GCC)

From `testbed/binary/`:

```bash
gcc -Wall -Wextra -O2 crypto_demo.c -o crypto_demo -lcrypto
```

## Run & Verify ELF Symbols

```bash
./crypto_demo
file crypto_demo
nm -D crypto_demo | grep -E "EVP_md5|EVP_aes_128_cbc|EVP_Digest|EVP_Encrypt"
readelf -Ws crypto_demo | grep -E "EVP_md5|EVP_aes"
```
