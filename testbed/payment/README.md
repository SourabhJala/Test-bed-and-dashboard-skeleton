# Java Payment Testbed (`testbed/payment`)

Intentionally vulnerable Java payment module for **CryptoBOM-Guard** AST/source-code scanning (`Member 1`) and ground-truth validation (`answers.json`).

> **Warning:** Contains deliberately weak cryptography (**DES** and **RSA-1024**) for local security testing only. Never use these algorithms in real applications.

## Planted Cryptographic Weaknesses

| Algorithm | Key Size | Java API Used | Location | Reason Flagged |
| --- | --- | --- | --- | --- |
| `DES` | 56-bit | `KeyGenerator.getInstance("DES")`, `Cipher.getInstance("DES/ECB/PKCS5Padding")` | `testbed/payment/CryptoDemo.java` | Broken 56-bit block cipher; ECB mode leaks plaintext patterns |
| `RSA` | 1024-bit | `KeyPairGenerator.getInstance("RSA")` (`initialize(1024)`), `Cipher.getInstance("RSA/ECB/PKCS1Padding")` | `testbed/payment/CryptoDemo.java` | Insufficient modulus length (< 2048 bits) and legacy PKCS#1 v1.5 padding |

## Prerequisites

- Java Development Kit (JDK 11+ or OpenJDK 17/21):
  ```bash
  sudo apt update && sudo apt install -y openjdk-17-jdk
  ```

## Compile and Run

From `testbed/payment/`:

```bash
javac -d . CryptoDemo.java
java payment.CryptoDemo
```

Or from the project root:

```bash
javac -d testbed/payment testbed/payment/CryptoDemo.java
java -cp testbed/payment payment.CryptoDemo
```
