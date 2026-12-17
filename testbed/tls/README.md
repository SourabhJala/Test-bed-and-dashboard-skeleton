# TLS Test Server (`testbed/tls`)

Starts a local OpenSSL TLS server on port **4433** that supports both **TLS 1.2** and **TLS 1.3** so **Member 3's Go TLS Sniffer** can capture loopback (`lo`) handshakes and write `tls_findings.json`.

## Prerequisites

```bash
sudo apt update && sudo apt install -y openssl
```

## Start the TLS Test Server

From `testbed/tls/`:

```bash
chmod +x start-tls-server.sh
./start-tls-server.sh
```

What the script does:
1. Generates a self-signed certificate (`cert.pem` and `key.pem`) if missing.
2. Starts `openssl s_server -accept 4433 -cert cert.pem -key key.pem -www`.
3. Accepts both TLS 1.2 and TLS 1.3 connections on port `4433`.

## Test with OpenSSL `s_client`

### TLS 1.2 Connection

```bash
(printf "GET / HTTP/1.0\r\n\r\n"; sleep 0.5) | openssl s_client -connect localhost:4433 -tls1_2
```

### TLS 1.3 Connection

```bash
(printf "GET / HTTP/1.0\r\n\r\n"; sleep 0.5) | openssl s_client -connect localhost:4433 -tls1_3
```

## Capture with Member 3's Go TLS Sniffer

In a separate terminal inside the TLS Sniffer repo directory:

```bash
sudo ./tls-sniffer -i lo -port 4433 -o tls_findings.json
```

## Stop the Server

Press `Ctrl+C` in the terminal running `start-tls-server.sh`, or find and terminate it from another terminal:

```bash
pkill -f "openssl s_server -accept 4433"
```
