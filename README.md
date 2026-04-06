# Projekt 2: Bezpieczna Komunikacja (PUS)

Implementacja klienta i serwera TCP z szyfrowaniem TLS oraz klienta i serwera QUIC w C++17, z użyciem biblioteki OpenSSL 3.5 LTS.

## Oceny i spełnione wymagania

| Ocena | Wymaganie | Implementacja |
|-------|-----------|---------------|
| 3.0 | Klient + serwer TCP z TLS (dowolne certyfikaty) | `tls_server`, `tls_client` z self-signed lub CA certs |
| 3.5 | Własne CA, konfiguracja, generowanie certyfikatów SSL | `certs/create_certs.sh` + `certs/openssl.cnf` |
| 4.0 | Uwierzytelnianie certyfikatem SSL obu stron | flaga `--mutual` w `tls_server` i `tls_client` |
| 4.5 | Klient QUIC | `quic_client` — OpenSSL 3.5 `OSSL_QUIC_client_thread_method()` |
| 5.0 | Serwer QUIC | `quic_server` — OpenSSL 3.5 `OSSL_QUIC_server_method()` |

## Wymagania

- Linux (Ubuntu 24.04+ lub podobny)
- OpenSSL 3.5 LTS (`apt install libssl-dev` lub kompilacja ze źródeł)
- g++ z obsługą C++17

Sprawdzenie wersji OpenSSL:
```bash
openssl version  # powinno być >= 3.5.0
```

## Kompilacja

```bash
cd projekt2
make all
```

Lub poszczególne cele:
```bash
make tls_server tls_client    # TLS (oceny 3.0–4.0)
make quic_client quic_server  # QUIC (oceny 4.5–5.0)
```

## Generowanie certyfikatów (ocena 3.5)

```bash
make certs
# lub ręcznie:
cd certs && bash create_certs.sh
```

Skrypt tworzy:
- `certs/ca.key` / `certs/ca.crt` — klucz i certyfikat własnego CA
- `certs/server.key` / `certs/server.crt` — certyfikat serwera podpisany przez CA
- `certs/client.key` / `certs/client.crt` — certyfikat klienta podpisany przez CA

## Uruchamianie

> Wszystkie polecenia wykonuj z katalogu `projekt2/` (certyfikaty są wczytywane ze ścieżki `certs/`).

### Ocena 3.0 — TLS z self-signed / CA certyfikatami

```bash
# Terminal 1 – serwer:
./tls_server

# Terminal 2 – klient:
./tls_client "Witaj, serwer!"
# lub tryb interaktywny:
./tls_client
```

### Ocena 3.5 — Własne CA

Certyfikaty wygenerowane przez `create_certs.sh` są już podpisane przez własne CA.
Kod używa tych samych plików co wyżej — `certs/ca.crt`, `certs/server.crt` itd.

Weryfikacja certyfikatu:
```bash
openssl verify -CAfile certs/ca.crt certs/server.crt
openssl verify -CAfile certs/ca.crt certs/client.crt
```

Ręczny test TLS:
```bash
openssl s_client -connect localhost:4433 -CAfile certs/ca.crt
```

### Ocena 4.0 — Mutual TLS (uwierzytelnianie obu stron)

```bash
# Terminal 1 – serwer z wymaganiem certyfikatu klienta:
./tls_server --mutual

# Terminal 2 – klient prezentujący swój certyfikat:
./tls_client --mutual "Uwierzytelniony klient"
```

### Ocena 4.5 — Klient QUIC

```bash
# Terminal 1 – serwer QUIC (port 4434 UDP):
./quic_server

# Terminal 2 – klient QUIC:
./quic_client "Witaj przez QUIC!"
```

### Ocena 5.0 — Serwer QUIC

```bash
./quic_server [--port PORT]
```

Serwer nasłuchuje na porcie UDP 4434, akceptuje połączenia QUIC i odsyła echo.

## Opcje wiersza poleceń

### tls_server
```
./tls_server [--mutual] [--port PORT]
  --mutual    wymagaj certyfikatu od klienta (ocena 4.0)
  --port PORT port TCP (domyślnie: 4433)
```

### tls_client
```
./tls_client [--mutual] [--host HOST] [--port PORT] [wiadomość ...]
  --mutual    prezentuj certyfikat klienta (ocena 4.0)
  --host HOST adres serwera (domyślnie: 127.0.0.1)
  --port PORT port TCP (domyślnie: 4433)
  wiadomość   tekst do wysłania; brak = tryb interaktywny
```

### quic_client
```
./quic_client [--host HOST] [--port PORT] [wiadomość ...]
  --host HOST adres serwera (domyślnie: 127.0.0.1)
  --port PORT port UDP (domyślnie: 4434)
```

### quic_server
```
./quic_server [--port PORT]
  --port PORT port UDP (domyślnie: 4434)
```

## Architektura

```
projekt2/
├── Makefile
├── certs/
│   ├── openssl.cnf        # konfiguracja CA (SAN, rozszerzenia v3)
│   └── create_certs.sh    # skrypt generujący CA + certyfikaty serwera i klienta
└── src/
    ├── tls_server.cpp     # serwer TCP/TLS — echo, opcjonalnie mutual TLS
    ├── tls_client.cpp     # klient TCP/TLS — weryfikacja serwera, opcjonalnie mutual TLS
    ├── quic_client.cpp    # klient QUIC (OpenSSL 3.5 QUIC API)
    └── quic_server.cpp    # serwer QUIC (OpenSSL 3.5 QUIC API)
```

## Użyte API OpenSSL 3.5

| Komponent | Funkcja |
|-----------|---------|
| Kontekst TLS | `SSL_CTX_new(TLS_server_method())` / `TLS_client_method()` |
| Kontekst QUIC (klient) | `SSL_CTX_new(OSSL_QUIC_client_thread_method())` |
| Kontekst QUIC (serwer) | `SSL_CTX_new(OSSL_QUIC_server_method())` |
| Wczytanie certyfikatu | `SSL_CTX_use_certificate_chain_file()` |
| Wczytanie klucza | `SSL_CTX_use_PrivateKey_file()` |
| Weryfikacja | `SSL_CTX_set_verify(SSL_VERIFY_PEER ...)` |
| Mutual TLS | `SSL_VERIFY_PEER \| SSL_VERIFY_FAIL_IF_NO_PEER_CERT` |
| QUIC BIO | `BIO_new_dgram()` |
| QUIC adres | `BIO_ADDR_new()`, `BIO_ADDR_rawmake()`, `SSL_set1_initial_peer_addr()` |
| QUIC nasłuch | `SSL_listen()`, `SSL_accept_connection()` |
| ALPN | `SSL_set_alpn_protos()`, `SSL_CTX_set_alpn_select_cb()` |
