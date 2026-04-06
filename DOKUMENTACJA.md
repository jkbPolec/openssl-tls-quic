# Dokumentacja — Projekt 2: Bezpieczna Komunikacja

**Przedmiot:** PUS — Programowanie Usług Sieciowych
**Technologia:** C++17, OpenSSL 3.5 LTS
**Platforma:** Linux

---

## Spis treści

1. [Cel projektu](#1-cel-projektu)
2. [Wymagania systemowe](#2-wymagania-systemowe)
3. [Struktura projektu](#3-struktura-projektu)
4. [Certyfikaty SSL — generowanie i hierarchia](#4-certyfikaty-ssl--generowanie-i-hierarchia)
5. [Moduł TLS — serwer i klient (oceny 3.0–4.0)](#5-moduł-tls--serwer-i-klient-oceny-3040)
6. [Moduł QUIC — klient (ocena 4.5)](#6-moduł-quic--klient-ocena-45)
7. [Moduł QUIC — serwer (ocena 5.0)](#7-moduł-quic--serwer-ocena-50)
8. [Kompilacja](#8-kompilacja)
9. [Instrukcja uruchomienia](#9-instrukcja-uruchomienia)
10. [Opis kluczowych funkcji OpenSSL](#10-opis-kluczowych-funkcji-openssl)
11. [Diagramy przepływu](#11-diagramy-przepływu)
12. [Przykładowe wyjście programów](#12-przykładowe-wyjście-programów)
13. [Rozwiązywanie problemów](#13-rozwiązywanie-problemów)

---

## 1. Cel projektu

Projekt implementuje bezpieczną komunikację sieciową na poziomach:

| Ocena | Wymaganie |
|-------|-----------|
| **3.0** | Klient i serwer TCP z szyfrowaniem TLS, dowolne certyfikaty SSL |
| **3.5** | Własne CA (Certificate Authority), konfiguracja i generowanie certyfikatów, użycie w komunikacji |
| **4.0** | Uwierzytelnianie certyfikatem SSL po obu stronach (Mutual TLS) |
| **4.5** | Klient QUIC — nowoczesny protokół transportowy oparty na UDP |
| **5.0** | Serwer QUIC |

Wszystkie komponenty korzystają z biblioteki **OpenSSL 3.5 LTS** i jej nowoczesnego API (bez przestarzałych funkcji).

---

## 2. Wymagania systemowe

### Oprogramowanie

- Linux (Ubuntu 24.04 LTS lub nowszy)
- Kompilator `g++` z obsługą C++17 (GCC 9+)
- **OpenSSL 3.5 LTS** — z obsługą QUIC (wymagane dla ocen 4.5 i 5.0)
- `make`
- `bash` (do skryptów generowania certyfikatów)

### Instalacja OpenSSL 3.5

```bash
# Ubuntu 24.04+ (może mieć 3.x w repozytoriach)
sudo apt update
sudo apt install libssl-dev openssl

# Sprawdzenie wersji:
openssl version
# Powinno pokazać: OpenSSL 3.5.x ...
```

Jeśli system ma starszą wersję, OpenSSL 3.5 należy skompilować ze źródeł:

```bash
wget https://www.openssl.org/source/openssl-3.5.0.tar.gz
tar xzf openssl-3.5.0.tar.gz
cd openssl-3.5.0
./Configure --prefix=/usr/local/openssl35 enable-quic
make -j$(nproc)
sudo make install
export PKG_CONFIG_PATH=/usr/local/openssl35/lib/pkgconfig
```

---

## 3. Struktura projektu

```
projekt2/
├── Makefile                  # budowanie projektu
├── DOKUMENTACJA.md           # niniejszy dokument
├── README.md                 # skrócona instrukcja
│
├── certs/
│   ├── openssl.cnf           # konfiguracja CA (rozszerzenia X.509, SAN)
│   └── create_certs.sh       # skrypt generujący certyfikaty
│   # (po uruchomieniu skryptu pojawią się:)
│   ├── ca.key / ca.crt       # klucz i certyfikat własnego CA
│   ├── server.key / server.crt
│   └── client.key / client.crt
│
└── src/
    ├── tls_server.cpp        # serwer TCP/TLS (oceny 3.0–4.0)
    ├── tls_client.cpp        # klient TCP/TLS (oceny 3.0–4.0)
    ├── quic_client.cpp       # klient QUIC (ocena 4.5)
    └── quic_server.cpp       # serwer QUIC (ocena 5.0)
```

---

## 4. Certyfikaty SSL — generowanie i hierarchia

### Plik: `certs/openssl.cnf`

Plik konfiguracyjny OpenSSL definiuje:

- **`[ca]` / `[CA_default]`** — ustawienia bazy danych CA (`index.txt`, `serial`)
- **`[req]`** — parametry domyślne dla żądań certyfikatów (RSA 2048, SHA-256)
- **`[req_distinguished_name]`** — dane DN: kraj PL, miasto Kraków, organizacja PUS Lab
- **`[v3_ca]`** — rozszerzenia certyfikatu CA: `basicConstraints=CA:true`, `keyCertSign`
- **`[server_cert]`** — rozszerzenia dla certyfikatu serwera:
  - `extendedKeyUsage = serverAuth`
  - `subjectAltName` z `DNS.1=localhost` i `IP.1=127.0.0.1` (wymagane przez nowoczesne klientów TLS)
- **`[client_cert]`** — rozszerzenia dla certyfikatu klienta:
  - `extendedKeyUsage = clientAuth`

### Plik: `certs/create_certs.sh`

Skrypt w 6 krokach generuje kompletną hierarchię PKI:

```
[Krok 1] Klucz CA (RSA 4096-bit)
    ↓
[Krok 2] Certyfikat CA (self-signed, 10 lat, rozszerzenia v3_ca)
    ↓
[Krok 3] Klucz serwera (RSA 2048-bit)
    ↓
[Krok 4] CSR serwera (CN=localhost)
    ↓
[Krok 5] Certyfikat serwera podpisany przez CA (825 dni, rozszerzenia server_cert)
    ↓
[Krok 6] Klucz + CSR + certyfikat klienta podpisany przez CA (rozszerzenia client_cert)
```

Certyfikat CA jest **self-signed** (podpisany własnym kluczem), certyfikaty serwera i klienta są podpisane przez CA — to właśnie stanowi implementację **własnego CA** wymaganą na ocenę 3.5.

### Hierarchia certyfikatów

```
PUS Root CA (ca.crt)
├── server.crt  — CN=localhost, SAN: DNS:localhost, IP:127.0.0.1
└── client.crt  — CN=client, extendedKeyUsage: clientAuth
```

### Uruchomienie

```bash
cd projekt2
make certs
# lub ręcznie:
cd certs && bash create_certs.sh
```

### Weryfikacja

```bash
openssl verify -CAfile certs/ca.crt certs/server.crt   # oczekiwane: OK
openssl verify -CAfile certs/ca.crt certs/client.crt   # oczekiwane: OK

# Podgląd zawartości certyfikatu:
openssl x509 -in certs/server.crt -noout -text | grep -A3 "Subject Alternative"
```

---

## 5. Moduł TLS — serwer i klient (oceny 3.0–4.0)

### 5.1 `src/tls_server.cpp`

#### Przeznaczenie
Wielokrotny serwer TCP z warstwą TLS. Akceptuje kolejne połączenia i odsyła każdą wiadomość jako echo. Obsługuje zarówno zwykłe TLS (uwierzytelnianie jednostronne) jak i mTLS (uwierzytelnianie obustronne).

#### Parametry wywołania

```
./tls_server [--mutual] [--port PORT]

  --mutual    włącza żądanie certyfikatu od klienta (ocena 4.0)
  --port PORT port TCP do nasłuchiwania (domyślnie: 4433)
```

#### Przepływ działania

```
main()
 ├── parsowanie argumentów (--mutual, --port)
 ├── create_ctx(mutual)
 │    ├── SSL_CTX_new(TLS_server_method())
 │    ├── SSL_CTX_set_min_proto_version(TLS1_2_VERSION)
 │    ├── SSL_CTX_use_certificate_chain_file("certs/server.crt")
 │    ├── SSL_CTX_use_PrivateKey_file("certs/server.key")
 │    ├── SSL_CTX_check_private_key()
 │    ├── SSL_CTX_load_verify_locations("certs/ca.crt")
 │    └── jeśli mutual: SSL_CTX_set_verify(VERIFY_PEER | FAIL_IF_NO_PEER_CERT)
 │        inaczej:      SSL_CTX_set_verify(VERIFY_NONE)
 ├── socket(AF_INET, SOCK_STREAM) + bind() + listen()
 └── pętla accept():
      ├── accept() → client_fd
      ├── SSL_new(ctx) + SSL_set_fd(ssl, client_fd)
      ├── handle_client(ssl, client_fd)
      │    ├── SSL_accept(ssl)           ← TLS handshake
      │    ├── SSL_get_peer_certificate() ← wypisz info o certyfikacie klienta
      │    └── pętla echo: SSL_read → SSL_write → SSL_shutdown
      ├── SSL_free(ssl)
      └── close(client_fd)
```

#### Kluczowe decyzje projektowe

- `TLS_server_method()` — ogólna metoda TLS (wybiera najwyższą obsługiwaną wersję protokołu)
- Minimalna wersja `TLS1_2_VERSION` — wyklucza przestarzałe SSLv3/TLS 1.0/1.1
- `SSL_CTX_use_certificate_chain_file()` zamiast `SSL_CTX_use_certificate_file()` — pozwala dołączyć certyfikaty pośrednie CA
- `SO_REUSEADDR` — umożliwia szybkie ponowne uruchomienie serwera po zamknięciu

---

### 5.2 `src/tls_client.cpp`

#### Przeznaczenie
Klient TCP/TLS łączący się z serwerem. Weryfikuje certyfikat serwera. W trybie `--mutual` wysyła własny certyfikat. Obsługuje tryb jednorazowy (argumenty wiersza poleceń) i interaktywny (stdin).

#### Parametry wywołania

```
./tls_client [--mutual] [--host HOST] [--port PORT] [wiadomość ...]

  --mutual      prezentuj certyfikat klienta (ocena 4.0)
  --host HOST   adres IP lub nazwa hosta serwera (domyślnie: 127.0.0.1)
  --port PORT   port TCP (domyślnie: 4433)
  wiadomość     tekst do wysłania; brak argumentów = tryb interaktywny
```

#### Przepływ działania

```
main()
 ├── create_ctx(mutual)
 │    ├── SSL_CTX_new(TLS_client_method())
 │    ├── SSL_CTX_set_verify(VERIFY_PEER)         ← zawsze weryfikuj serwer
 │    ├── SSL_CTX_load_verify_locations("certs/ca.crt")
 │    └── jeśli mutual:
 │         ├── SSL_CTX_use_certificate_chain_file("certs/client.crt")
 │         └── SSL_CTX_use_PrivateKey_file("certs/client.key")
 ├── getaddrinfo() + socket() + connect()
 ├── SSL_new(ctx) + SSL_set_fd(ssl, sock_fd)
 ├── SSL_set_tlsext_host_name()                   ← SNI
 ├── SSL_connect(ssl)                             ← TLS handshake
 ├── print_server_cert(ssl)
 │    ├── SSL_get_peer_certificate()
 │    ├── X509_get_subject_name() / X509_get_issuer_name()
 │    └── SSL_get_verify_result()
 └── pętla send/receive:
      ├── SSL_write(msg)
      └── SSL_read(response)
```

#### Kluczowe decyzje projektowe

- `SSL_VERIFY_PEER` po stronie klienta jest **zawsze** włączone — zapobiega atakom MITM
- `SSL_set_tlsext_host_name()` — ustawia rozszerzenie SNI (Server Name Indication), wymagane gdy serwer obsługuje wiele domen
- `getaddrinfo()` zamiast `inet_pton()` — obsługuje zarówno adresy IP jak i nazwy DNS

---

### 5.3 Mutual TLS — mechanizm uwierzytelniania (ocena 4.0)

W standardowym TLS tylko serwer uwierzytelnia się certyfikatem. W mTLS obie strony wymieniają certyfikaty:

```
Klient                              Serwer
  |                                   |
  |──── ClientHello ─────────────────>|
  |<─── ServerHello + ServerCert ─────|
  |<─── CertificateRequest ───────────|  ← serwer żąda certyfikatu
  |──── ClientCert + Verify ─────────>|  ← klient wysyła swój certyfikat
  |──── Finished ─────────────────────|
  |<─── Finished ─────────────────────|
  |         Zaszyfrowana komunikacja  |
```

**Po stronie serwera** (`--mutual`):
```cpp
SSL_CTX_set_verify(ctx,
    SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
    nullptr);
```
- `SSL_VERIFY_PEER` — serwer prosi klienta o certyfikat
- `SSL_VERIFY_FAIL_IF_NO_PEER_CERT` — połączenie jest odrzucane jeśli klient nie poda certyfikatu

**Po stronie klienta** (`--mutual`):
```cpp
SSL_CTX_use_certificate_chain_file(ctx, "certs/client.crt");
SSL_CTX_use_PrivateKey_file(ctx, "certs/client.key", SSL_FILETYPE_PEM);
```

---

## 6. Moduł QUIC — klient (ocena 4.5)

### Plik: `src/quic_client.cpp`

#### Czym jest QUIC?

QUIC (RFC 9000) to protokół transportowy oparty na **UDP** zamiast TCP. Oferuje:
- Wbudowane szyfrowanie TLS 1.3 (nie można go wyłączyć)
- Multipleksowanie strumieni bez blokowania (head-of-line blocking)
- Szybsze nawiązywanie połączenia (0-RTT lub 1-RTT)
- Podstawa dla HTTP/3

OpenSSL 3.5 dostarcza natywne API QUIC.

#### Parametry wywołania

```
./quic_client [--host HOST] [--port PORT] [wiadomość ...]

  --host HOST   adres serwera (domyślnie: 127.0.0.1)
  --port PORT   port UDP (domyślnie: 4434)
  wiadomość     tekst do wysłania (domyślnie: "Hello from QUIC client!")
```

#### Przepływ działania

```
main()
 ├── SSL_CTX_new(OSSL_QUIC_client_thread_method())
 │    └── tworzy kontekst QUIC z wątkiem tła I/O
 ├── SSL_CTX_set_verify(VERIFY_PEER)
 ├── SSL_CTX_load_verify_locations("certs/ca.crt")
 │
 ├── socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)  ← UDP!
 ├── getaddrinfo() → server_addr
 │
 ├── BIO_new_dgram(fd, BIO_NOCLOSE)            ← BIO opakowuje gniazdo UDP
 ├── SSL_new(ctx)
 ├── SSL_set_bio(ssl, bio, bio)
 ├── SSL_set_alpn_protos(ssl, "\x08pus-quic")  ← ALPN wymagany dla QUIC
 │
 ├── BIO_ADDR_new() + BIO_ADDR_rawmake()       ← adres peer w formacie QUIC
 ├── SSL_set1_initial_peer_addr(ssl, peer)     ← wymagane dla klienta QUIC
 ├── BIO_ADDR_free(peer)
 │
 ├── SSL_set_tlsext_host_name()               ← SNI
 ├── SSL_connect(ssl)                         ← QUIC handshake (TLS 1.3)
 ├── SSL_get0_alpn_selected()                 ← potwierdzenie wynegocjowanego ALPN
 │
 └── dla każdej wiadomości:
      ├── SSL_write(ssl, msg)
      └── SSL_read(ssl, buf)
```

#### ALPN (Application-Layer Protocol Negotiation)

QUIC **wymaga** ALPN — klient i serwer muszą uzgodnić protokół warstwy aplikacji. Identyfikator `"pus-quic"` jest podawany w formacie wire:

```cpp
// Format: [długość 1 bajt][nazwa protokołu]
static const unsigned char ALPN_PROTO[] = "\x08pus-quic";
//                                         ↑ 0x08 = 8 = strlen("pus-quic")
```

#### `OSSL_QUIC_client_thread_method()` vs `OSSL_QUIC_client_method()`

- `OSSL_QUIC_client_thread_method()` — uruchamia wątek tła obsługujący I/O QUIC; `SSL_read/write` może być wywoływane blokująco z głównego wątku. **Zalecane dla prostych programów.**
- `OSSL_QUIC_client_method()` — bez wątku tła; wymaga ręcznego wywoływania `SSL_handle_events()`.

#### `BIO_ADDR` — adresowanie w QUIC

W przeciwieństwie do TCP, gdzie adres peer jest ustawiany przez `connect()`, QUIC wymaga jawnego podania adresu przez `SSL_set1_initial_peer_addr()`:

```cpp
BIO_ADDR *peer = BIO_ADDR_new();
BIO_ADDR_rawmake(peer, AF_INET,
                 &server_addr->sin_addr,   // wskaźnik na in_addr
                 sizeof(in_addr),
                 server_addr->sin_port);   // port w network byte order
SSL_set1_initial_peer_addr(ssl, peer);
BIO_ADDR_free(peer);
```

---

## 7. Moduł QUIC — serwer (ocena 5.0)

### Plik: `src/quic_server.cpp`

#### Parametry wywołania

```
./quic_server [--port PORT]

  --port PORT   port UDP do nasłuchiwania (domyślnie: 4434)
```

#### Przepływ działania

```
main()
 ├── create_ctx()
 │    ├── SSL_CTX_new(OSSL_QUIC_server_method())
 │    ├── SSL_CTX_use_certificate_chain_file("certs/server.crt")
 │    ├── SSL_CTX_use_PrivateKey_file("certs/server.key")
 │    ├── SSL_CTX_check_private_key()
 │    └── SSL_CTX_set_alpn_select_cb(ctx, alpn_select_cb)
 │
 ├── socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP) + bind(port)
 ├── BIO_new_dgram(fd, BIO_NOCLOSE)
 ├── SSL_new(ctx)       ← obiekt "listenera"
 ├── SSL_set_bio(listener, bio, bio)
 ├── SSL_listen(listener)   ← inicjalizacja nasłuchiwania QUIC
 │
 └── pętla accept:
      ├── SSL_accept_connection(listener, 0)  ← blokuje do nowego połączenia
      └── handle_connection(conn)
           ├── SSL_do_handshake(conn)
           └── pętla echo: SSL_read → SSL_write → SSL_shutdown
```

#### Callback ALPN po stronie serwera

```cpp
static int alpn_select_cb(SSL *ssl,
                          const unsigned char **out, unsigned char *outlen,
                          const unsigned char *in,   unsigned int inlen,
                          void *arg)
{
    if (SSL_select_next_proto(
            const_cast<unsigned char **>(out), outlen,
            ALPN_PROTO_ID, ALPN_PROTO_LEN,   // protokoły serwera
            in, inlen)                        // protokoły klienta
        == OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_OK;   // akceptuj
    return SSL_TLSEXT_ERR_NOACK;    // odrzuć
}
```

`SSL_select_next_proto()` implementuje standardowy algorytm wyboru protokołu ALPN: wybiera pierwszy protokół z listy serwera, który jest też na liście klienta.

#### `SSL_listen()` i `SSL_accept_connection()`

W QUIC serwer nie wywołuje tradycyjnego `accept()`. Zamiast tego:

1. `SSL_listen(listener)` — inicjalizuje mechanizm akceptowania QUIC na danym gnieździe UDP
2. `SSL_accept_connection(listener, 0)` — blokuje i zwraca nowy obiekt `SSL*` reprezentujący pojedyncze połączenie QUIC (connection ID na tym samym gnieździe UDP)

Jest to fundamentalna różnica względem TCP: jedno gniazdo UDP może obsłużyć wiele połączeń QUIC.

---

## 8. Kompilacja

```bash
cd projekt2

# Wszystkie programy:
make all

# Poszczególne programy:
make tls_server
make tls_client
make quic_client
make quic_server

# Generowanie certyfikatów:
make certs

# Czyszczenie:
make clean
```

### Flagi kompilatora

```makefile
CXXFLAGS = -std=c++17 -Wall -Wextra -O2
LDFLAGS  = -lssl -lcrypto
```

Makefile automatycznie wykrywa OpenSSL przez `pkg-config` — jeśli zainstalowano OpenSSL 3.5 w niestandardowej lokalizacji, należy ustawić:

```bash
export PKG_CONFIG_PATH=/usr/local/openssl35/lib/pkgconfig
make all
```

---

## 9. Instrukcja uruchomienia

> **Ważne:** Wszystkie polecenia wykonuj z katalogu `projekt2/`. Certyfikaty są wczytywane ze ścieżki `certs/` względem bieżącego katalogu.

### Krok 0: Generowanie certyfikatów (jednorazowo)

```bash
cd projekt2
make certs
```

---

### Ocena 3.0 — TLS z certyfikatami

```bash
# Terminal 1 — uruchom serwer:
./tls_server

# Terminal 2 — wyślij wiadomość:
./tls_client "Witaj, serwer TLS!"

# Lub tryb interaktywny (Ctrl-D aby zakończyć):
./tls_client
```

---

### Ocena 3.5 — Własne CA

Certyfikaty wygenerowane przez `create_certs.sh` są już podpisane przez własne CA (`certs/ca.crt`). Kod `tls_client` weryfikuje certyfikat serwera używając właśnie tego CA — demonstracja własnej infrastruktury PKI.

Weryfikacja ręczna:
```bash
# Test TLS z linii poleceń:
openssl s_client -connect localhost:4433 -CAfile certs/ca.crt

# Oczekiwane: "Verify return code: 0 (ok)"
```

---

### Ocena 4.0 — Mutual TLS

```bash
# Terminal 1 — serwer z wymaganiem certyfikatu klienta:
./tls_server --mutual

# Terminal 2 — klient z certyfikatem:
./tls_client --mutual "Uwierzytelniony klient"

# Test że serwer odrzuca klienta bez certyfikatu:
./tls_client "To się nie uda"   # ← powinno zakończyć się błędem handshake
```

---

### Ocena 4.5 — Klient QUIC

```bash
# Terminal 1 — uruchom serwer QUIC:
./quic_server

# Terminal 2 — połącz klientem QUIC:
./quic_client "Witaj przez QUIC!"

# Własny host/port:
./quic_client --host 127.0.0.1 --port 4434 "Test QUIC"
```

---

### Ocena 5.0 — Serwer QUIC

```bash
# Serwer na domyślnym porcie 4434:
./quic_server

# Serwer na innym porcie:
./quic_server --port 5500
```

---

## 10. Opis kluczowych funkcji OpenSSL

### Inicjalizacja kontekstu

| Funkcja | Opis |
|---------|------|
| `SSL_CTX_new(TLS_server_method())` | Tworzy kontekst SSL dla serwera TLS (dowolna wersja ≥ minimum) |
| `SSL_CTX_new(TLS_client_method())` | Tworzy kontekst SSL dla klienta TLS |
| `SSL_CTX_new(OSSL_QUIC_client_thread_method())` | Kontekst QUIC dla klienta z wątkiem I/O w tle |
| `SSL_CTX_new(OSSL_QUIC_server_method())` | Kontekst QUIC dla serwera |
| `SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION)` | Wymusza minimum TLS 1.2 |

### Certyfikaty i klucze

| Funkcja | Opis |
|---------|------|
| `SSL_CTX_use_certificate_chain_file(ctx, plik)` | Wczytuje certyfikat + łańcuch CA z pliku PEM |
| `SSL_CTX_use_PrivateKey_file(ctx, plik, SSL_FILETYPE_PEM)` | Wczytuje klucz prywatny z pliku PEM |
| `SSL_CTX_check_private_key(ctx)` | Sprawdza zgodność certyfikatu z kluczem |
| `SSL_CTX_load_verify_locations(ctx, plik, NULL)` | Wczytuje certyfikaty CA do weryfikacji |

### Weryfikacja

| Funkcja | Opis |
|---------|------|
| `SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL)` | Włącz weryfikację certyfikatu peer |
| `SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER \| SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL)` | mTLS: weryfikacja obowiązkowa |
| `SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL)` | Wyłącz weryfikację (serwer bez mTLS) |
| `SSL_get_verify_result(ssl)` | Pobiera wynik weryfikacji certyfikatu (X509_V_OK = 0) |
| `SSL_get_peer_certificate(ssl)` | Pobiera certyfikat drugiej strony |

### Sesja TLS

| Funkcja | Opis |
|---------|------|
| `SSL_new(ctx)` | Tworzy obiekt SSL dla pojedynczego połączenia |
| `SSL_set_fd(ssl, fd)` | Przypisuje deskryptor gniazda TCP do obiektu SSL |
| `SSL_set_tlsext_host_name(ssl, host)` | Ustawia SNI (Server Name Indication) |
| `SSL_connect(ssl)` | Inicjuje handshake TLS (klient) |
| `SSL_accept(ssl)` | Akceptuje handshake TLS (serwer) |
| `SSL_read(ssl, buf, n)` | Odczytuje odszyfrowane dane |
| `SSL_write(ssl, buf, n)` | Wysyła zaszyfrowane dane |
| `SSL_shutdown(ssl)` | Zamyka sesję TLS (wysyła close_notify) |
| `SSL_free(ssl)` | Zwalnia obiekt SSL |
| `SSL_get_cipher(ssl)` | Zwraca nazwę aktywnego szyfru |
| `SSL_get_version(ssl)` | Zwraca wersję protokołu (np. "TLSv1.3") |

### QUIC-specyficzne

| Funkcja | Opis |
|---------|------|
| `BIO_new_dgram(fd, BIO_NOCLOSE)` | Tworzy BIO dla gniazda UDP |
| `SSL_set_bio(ssl, rbio, wbio)` | Przypisuje BIO do obiektu SSL |
| `BIO_ADDR_new()` | Alokuje strukturę adresu QUIC |
| `BIO_ADDR_rawmake(addr, family, ip, iplen, port)` | Wypełnia adres |
| `SSL_set1_initial_peer_addr(ssl, addr)` | Ustawia adres serwera (wymagane dla klienta QUIC) |
| `SSL_set_alpn_protos(ssl, data, len)` | Ustawia ALPN po stronie klienta |
| `SSL_CTX_set_alpn_select_cb(ctx, cb, arg)` | Rejestruje callback wyboru ALPN po stronie serwera |
| `SSL_get0_alpn_selected(ssl, &data, &len)` | Pobiera wynegocjowany protokół ALPN |
| `SSL_listen(ssl)` | Inicjalizuje nasłuchiwanie QUIC na serwerze |
| `SSL_accept_connection(listener, flags)` | Akceptuje nowe połączenie QUIC |
| `SSL_do_handshake(ssl)` | Wykonuje handshake QUIC (po akceptacji) |

---

## 11. Diagramy przepływu

### TLS Handshake (TLS 1.3, jednostronny)

```
Klient                                          Serwer
  │                                               │
  │── ClientHello ──────────────────────────────>│
  │   (supported ciphers, TLS version, SNI)       │
  │                                               │
  │<── ServerHello ─────────────────────────────│
  │    Certificate (server.crt)                  │
  │    CertificateVerify                         │
  │    Finished                                  │
  │                                               │
  │── Finished ────────────────────────────────>│
  │                                               │
  │         Zaszyfrowana komunikacja (AES-256-GCM lub ChaCha20)
  │                                               │
  │── SSL_write("Witaj!") ─────────────────────>│
  │<── SSL_write("Witaj!") echo ────────────────│
  │                                               │
  │── close_notify ────────────────────────────>│
  │<── close_notify ────────────────────────────│
```

### Mutual TLS Handshake (TLS 1.3, dwustronny)

```
Klient                                          Serwer
  │                                               │
  │── ClientHello ──────────────────────────────>│
  │<── ServerHello + Certificate ───────────────│
  │<── CertificateRequest ──────────────────────│  ← żąda cert klienta
  │── Certificate (client.crt) ────────────────>│
  │── CertificateVerify ────────────────────────>│
  │── Finished ────────────────────────────────>│
  │<── Finished ────────────────────────────────│
  │         Obie strony uwierzytelnione          │
```

### QUIC Connection Setup

```
Klient (UDP)                                   Serwer (UDP)
  │                                               │
  │── Initial (ClientHello w QUIC packet) ──────>│
  │<── Initial (ServerHello + certs) ────────────│
  │<── Handshake (EncryptedExtensions) ──────────│
  │── Handshake (Finished) ─────────────────────>│
  │<── 1-RTT (STREAM frame: aplikacja) ──────────│
  │                                               │
  │         Aplikacja może już wysyłać dane      │
  │                                               │
  │── STREAM frame ("Hello QUIC!") ─────────────>│
  │<── STREAM frame echo ────────────────────────│
  │                                               │
  │── CONNECTION_CLOSE ─────────────────────────>│
```

---

## 12. Przykładowe wyjście programów

### TLS — serwer

```
[server] Listening on port 4433 (mutual=no)
[server] Connection from 127.0.0.1:54321
[server] TLS handshake OK — cipher: TLS_AES_256_GCM_SHA384, protocol: TLSv1.3
[server] Received (19 bytes): Witaj, serwer TLS!
[server] Client closed connection
```

### TLS — klient

```
[client] TCP connected to 127.0.0.1:4433
[client] TLS handshake OK — cipher: TLS_AES_256_GCM_SHA384, protocol: TLSv1.3
[client] Server cert subject: /C=PL/ST=Malopolska/L=Krakow/O=PUS Lab/CN=localhost
[client] Server cert issuer:  /C=PL/ST=Malopolska/L=Krakow/O=PUS Lab/CN=PUS Root CA
[client] Server certificate verified OK
[client] Sending: Witaj, serwer TLS!
[client] Echo: Witaj, serwer TLS!
[client] Connection closed
```

### TLS — serwer z Mutual TLS

```
[server] Mutual TLS enabled — client certificate required
[server] Listening on port 4433 (mutual=yes)
[server] Connection from 127.0.0.1:54322
[server] TLS handshake OK — cipher: TLS_AES_256_GCM_SHA384, protocol: TLSv1.3
[server] Client cert subject: /C=PL/ST=Malopolska/L=Krakow/O=PUS Lab/CN=client
[server] Received (22 bytes): Uwierzytelniony klient
```

### QUIC — serwer

```
[quic_server] Listening on UDP port 4434
[quic_server] Ready to accept QUIC connections
[quic_server] New connection — doing handshake...
[quic_server] Handshake OK
[quic_server] Received (21 bytes): Witaj przez QUIC!
[quic_server] Client closed stream
```

### QUIC — klient

```
[quic_client] Connecting to 127.0.0.1:4434 via QUIC...
[quic_client] QUIC connected — ALPN: pus-quic
[quic_client] Sending: Witaj przez QUIC!
[quic_client] Echo: Witaj przez QUIC!
[quic_client] Done
```

---

## 13. Rozwiązywanie problemów

### `error while loading shared libraries: libssl.so.3`

OpenSSL 3.5 nie jest w standardowej ścieżce bibliotek:
```bash
export LD_LIBRARY_PATH=/usr/local/openssl35/lib:$LD_LIBRARY_PATH
# lub na stałe:
echo "/usr/local/openssl35/lib" | sudo tee /etc/ld.so.conf.d/openssl35.conf
sudo ldconfig
```

### `SSL_CTX_new(OSSL_QUIC_server_method) failed`

Zainstalowana wersja OpenSSL nie obsługuje QUIC. Wymagany jest OpenSSL 3.5 skompilowany z `enable-quic`. Sprawdzenie:
```bash
openssl version -a   # powinna być 3.5.x
nm -D /usr/lib/libssl.so | grep OSSL_QUIC_server_method
```

### `Failed to load server certificate`

Program szukuje pliku `certs/server.crt` względem bieżącego katalogu. Należy uruchamiać z katalogu `projekt2/`:
```bash
cd projekt2
./tls_server   # nie: ./projekt2/tls_server
```

### `bind: Address already in use`

Poprzedni proces jeszcze działa lub port jest zajęty:
```bash
# Sprawdzenie:
ss -tulnp | grep 4433

# Zabicie poprzedniego procesu:
pkill tls_server
pkill quic_server
```

### TLS handshake failed — klient bez `--mutual`

Serwer uruchomiony z `--mutual` odrzuca klientów bez certyfikatu — to prawidłowe zachowanie. Rozwiązanie:
```bash
./tls_client --mutual "wiadomość"
```

### `openssl verify` zgłasza błąd SAN

Jeśli certyfikat serwera nie zawiera `subjectAltName` dla `localhost`, nowoczesne implementacje TLS odrzucają go. Skrypt `create_certs.sh` dodaje SAN automatycznie przez sekcję `[alt_names]` w `openssl.cnf`.

### Błąd `SSL_select_next_proto` — niezgodność ALPN

Klient i serwer QUIC muszą używać tego samego identyfikatora ALPN. W projekcie jest to `"pus-quic"` po obu stronach. Jeśli modyfikujesz kod, upewnij się że identyfikatory są identyczne.
