// quic_client.cpp — QUIC client using OpenSSL 3.5 QUIC API
// Grade: 4.5
//
// Usage:
//   ./quic_client [--host HOST] [--port PORT] [message...]
//
// Defaults: host=127.0.0.1, port=4434
//
// Build:  g++ -std=c++17 -Wall -o quic_client quic_client.cpp -lssl -lcrypto
//
// Requires OpenSSL 3.5+ with QUIC support.

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/quic.h>  // OSSL_QUIC_client_thread_method, BIO_ADDR, etc.
#include <openssl/bio.h>

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

static const char *CA_CERT      = "certs/ca.crt";
static const int   DEFAULT_PORT = 4434;
static const int   BUF_SIZE     = 4096;

// ALPN protocol identifier — must match the server
static const unsigned char ALPN_PROTO[]  = "\x08pus-quic";  // length-prefixed: 8 bytes + "pus-quic"
static const unsigned int  ALPN_PROTO_LEN = sizeof(ALPN_PROTO) - 1;  // exclude null terminator

static void die_ssl(const char *msg) {
    fprintf(stderr, "%s\n", msg);
    ERR_print_errors_fp(stderr);
    exit(EXIT_FAILURE);
}

static void die(const char *msg) {
    perror(msg);
    exit(EXIT_FAILURE);
}

int main(int argc, char *argv[]) {
    std::string host = "127.0.0.1";
    int port = DEFAULT_PORT;
    std::vector<std::string> messages;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--host" && i + 1 < argc)
            host = argv[++i];
        else if (arg == "--port" && i + 1 < argc)
            port = std::stoi(argv[++i]);
        else
            messages.push_back(arg);
    }

    if (messages.empty())
        messages.push_back("Hello from QUIC client!");

    // --- SSL_CTX setup ---
    // OSSL_QUIC_client_thread_method: QUIC with background I/O thread (non-blocking friendly)
    SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_client_thread_method());
    if (!ctx) die_ssl("SSL_CTX_new(OSSL_QUIC_client_thread_method) failed");

    // Verify server certificate
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
    if (SSL_CTX_load_verify_locations(ctx, CA_CERT, nullptr) != 1)
        die_ssl("Failed to load CA certificate");

    // --- UDP socket ---
    int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0) die("socket(SOCK_DGRAM)");

    // Resolve server address
    struct addrinfo hints{}, *res = nullptr;
    hints.ai_family   = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    std::string port_str = std::to_string(port);
    if (getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res) != 0)
        die("getaddrinfo");

    auto *server_addr = reinterpret_cast<sockaddr_in *>(res->ai_addr);

    // --- BIO (datagram) ---
    BIO *bio = BIO_new_dgram(fd, BIO_NOCLOSE);
    if (!bio) die_ssl("BIO_new_dgram failed");

    // --- SSL object ---
    SSL *ssl = SSL_new(ctx);
    if (!ssl) die_ssl("SSL_new failed");

    SSL_set_bio(ssl, bio, bio);

    // Set ALPN protocol
    if (SSL_set_alpn_protos(ssl, ALPN_PROTO, ALPN_PROTO_LEN) != 0)
        die_ssl("SSL_set_alpn_protos failed");

    // Set peer address (required for QUIC)
    BIO_ADDR *peer_addr = BIO_ADDR_new();
    if (!peer_addr) die_ssl("BIO_ADDR_new failed");

    BIO_ADDR_rawmake(peer_addr, AF_INET,
                     &server_addr->sin_addr, sizeof(server_addr->sin_addr),
                     server_addr->sin_port);  // already in network byte order from getaddrinfo
    freeaddrinfo(res);

    if (SSL_set1_initial_peer_addr(ssl, peer_addr) != 1)
        die_ssl("SSL_set1_initial_peer_addr failed");
    BIO_ADDR_free(peer_addr);

    // Set SNI hostname
    SSL_set_tlsext_host_name(ssl, host.c_str());

    printf("[quic_client] Connecting to %s:%d via QUIC...\n", host.c_str(), port);

    // --- QUIC handshake ---
    if (SSL_connect(ssl) != 1)
        die_ssl("QUIC handshake (SSL_connect) failed");

    printf("[quic_client] QUIC connected — ALPN: ");
    const unsigned char *alpn_out = nullptr;
    unsigned int alpn_out_len = 0;
    SSL_get0_alpn_selected(ssl, &alpn_out, &alpn_out_len);
    if (alpn_out_len > 0)
        printf("%.*s\n", (int)alpn_out_len, (const char *)alpn_out);
    else
        printf("(none)\n");

    // --- Send / receive ---
    char rbuf[BUF_SIZE];
    for (const auto &msg : messages) {
        printf("[quic_client] Sending: %s\n", msg.c_str());
        if (SSL_write(ssl, msg.c_str(), static_cast<int>(msg.size())) <= 0)
            die_ssl("SSL_write failed");

        int n = SSL_read(ssl, rbuf, sizeof(rbuf) - 1);
        if (n <= 0) {
            int err = SSL_get_error(ssl, n);
            if (err == SSL_ERROR_ZERO_RETURN)
                printf("[quic_client] Server closed stream\n");
            else
                fprintf(stderr, "[quic_client] SSL_read error: %d\n", err);
            break;
        }
        rbuf[n] = '\0';
        printf("[quic_client] Echo: %s\n", rbuf);
    }

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(fd);
    SSL_CTX_free(ctx);
    printf("[quic_client] Done\n");
    return 0;
}
