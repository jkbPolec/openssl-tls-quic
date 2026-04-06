// quic_server.cpp — QUIC echo server using OpenSSL 3.5 QUIC API
// Grade: 5.0
//
// Usage:
//   ./quic_server [--port PORT]
//
// Defaults: port=4434
//
// Build:  g++ -std=c++17 -Wall -o quic_server quic_server.cpp -lssl -lcrypto
//
// Requires OpenSSL 3.5+ with QUIC server support.

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/quic.h>
#include <openssl/bio.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

static const char *SERVER_CERT  = "certs/server.crt";
static const char *SERVER_KEY   = "certs/server.key";
static const int   DEFAULT_PORT = 4434;
static const int   BUF_SIZE     = 4096;

// ALPN protocol identifier — must match what the client sends
static const unsigned char ALPN_PROTO_ID[] = "pus-quic";  // without length prefix
static const unsigned int  ALPN_PROTO_LEN  = 8;           // strlen("pus-quic")

static void die_ssl(const char *msg) {
    fprintf(stderr, "%s\n", msg);
    ERR_print_errors_fp(stderr);
    exit(EXIT_FAILURE);
}

static void die(const char *msg) {
    perror(msg);
    exit(EXIT_FAILURE);
}

// ALPN selection callback: accept only our protocol
static int alpn_select_cb(SSL * /*ssl*/,
                          const unsigned char **out, unsigned char *outlen,
                          const unsigned char *in,  unsigned int inlen,
                          void * /*arg*/)
{
    // SSL_select_next_proto implements the ALPN matching logic
    if (SSL_select_next_proto(
            const_cast<unsigned char **>(out), outlen,
            ALPN_PROTO_ID, ALPN_PROTO_LEN,
            in, inlen) == OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_OK;

    return SSL_TLSEXT_ERR_NOACK;
}

static SSL_CTX *create_ctx() {
    SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_server_method());
    if (!ctx) die_ssl("SSL_CTX_new(OSSL_QUIC_server_method) failed");

    if (SSL_CTX_use_certificate_chain_file(ctx, SERVER_CERT) != 1)
        die_ssl("Failed to load server certificate");

    if (SSL_CTX_use_PrivateKey_file(ctx, SERVER_KEY, SSL_FILETYPE_PEM) != 1)
        die_ssl("Failed to load server private key");

    if (SSL_CTX_check_private_key(ctx) != 1)
        die_ssl("Server certificate and private key do not match");

    // Register ALPN callback — required for QUIC
    SSL_CTX_set_alpn_select_cb(ctx, alpn_select_cb, nullptr);

    return ctx;
}

// Handle a single accepted QUIC connection (blocking echo loop)
static void handle_connection(SSL *conn) {
    printf("[quic_server] New connection — doing handshake...\n");

    if (SSL_do_handshake(conn) != 1) {
        fprintf(stderr, "[quic_server] Handshake failed\n");
        ERR_print_errors_fp(stderr);
        SSL_free(conn);
        return;
    }

    printf("[quic_server] Handshake OK\n");

    char buf[BUF_SIZE];
    while (true) {
        int n = SSL_read(conn, buf, sizeof(buf) - 1);
        if (n <= 0) {
            int err = SSL_get_error(conn, n);
            if (err == SSL_ERROR_ZERO_RETURN)
                printf("[quic_server] Client closed stream\n");
            else
                fprintf(stderr, "[quic_server] SSL_read error: %d\n", err);
            break;
        }
        buf[n] = '\0';
        printf("[quic_server] Received (%d bytes): %s\n", n, buf);

        if (SSL_write(conn, buf, n) <= 0) {
            fprintf(stderr, "[quic_server] SSL_write failed\n");
            ERR_print_errors_fp(stderr);
            break;
        }
    }

    SSL_shutdown(conn);
    SSL_free(conn);
}

int main(int argc, char *argv[]) {
    int port = DEFAULT_PORT;

    for (int i = 1; i < argc; ++i) {
        if (std::string(argv[i]) == "--port" && i + 1 < argc)
            port = std::stoi(argv[++i]);
    }

    SSL_CTX *ctx = create_ctx();

    // Create UDP socket for QUIC
    int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0) die("socket(SOCK_DGRAM)");

    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port        = htons(static_cast<uint16_t>(port));

    if (bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) < 0)
        die("bind");

    printf("[quic_server] Listening on UDP port %d\n", port);

    // Wrap UDP socket in a BIO
    BIO *bio = BIO_new_dgram(fd, BIO_NOCLOSE);
    if (!bio) die_ssl("BIO_new_dgram failed");

    // Create the QUIC listener SSL object
    SSL *listener = SSL_new(ctx);
    if (!listener) die_ssl("SSL_new (listener) failed");

    SSL_set_bio(listener, bio, bio);

    // SSL_listen: initialise QUIC server-side listener
    if (SSL_listen(listener) != 1)
        die_ssl("SSL_listen failed");

    printf("[quic_server] Ready to accept QUIC connections\n");

    // Accept loop (single-threaded; one connection at a time)
    while (true) {
        // SSL_accept_connection blocks until a new QUIC connection arrives
        SSL *conn = SSL_accept_connection(listener, 0);
        if (!conn) {
            fprintf(stderr, "[quic_server] SSL_accept_connection failed\n");
            ERR_print_errors_fp(stderr);
            continue;
        }
        handle_connection(conn);
    }

    SSL_free(listener);
    close(fd);
    SSL_CTX_free(ctx);
    return 0;
}
