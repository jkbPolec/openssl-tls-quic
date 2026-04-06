// tls_server.cpp — TLS echo server
// Grades: 3.0 (TLS), 3.5 (CA-signed certs), 4.0 (mutual TLS with --mutual flag)
//
// Usage:
//   ./tls_server [--mutual] [--port PORT]
//
// Defaults: port=4433, certs relative to working directory
//
// Build:  g++ -std=c++17 -Wall -o tls_server tls_server.cpp -lssl -lcrypto

#include <openssl/ssl.h>
#include <openssl/err.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

static const char *SERVER_CERT = "certs/server.crt";
static const char *SERVER_KEY  = "certs/server.key";
static const char *CA_CERT     = "certs/ca.crt";
static const int   DEFAULT_PORT = 4433;
static const int   BUF_SIZE     = 4096;

static void die_ssl(const char *msg) {
    fprintf(stderr, "%s\n", msg);
    ERR_print_errors_fp(stderr);
    exit(EXIT_FAILURE);
}

static void die(const char *msg) {
    perror(msg);
    exit(EXIT_FAILURE);
}

static SSL_CTX *create_ctx(bool mutual) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) die_ssl("SSL_CTX_new failed");

    // Require TLS 1.2 or higher
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);

    // Load server certificate chain (includes intermediate certs if any)
    if (SSL_CTX_use_certificate_chain_file(ctx, SERVER_CERT) != 1)
        die_ssl("Failed to load server certificate");

    // Load server private key
    if (SSL_CTX_use_PrivateKey_file(ctx, SERVER_KEY, SSL_FILETYPE_PEM) != 1)
        die_ssl("Failed to load server private key");

    // Verify that cert and key match
    if (SSL_CTX_check_private_key(ctx) != 1)
        die_ssl("Server certificate and private key do not match");

    // Load CA certificate for client cert verification
    if (SSL_CTX_load_verify_locations(ctx, CA_CERT, nullptr) != 1)
        die_ssl("Failed to load CA certificate");

    if (mutual) {
        // Grade 4.0: require the client to present a valid certificate
        SSL_CTX_set_verify(ctx,
            SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
            nullptr);
        printf("[server] Mutual TLS enabled — client certificate required\n");
    } else {
        // Grade 3.0 / 3.5: server authenticates itself only
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
    }

    return ctx;
}

static void handle_client(SSL *ssl, int client_fd) {
    if (SSL_accept(ssl) != 1) {
        fprintf(stderr, "[server] TLS handshake failed\n");
        ERR_print_errors_fp(stderr);
        return;
    }

    printf("[server] TLS handshake OK — cipher: %s, protocol: %s\n",
           SSL_get_cipher(ssl),
           SSL_get_version(ssl));

    // Print peer certificate info if available
    X509 *peer = SSL_get_peer_certificate(ssl);
    if (peer) {
        char buf[256];
        X509_NAME_oneline(X509_get_subject_name(peer), buf, sizeof(buf));
        printf("[server] Client cert subject: %s\n", buf);
        X509_free(peer);
    }

    // Echo loop
    char rbuf[BUF_SIZE];
    while (true) {
        int n = SSL_read(ssl, rbuf, sizeof(rbuf) - 1);
        if (n <= 0) {
            int err = SSL_get_error(ssl, n);
            if (err == SSL_ERROR_ZERO_RETURN)
                printf("[server] Client closed connection\n");
            else
                fprintf(stderr, "[server] SSL_read error: %d\n", err);
            break;
        }
        rbuf[n] = '\0';
        printf("[server] Received (%d bytes): %s\n", n, rbuf);

        // Echo back
        if (SSL_write(ssl, rbuf, n) <= 0) {
            fprintf(stderr, "[server] SSL_write failed\n");
            ERR_print_errors_fp(stderr);
            break;
        }
    }

    SSL_shutdown(ssl);
    (void)client_fd;
}

int main(int argc, char *argv[]) {
    bool mutual = false;
    int port = DEFAULT_PORT;

    for (int i = 1; i < argc; ++i) {
        if (std::string(argv[i]) == "--mutual")
            mutual = true;
        else if (std::string(argv[i]) == "--port" && i + 1 < argc)
            port = std::stoi(argv[++i]);
    }

    // Create and configure SSL context
    SSL_CTX *ctx = create_ctx(mutual);

    // Create TCP listening socket
    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) die("socket");

    int opt = 1;
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port        = htons(static_cast<uint16_t>(port));

    if (bind(listen_fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) < 0)
        die("bind");

    if (listen(listen_fd, 10) < 0) die("listen");

    printf("[server] Listening on port %d (mutual=%s)\n",
           port, mutual ? "yes" : "no");

    while (true) {
        sockaddr_in client_addr{};
        socklen_t client_len = sizeof(client_addr);

        int client_fd = accept(listen_fd,
                               reinterpret_cast<sockaddr *>(&client_addr),
                               &client_len);
        if (client_fd < 0) {
            perror("[server] accept");
            continue;
        }

        char ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &client_addr.sin_addr, ip, sizeof(ip));
        printf("[server] Connection from %s:%d\n", ip, ntohs(client_addr.sin_port));

        SSL *ssl = SSL_new(ctx);
        SSL_set_fd(ssl, client_fd);

        handle_client(ssl, client_fd);

        SSL_free(ssl);
        close(client_fd);
    }

    close(listen_fd);
    SSL_CTX_free(ctx);
    return 0;
}
