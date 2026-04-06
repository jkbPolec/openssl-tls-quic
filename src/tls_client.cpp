// tls_client.cpp — TLS client
// Grades: 3.0 (TLS), 3.5 (CA-signed certs), 4.0 (mutual TLS with --mutual flag)
//
// Usage:
//   ./tls_client [--mutual] [--host HOST] [--port PORT] [message...]
//
// If no message is provided, reads lines from stdin interactively.
// Defaults: host=127.0.0.1, port=4433
//
// Build:  g++ -std=c++17 -Wall -o tls_client tls_client.cpp -lssl -lcrypto

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>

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

static const char *CA_CERT     = "certs/ca.crt";
static const char *CLIENT_CERT = "certs/client.crt";
static const char *CLIENT_KEY  = "certs/client.key";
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
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) die_ssl("SSL_CTX_new failed");

    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);

    // Always verify the server certificate
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);

    // Load CA certificate to verify the server's cert
    if (SSL_CTX_load_verify_locations(ctx, CA_CERT, nullptr) != 1)
        die_ssl("Failed to load CA certificate");

    if (mutual) {
        // Grade 4.0: present our own client certificate to the server
        if (SSL_CTX_use_certificate_chain_file(ctx, CLIENT_CERT) != 1)
            die_ssl("Failed to load client certificate");
        if (SSL_CTX_use_PrivateKey_file(ctx, CLIENT_KEY, SSL_FILETYPE_PEM) != 1)
            die_ssl("Failed to load client private key");
        if (SSL_CTX_check_private_key(ctx) != 1)
            die_ssl("Client certificate and private key do not match");
        printf("[client] Mutual TLS enabled — presenting client certificate\n");
    }

    return ctx;
}

static void print_server_cert(SSL *ssl) {
    X509 *cert = SSL_get_peer_certificate(ssl);
    if (!cert) {
        printf("[client] No server certificate received\n");
        return;
    }
    char buf[256];
    X509_NAME_oneline(X509_get_subject_name(cert), buf, sizeof(buf));
    printf("[client] Server cert subject: %s\n", buf);
    X509_NAME_oneline(X509_get_issuer_name(cert), buf, sizeof(buf));
    printf("[client] Server cert issuer:  %s\n", buf);
    X509_free(cert);

    long verify_result = SSL_get_verify_result(ssl);
    if (verify_result == X509_V_OK)
        printf("[client] Server certificate verified OK\n");
    else
        printf("[client] Server certificate verification FAILED: %s\n",
               X509_verify_cert_error_string(verify_result));
}

int main(int argc, char *argv[]) {
    bool mutual = false;
    std::string host = "127.0.0.1";
    int port = DEFAULT_PORT;
    std::vector<std::string> messages;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--mutual")
            mutual = true;
        else if (arg == "--host" && i + 1 < argc)
            host = argv[++i];
        else if (arg == "--port" && i + 1 < argc)
            port = std::stoi(argv[++i]);
        else
            messages.push_back(arg);
    }

    SSL_CTX *ctx = create_ctx(mutual);

    // Resolve host and connect
    struct addrinfo hints{}, *res = nullptr;
    hints.ai_family   = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    std::string port_str = std::to_string(port);
    if (getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res) != 0)
        die("getaddrinfo");

    int sock_fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (sock_fd < 0) die("socket");

    if (connect(sock_fd, res->ai_addr, res->ai_addrlen) < 0) die("connect");
    freeaddrinfo(res);

    printf("[client] TCP connected to %s:%d\n", host.c_str(), port);

    // TLS handshake
    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, sock_fd);
    // Set SNI hostname
    SSL_set_tlsext_host_name(ssl, host.c_str());

    if (SSL_connect(ssl) != 1)
        die_ssl("TLS handshake failed");

    printf("[client] TLS handshake OK — cipher: %s, protocol: %s\n",
           SSL_get_cipher(ssl),
           SSL_get_version(ssl));
    print_server_cert(ssl);

    char rbuf[BUF_SIZE];

    if (!messages.empty()) {
        // Send each message argument then read response
        for (const auto &msg : messages) {
            printf("[client] Sending: %s\n", msg.c_str());
            if (SSL_write(ssl, msg.c_str(), static_cast<int>(msg.size())) <= 0)
                die_ssl("SSL_write failed");

            int n = SSL_read(ssl, rbuf, sizeof(rbuf) - 1);
            if (n <= 0) {
                fprintf(stderr, "[client] SSL_read failed\n");
                break;
            }
            rbuf[n] = '\0';
            printf("[client] Echo: %s\n", rbuf);
        }
    } else {
        // Interactive mode: read from stdin
        printf("[client] Interactive mode — type messages (Ctrl-D to quit):\n");
        char line[BUF_SIZE];
        while (fgets(line, sizeof(line), stdin)) {
            int len = static_cast<int>(strnlen(line, sizeof(line)));
            if (SSL_write(ssl, line, len) <= 0) {
                die_ssl("SSL_write failed");
            }
            int n = SSL_read(ssl, rbuf, sizeof(rbuf) - 1);
            if (n <= 0) break;
            rbuf[n] = '\0';
            printf("[client] Echo: %s", rbuf);
        }
    }

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(sock_fd);
    SSL_CTX_free(ctx);
    printf("[client] Connection closed\n");
    return 0;
}
