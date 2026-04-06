CXX      := g++
CXXFLAGS := -std=c++17 -Wall -Wextra -O2
LDFLAGS  := -lssl -lcrypto

# Try to detect OpenSSL 3.5 via pkg-config; fall back to system default
OPENSSL_FLAGS := $(shell pkg-config --cflags --libs openssl 2>/dev/null)
ifneq ($(OPENSSL_FLAGS),)
    CXXFLAGS += $(shell pkg-config --cflags openssl 2>/dev/null)
    LDFLAGS  := $(shell pkg-config --libs   openssl 2>/dev/null)
endif

SRCDIR  := src
BINDIR  := .

TARGETS := tls_server tls_client quic_client quic_server

.PHONY: all clean certs

all: $(TARGETS)

tls_server: $(SRCDIR)/tls_server.cpp
	$(CXX) $(CXXFLAGS) -o $@ $< $(LDFLAGS)

tls_client: $(SRCDIR)/tls_client.cpp
	$(CXX) $(CXXFLAGS) -o $@ $< $(LDFLAGS)

quic_client: $(SRCDIR)/quic_client.cpp
	$(CXX) $(CXXFLAGS) -o $@ $< $(LDFLAGS)

quic_server: $(SRCDIR)/quic_server.cpp
	$(CXX) $(CXXFLAGS) -o $@ $< $(LDFLAGS)

# Shortcut: generate all certificates
certs:
	cd certs && bash create_certs.sh

clean:
	rm -f $(TARGETS)
	rm -f certs/ca.key certs/ca.crt \
	      certs/server.key certs/server.csr certs/server.crt \
	      certs/client.key certs/client.csr certs/client.crt \
	      certs/index.txt certs/index.txt.attr certs/serial certs/.rand
