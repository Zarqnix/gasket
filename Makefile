# Gasket — Copyright 2026 Zarqnix Private Limited — SPDX-License-Identifier: Apache-2.0

CC      = clang
CFLAGS  = -std=c11 -Wall -Wextra -O2
LDFLAGS ?=

UNAME_S := $(shell uname -s)
BIN  := gasket
SRCS := src/main.c src/sandbox.c src/recorder.c src/receipt.c
HDRS := src/gasket.h src/platform.h src/crypto.h

ifeq ($(UNAME_S),Linux)
# Linux: Landlock and namespaces, the system OpenSSL 3 libcrypto.
SRCS    += src/platform_linux.c src/crypto_openssl.c
CPPFLAGS += -D_GNU_SOURCE
LDLIBS  = -lcrypto -lutil
else
SRCS    += src/platform_macos.c src/crypto_apple.c
LDLIBS  = -framework Security -framework CoreFoundation
endif
OBJS := $(SRCS:.c=.o)

.PHONY: all clean check release

DIST      := dist
MACOS_MIN := 13.0
ARCHS     := -arch arm64 -arch x86_64

all: $(BIN)

$(BIN): $(OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(OBJS) $(LDLIBS)

src/%.o: src/%.c $(HDRS)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

check: $(BIN)
	./tests/selfcheck.sh

# Universal (arm64 + x86_64) release binary, tarball and checksum.
release: $(SRCS) $(HDRS)
	rm -rf $(DIST) && mkdir -p $(DIST)
	$(CC) $(CFLAGS) $(ARCHS) -mmacosx-version-min=$(MACOS_MIN) -o $(DIST)/gasket $(SRCS) $(LDLIBS)
	lipo -info $(DIST)/gasket
	tar --uid 0 --gid 0 --uname root --gname wheel -C $(DIST) -czf $(DIST)/gasket-macos-universal.tar.gz gasket
	cd $(DIST) && shasum -a 256 gasket-macos-universal.tar.gz > gasket-macos-universal.tar.gz.sha256
	cat $(DIST)/gasket-macos-universal.tar.gz.sha256

clean:
	rm -f $(BIN) src/*.o
	rm -rf $(DIST)
