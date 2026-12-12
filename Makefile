# Gasket — Copyright 2026 Zarqnix Private Limited — SPDX-License-Identifier: Apache-2.0

CC      = clang
CFLAGS  = -std=c11 -Wall -Wextra -O2
LDFLAGS ?=
LDLIBS  = -framework Security -framework CoreFoundation

BIN  := gasket
SRCS := src/main.c src/sandbox.c src/recorder.c src/receipt.c
OBJS := $(SRCS:.c=.o)
HDRS := src/gasket.h

.PHONY: all clean check release

DIST      := dist
MACOS_MIN := 13.0
ARCHS     := -arch arm64 -arch x86_64

all: $(BIN)

$(BIN): $(OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(OBJS) $(LDLIBS)

src/%.o: src/%.c $(HDRS)
	$(CC) $(CFLAGS) -c -o $@ $<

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
	rm -f $(BIN) $(OBJS)
	rm -rf $(DIST)
