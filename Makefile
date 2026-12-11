# Gasket — Copyright 2026 Zarqnix Private Limited — SPDX-License-Identifier: Apache-2.0

CC      = clang
CFLAGS  = -std=c11 -Wall -Wextra -O2
LDFLAGS ?=
LDLIBS  = -framework Security -framework CoreFoundation

BIN  := gasket
SRCS := src/main.c src/sandbox.c src/recorder.c src/receipt.c
OBJS := $(SRCS:.c=.o)
HDRS := src/gasket.h

.PHONY: all clean check

all: $(BIN)

$(BIN): $(OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(OBJS) $(LDLIBS)

src/%.o: src/%.c $(HDRS)
	$(CC) $(CFLAGS) -c -o $@ $<

check: $(BIN)
	./tests/selfcheck.sh

clean:
	rm -f $(BIN) $(OBJS)
