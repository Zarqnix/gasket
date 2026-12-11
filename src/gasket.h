/*
 * Gasket — the local sandbox and flight recorder for AI coding agents.
 * Copyright 2026 Zarqnix Private Limited
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef GASKET_H
#define GASKET_H

#include <stddef.h>

#define GASKET_VERSION "0.1.0-dev"

/* Exit codes used by the CLI. */
enum {
    GASKET_EXIT_OK = 0,
    GASKET_EXIT_INVALID = 1,        /* verify: tampered or invalid receipt */
    GASKET_EXIT_USAGE = 2,          /* bad command-line usage */
    GASKET_EXIT_UNIMPLEMENTED = 70, /* feature lands in a later milestone */
    GASKET_EXIT_SANDBOX = 71        /* sandbox could not be set up */
};

#define GASKET_MAX_ALLOW_ENV 64

/* Parsed options for `gasket run`. */
typedef struct {
    const char *allow_env[GASKET_MAX_ALLOW_ENV]; /* --allow-env NAME (repeatable) */
    size_t allow_env_count;
    int allow_net;                               /* --allow-net */
    char *const *argv;                           /* command after `--`, NULL-terminated */
    int argc;
} gasket_run_opts;

/* sandbox.c — OS-level containment (milestone 2). */
int gasket_sandbox_run(const gasket_run_opts *opts);
int gasket_env_is_sensitive(const char *name, size_t len);
const char *gasket_profile_text(int allow_net, char *buf, size_t cap);

/* recorder.c — local flight recorder (milestone 3). */
int gasket_recorder_available(void);

/* receipt.c — signed receipts and offline verification (milestone 4). */
int gasket_receipt_verify(const char *path);

#endif /* GASKET_H */
