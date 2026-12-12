/*
 * Gasket — the local sandbox and flight recorder for AI coding agents.
 * Copyright 2026 Zarqnix Private Limited
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef GASKET_H
#define GASKET_H

#include <signal.h>
#include <stddef.h>

#define GASKET_VERSION "0.1.1"

/* Exit codes used by the CLI. */
enum {
    GASKET_EXIT_OK = 0,
    GASKET_EXIT_INVALID = 1,        /* verify: tampered or invalid receipt */
    GASKET_EXIT_USAGE = 2,          /* bad command-line usage */
    GASKET_EXIT_UNIMPLEMENTED = 70, /* feature lands in a later milestone */
    GASKET_EXIT_SANDBOX = 71        /* sandbox could not be set up */
};

#define GASKET_MAX_ALLOW_ENV 64
#define GASKET_MAX_ALLOW_PATH 32
#define GASKET_RECEIPT_FILE "gasket_receipt.json"

/* Parsed options for `gasket run`. */
typedef struct {
    const char *allow_env[GASKET_MAX_ALLOW_ENV]; /* --allow-env NAME (repeatable) */
    size_t allow_env_count;
    int allow_net;                               /* --allow-net */
    char *allow_path[GASKET_MAX_ALLOW_PATH];     /* --allow-path DIR (resolved, repeatable) */
    size_t allow_path_count;
    int pty;                                     /* 1 --pty, 0 --no-pty, -1 auto */
    char *const *argv;                           /* command after `--`, NULL-terminated */
    int argc;
} gasket_run_opts;

/* sandbox.c — OS-level containment (milestone 2). */
int gasket_sandbox_run(const gasket_run_opts *opts);
int gasket_env_is_sensitive(const char *name, size_t len);
const char *gasket_profile_text(const gasket_run_opts *opts, char *buf, size_t cap);
const char *gasket_git_profile(const char *git, const char *project, char *buf, size_t cap);

/* What a finished run produced; feeds the signed receipt. */
typedef struct {
    char run_id[64];
    char record_path[1024];
    char policy_sha256[65];   /* active Seatbelt policy incl. parameters */
    char command_sha256[65];  /* argv, NUL-separated */
    char diff_sha256[65];     /* canonical workspace change list */
    char options_sha256[65];  /* allow_net, allow_env[], allow_path[], pty mode */
    int pty;                  /* run used a pseudo-terminal */
    int exit_code;
    size_t violation_count;
} gasket_run_result;

/* recorder.c — local flight recorder (milestone 3). */
typedef struct gasket_recorder gasket_recorder;
gasket_recorder *gasket_recorder_begin(const gasket_run_opts *opts, const char *project,
                                       size_t env_stripped, const char *policy_text);
void gasket_recorder_pump(gasket_recorder *r, int out_fd, int err_fd);
int gasket_recorder_end(gasket_recorder *r, int exit_code, const gasket_run_result **result);
void gasket_recorder_free(gasket_recorder *r);
void gasket_recorder_pump_pty(gasket_recorder *r, int master_fd);
extern volatile sig_atomic_t gasket_winch_pending;
void gasket_sha256_hex(const void *data, size_t len, char out[65]);
void gasket_options_sha256(const gasket_run_opts *opts, int pty, char out[65]);

/* receipt.c — signed receipts and offline verification (milestone 4). */
int gasket_receipt_verify(const char *path);
int gasket_receipt_write(const char *project, const gasket_run_opts *opts,
                         const gasket_run_result *res);
int gasket_keys_dir(char out[1024]);

#endif /* GASKET_H */
