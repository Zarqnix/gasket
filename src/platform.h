/*
 * Gasket: the local sandbox and flight recorder for AI coding agents.
 * Copyright 2026 Zarqnix Private Limited
 * SPDX-License-Identifier: Apache-2.0
 *
 * The operating-system sandbox behind `gasket run`.
 *   macOS: Seatbelt through /usr/bin/sandbox-exec (platform_macos.c).
 *   Linux: Landlock plus user, mount, PID and network namespaces
 *          (platform_linux.c).
 * sandbox.c owns everything that is the same on both: environment
 * scrubbing, the terminal, the recorder and the receipt.
 */
#ifndef GASKET_PLATFORM_H
#define GASKET_PLATFORM_H

#include "gasket.h"

#include <limits.h>
#include <stdint.h>

typedef struct {
    const gasket_run_opts *opts;
    char project[PATH_MAX];     /* resolved working directory */
    char home_ssh[PATH_MAX];    /* resolved ~/.ssh (may not exist) */
    char home_aws[PATH_MAX];    /* resolved ~/.aws (may not exist) */
    char home_gasket[PATH_MAX]; /* resolved ~/.gasket (may not exist) */
    void *impl;                 /* platform state */
} gasket_sandbox;

/* Default TMPDIR inside the sandbox. Valid after gasket_platform_prepare(). */
const char *gasket_platform_tmpdir(void);

/* Prepare the sandbox and describe the active policy in policy (it is hashed
 * into the receipt). Prints a message and returns -1 on failure. */
int gasket_platform_prepare(gasket_sandbox *sb, char *policy, size_t cap);

/* In the forked child: enter the sandbox and execute argv with env.
 * Never returns; exits with GASKET_EXIT_SANDBOX on failure. */
void gasket_platform_exec(gasket_sandbox *sb, char *const argv[], char *const env[]);

/* In the parent, after the run: remove temporary files. */
void gasket_platform_cleanup(gasket_sandbox *sb);

/* Watch the operating system's own log of refusals for this run. Start
 * before the command, stop after it ends. Stop returns the number of
 * refusals and sets *lines (free each and the array), or returns -1 when the
 * log is not available. */
void gasket_platform_watch_start(gasket_sandbox *sb);
long gasket_platform_watch_stop(gasket_sandbox *sb, char ***lines);

/* A trusted git binary (PATH is not used: it may lead into the project). */
int gasket_platform_find_git(char out[PATH_MAX]);

/* In a forked child: execute git (argv[0] is the git path) under a read-only
 * sandbox that cannot write, use the network or start other programs.
 * Never returns. */
void gasket_platform_exec_git(const char *project, char *const argv[], char *const env[]);

/* 32 random bits from the operating system (arc4random on macOS,
 * getrandom on Linux: glibc before 2.36 has no arc4random). */
uint32_t gasket_platform_random32(void);

#endif /* GASKET_PLATFORM_H */
