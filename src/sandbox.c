/*
 * Gasket — the local sandbox and flight recorder for AI coding agents.
 * Copyright 2026 Zarqnix Private Limited
 * SPDX-License-Identifier: Apache-2.0
 *
 * sandbox.c — OS-level containment: environment scrubbing, a strict
 * (deny default) Seatbelt profile and launch via /usr/bin/sandbox-exec.
 * Implemented in milestone 2 (Days 3–6).
 */
#include "gasket.h"

#include <stdio.h>

int gasket_sandbox_run(const gasket_run_opts *opts)
{
    (void)opts;
    /* Refuse rather than run the command uncontained. */
    fputs("gasket: run: sandbox not implemented yet (milestone 2); refusing to run unsandboxed\n",
          stderr);
    return GASKET_EXIT_UNIMPLEMENTED;
}
