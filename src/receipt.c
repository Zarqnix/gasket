/*
 * Gasket — the local sandbox and flight recorder for AI coding agents.
 * Copyright 2026 Zarqnix Private Limited
 * SPDX-License-Identifier: Apache-2.0
 *
 * receipt.c — ECDSA P-256 signing identity, gasket_receipt.json export
 * and offline verification. Implemented in milestone 4 (Days 10–11).
 */
#include "gasket.h"

#include <stdio.h>

int gasket_receipt_verify(const char *path)
{
    fprintf(stderr, "gasket: verify: %s: receipt verification not implemented yet (milestone 4)\n",
            path);
    return GASKET_EXIT_UNIMPLEMENTED;
}
