/*
 * Gasket — the local sandbox and flight recorder for AI coding agents.
 * Copyright 2026 Zarqnix Private Limited
 * SPDX-License-Identifier: Apache-2.0
 *
 * recorder.c — local flight recorder: stdout/stderr capture, workspace
 * diff capture and .gasket/runs/<run_id>.jsonl records. Zero telemetry.
 * Implemented in milestone 3 (Days 7–9).
 */
#include "gasket.h"

int gasket_recorder_available(void)
{
    return 0;
}
