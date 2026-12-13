/*
 * Gasket: the local sandbox and flight recorder for AI coding agents.
 * Copyright 2026 Zarqnix Private Limited
 * SPDX-License-Identifier: Apache-2.0
 *
 * command-line parsing and dispatch.
 */
#include "gasket.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_usage(FILE *out)
{
    fputs(
        "Gasket " GASKET_VERSION " — the local sandbox and flight recorder for AI coding agents.\n"
        "\n"
        "Usage:\n"
        "  gasket run [--allow-env NAME]... [--allow-path DIR]... [--allow-read DIR]...\n"
        "             [--allow-net] [--pty | --no-pty] -- <command> [args...]\n"
        "  gasket verify <receipt.json>\n"
        "  gasket --version\n"
        "  gasket --help\n"
        "\n"
        "Commands:\n"
        "  run       Run <command> inside the Gasket sandbox and record the run.\n"
        "  verify    Verify a signed gasket_receipt.json offline.\n"
        "            Exit 0 if valid, 1 if tampered or invalid.\n"
        "\n"
        "Run options:\n"
        "  --allow-env NAME   Pass the environment variable NAME through the scrubber.\n"
        "                     Repeatable. Also accepts --allow-env=NAME.\n"
        "  --allow-path DIR   Allow read/write inside DIR (e.g. an agent's config dir).\n"
        "                     Repeatable. ~/.ssh, ~/.aws, ~/.gasket and .env files stay\n"
        "                     blocked. The macOS Keychain is never opened.\n"
        "  --allow-read DIR   Allow reading, but not writing, inside DIR (e.g. the folder\n"
        "                     an agent's program is installed in). Repeatable.\n"
        "  --allow-net        Allow outbound network beyond localhost (cloud LLM APIs).\n"
        "  --pty / --no-pty   Force or disable terminal mode. Default: a pseudo-terminal\n"
        "                     when stdin and stdout are terminals, pipes otherwise.\n"
        "\n"
        "Every --allow-* option is recorded in .gasket/runs/<run_id>.jsonl and signed\n"
        "into gasket_receipt.json.\n"
        "\n"
        "https://github.com/Zarqnix/gasket\n",
        out);
}

static int usage_error(const char *msg, const char *arg)
{
    if (arg)
        fprintf(stderr, "gasket: %s: %s\n", msg, arg);
    else
        fprintf(stderr, "gasket: %s\n", msg);
    fputs("Try 'gasket --help' for usage.\n", stderr);
    return GASKET_EXIT_USAGE;
}

static int add_allow_env(gasket_run_opts *opts, const char *name)
{
    if (name == NULL || name[0] == '\0')
        return usage_error("--allow-env requires a variable name", NULL);
    if (strchr(name, '=') != NULL)
        return usage_error("--allow-env takes a name, not NAME=VALUE", name);
    if (opts->allow_env_count >= GASKET_MAX_ALLOW_ENV)
        return usage_error("too many --allow-env options", NULL);
    opts->allow_env[opts->allow_env_count++] = name;
    return GASKET_EXIT_OK;
}

static int add_dir(char **list, size_t *count, const char *opt, const char *dir)
{
    char msg[64];
    if (dir == NULL || dir[0] == '\0') {
        snprintf(msg, sizeof(msg), "%s requires a directory", opt);
        return usage_error(msg, NULL);
    }
    if (*count >= GASKET_MAX_ALLOW_PATH) {
        snprintf(msg, sizeof(msg), "too many %s options", opt);
        return usage_error(msg, NULL);
    }
    char real[PATH_MAX];
    if (!realpath(dir, real)) {
        snprintf(msg, sizeof(msg), "%s directory does not exist", opt);
        return usage_error(msg, dir);
    }
    if (strcmp(real, "/") == 0) {
        snprintf(msg, sizeof(msg), "%s refuses /", opt);
        return usage_error(msg, dir);
    }
    list[*count] = strdup(real);
    if (!list[*count])
        return usage_error("out of memory", NULL);
    (*count)++;
    return GASKET_EXIT_OK;
}

static int add_allow_path(gasket_run_opts *opts, const char *dir)
{
    return add_dir(opts->allow_path, &opts->allow_path_count, "--allow-path", dir);
}

static int add_allow_read(gasket_run_opts *opts, const char *dir)
{
    return add_dir(opts->allow_read, &opts->allow_read_count, "--allow-read", dir);
}

/* Parse `gasket run ...`; argv[0] is "run". */
static int parse_run(int argc, char **argv, gasket_run_opts *opts)
{
    memset(opts, 0, sizeof(*opts));
    opts->pty = -1;
    int i = 1;
    int saw_dashdash = 0;
    for (; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--") == 0) {
            saw_dashdash = 1;
            i++;
            break;
        } else if (strcmp(a, "--allow-net") == 0) {
            opts->allow_net = 1;
        } else if (strcmp(a, "--pty") == 0) {
            opts->pty = 1;
        } else if (strcmp(a, "--no-pty") == 0) {
            opts->pty = 0;
        } else if (strcmp(a, "--allow-path") == 0) {
            if (i + 1 >= argc)
                return usage_error("--allow-path requires a directory", NULL);
            int rc = add_allow_path(opts, argv[++i]);
            if (rc != GASKET_EXIT_OK)
                return rc;
        } else if (strncmp(a, "--allow-path=", 13) == 0) {
            int rc = add_allow_path(opts, a + 13);
            if (rc != GASKET_EXIT_OK)
                return rc;
        } else if (strcmp(a, "--allow-read") == 0) {
            if (i + 1 >= argc)
                return usage_error("--allow-read requires a directory", NULL);
            int rc = add_allow_read(opts, argv[++i]);
            if (rc != GASKET_EXIT_OK)
                return rc;
        } else if (strncmp(a, "--allow-read=", 13) == 0) {
            int rc = add_allow_read(opts, a + 13);
            if (rc != GASKET_EXIT_OK)
                return rc;
        } else if (strcmp(a, "--allow-env") == 0) {
            if (i + 1 >= argc)
                return usage_error("--allow-env requires a variable name", NULL);
            int rc = add_allow_env(opts, argv[++i]);
            if (rc != GASKET_EXIT_OK)
                return rc;
        } else if (strncmp(a, "--allow-env=", 12) == 0) {
            int rc = add_allow_env(opts, a + 12);
            if (rc != GASKET_EXIT_OK)
                return rc;
        } else if (a[0] == '-') {
            return usage_error("unknown run option", a);
        } else {
            return usage_error("missing '--' before the command", a);
        }
    }
    if (!saw_dashdash || i >= argc)
        return usage_error("run requires '-- <command> [args...]'", NULL);
    opts->argv = &argv[i];
    opts->argc = argc - i;
    return GASKET_EXIT_OK;
}

static int cmd_run(int argc, char **argv)
{
    /* `gasket run --help` before `--` prints usage instead of failing. */
    for (int i = 1; i < argc && strcmp(argv[i], "--") != 0; i++) {
        if (strcmp(argv[i], "--allow-path") == 0 || strcmp(argv[i], "--allow-read") == 0 ||
            strcmp(argv[i], "--allow-env") == 0) {
            i++; /* skip the option's value */
            continue;
        }
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage(stdout);
            return GASKET_EXIT_OK;
        }
    }
    gasket_run_opts opts;
    int rc = parse_run(argc, argv, &opts);
    if (rc != GASKET_EXIT_OK)
        return rc;
    return gasket_sandbox_run(&opts);
}

static int cmd_verify(int argc, char **argv)
{
    if (argc < 2)
        return usage_error("verify requires a receipt path", NULL);
    if (argc > 2)
        return usage_error("verify takes exactly one receipt path", argv[2]);
    return gasket_receipt_verify(argv[1]);
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        print_usage(stderr);
        return GASKET_EXIT_USAGE;
    }
    const char *cmd = argv[1];
    if (strcmp(cmd, "--help") == 0 || strcmp(cmd, "-h") == 0 || strcmp(cmd, "help") == 0) {
        print_usage(stdout);
        return GASKET_EXIT_OK;
    }
    if (strcmp(cmd, "--version") == 0 || strcmp(cmd, "-V") == 0 || strcmp(cmd, "version") == 0) {
        printf("gasket %s\n", GASKET_VERSION);
        return GASKET_EXIT_OK;
    }
    if (strcmp(cmd, "run") == 0)
        return cmd_run(argc - 1, argv + 1);
    if (strcmp(cmd, "verify") == 0)
        return cmd_verify(argc - 1, argv + 1);
    return usage_error("unknown command", cmd);
}
