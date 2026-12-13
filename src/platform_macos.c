/*
 * Gasket: the local sandbox and flight recorder for AI coding agents.
 * Copyright 2026 Zarqnix Private Limited
 * SPDX-License-Identifier: Apache-2.0
 *
 * platform.h on macOS: write a temporary (deny default) Seatbelt profile bound
 * to the cwd and run the command under /usr/bin/sandbox-exec.
 */
#define _DARWIN_C_SOURCE 1
#include "platform.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define SANDBOX_EXEC "/usr/bin/sandbox-exec"

const char *gasket_platform_tmpdir(void)
{
    return "/private/tmp/";
}

/* ------------------------------------------------------------------------ */
/* Seatbelt profile                                                          */
/* ------------------------------------------------------------------------ */

/*
 * The profile. Seatbelt evaluates the LAST matching rule, so the explicit
 * secret denials come after every allow. It must begin with (deny default)
 * and never contain (allow default).
 */
static const char PROFILE_HEAD[] =
    "(version 1)\n"
    "(deny default)\n"
    "\n"
    ";; Gasket v0.1 strict profile. Parameters: PROJECT_DIR, HOME_SSH, HOME_AWS.\n"
    "\n"
    ";; Processes\n"
    "(allow process-exec)\n"
    "(allow process-fork)\n"
    "(allow sysctl-read)\n"
    "(allow signal (target same-sandbox))\n"
    "\n"
    ";; Path resolution (stat/getcwd/realpath need metadata on ancestors).\n"
    "(allow file-read-metadata)\n"
    ";; dyld lists the root directory at startup; without this every exec aborts.\n"
    "(allow file-read-data (literal \"/\"))\n"
    "\n"
    ";; Read-only system locations\n"
    "(allow file-read*\n"
    "  (subpath \"/usr\")\n"
    "  (subpath \"/bin\")\n"
    "  (subpath \"/sbin\")\n"
    "  (subpath \"/System\")\n"
    "  (subpath \"/Library\")\n"
    "  (subpath \"/opt/homebrew\")\n"
    "  (subpath \"/private/var/db\"))\n"
    ";; Name-resolution tables (read-only), needed to resolve localhost.\n"
    "(allow file-read*\n"
    "  (literal \"/private/etc/hosts\")\n"
    "  (literal \"/private/etc/services\")\n"
    "  (literal \"/private/etc/protocols\")\n"
    "  (subpath \"/private/etc/ssl\"))\n"
    "\n"
    ";; Standard device nodes and the controlling terminal\n"
    "(allow file-read* file-write* file-ioctl\n"
    "  (literal \"/dev/null\")\n"
    "  (literal \"/dev/zero\")\n"
    "  (literal \"/dev/tty\")\n"
    "  (regex #\"^/dev/ttys[0-9]+$\"))\n"
    "(allow file-read*\n"
    "  (literal \"/dev/random\")\n"
    "  (literal \"/dev/urandom\"))\n"
    "\n"
    ";; Read/write only inside the project workspace and /private/tmp\n"
    "(allow file-read* file-write*\n"
    "  (subpath (param \"PROJECT_DIR\"))\n"
    "  (subpath \"/private/tmp\"))\n"
    "\n";

static const char PROFILE_NET_LOCAL[] =
    ";; Network: localhost only (default). Use --allow-net for cloud APIs.\n"
    "(allow network-outbound (remote ip \"localhost:*\"))\n"
    "(allow network-inbound (local ip \"localhost:*\"))\n"
    "(allow system-socket)\n"
    "\n";

static const char PROFILE_NET_OPEN[] =
    ";; Network: --allow-net (outbound to any host, plus DNS and TLS trust).\n"
    "(allow network-outbound)\n"
    "(allow file-read*\n"
    "  (literal \"/private/etc/resolv.conf\")\n"
    "  (literal \"/private/var/run/resolv.conf\"))\n"
    "(allow network-inbound (local ip \"localhost:*\"))\n"
    "(allow system-socket)\n"
    "(allow mach-lookup\n"
    "  (global-name \"com.apple.dnssd.service\")\n"
    "  (global-name \"com.apple.trustd\")\n"
    "  (global-name \"com.apple.trustd.agent\")\n"
    "  (global-name \"com.apple.TrustEvaluationAgent\"))\n"
    "\n";

static const char PROFILE_TAIL[] =
    ";; Secrets: explicit denials. Evaluated last, so they override every allow.\n"
    "(deny file-read* file-write*\n"
    "  (subpath (param \"HOME_SSH\"))\n"
    "  (subpath (param \"HOME_GASKET\"))\n"
    "  (subpath (param \"HOME_AWS\"))\n"
    "  (regex #\".*/\\.env(\\..+)?$\"))\n"
    ";; The flight recorder and receipt are written by Gasket, never by the child.\n"
    "(deny file-write*\n"
    "  (subpath (string-append (param \"PROJECT_DIR\") \"/.gasket\"))\n"
    "  (literal (string-append (param \"PROJECT_DIR\") \"/" GASKET_RECEIPT_FILE "\")))\n";

/* Append an SBPL string literal (escaping " and \\). */
static int sbpl_str(char *buf, size_t cap, size_t *len, const char *s)
{
    if (*len + 1 >= cap)
        return -1;
    buf[(*len)++] = '"';
    for (; *s; s++) {
        if (*len + 3 >= cap)
            return -1;
        if (*s == '"' || *s == '\\')
            buf[(*len)++] = '\\';
        buf[(*len)++] = *s;
    }
    buf[(*len)++] = '"';
    buf[*len] = '\0';
    return 0;
}

static int append(char *buf, size_t cap, size_t *len, const char *s)
{
    size_t n = strlen(s);
    if (*len + n >= cap)
        return -1;
    memcpy(buf + *len, s, n + 1);
    *len += n;
    return 0;
}

static const char *gasket_profile_text(const gasket_run_opts *opts, char *buf, size_t cap)
{
    size_t len = 0;
    buf[0] = '\0';
    if (append(buf, cap, &len, PROFILE_HEAD) ||
        append(buf, cap, &len, opts->allow_net ? PROFILE_NET_OPEN : PROFILE_NET_LOCAL))
        return NULL;
    if (opts->allow_path_count) {
        if (append(buf, cap, &len, ";; --allow-path (explicit, recorded and signed)\n(allow file-read* file-write*"))
            return NULL;
        for (size_t i = 0; i < opts->allow_path_count; i++)
            if (append(buf, cap, &len, "\n  (subpath ") ||
                sbpl_str(buf, cap, &len, opts->allow_path[i]) || append(buf, cap, &len, ")"))
                return NULL;
        if (append(buf, cap, &len, ")\n\n"))
            return NULL;
    }
    if (append(buf, cap, &len, PROFILE_TAIL))
        return NULL;
    return buf;
}

/*
 * Read-only profile for Gasket's own `git` calls. The agent can edit the
 * project's Git configuration, and Git can be configured to run programs
 * (core.fsmonitor, filters, textconv). So git gets no fork, no exec except
 * itself, no writes and no network.
 */
static const char *gasket_git_profile(const char *git, const char *project, char *buf, size_t cap)
{
    size_t len = 0;
    buf[0] = '\0';
    if (append(buf, cap, &len,
               "(version 1)\n(deny default)\n"
               "(allow sysctl-read)\n"
               "(allow file-read-metadata)\n"
               "(allow file-read-data (literal \"/\"))\n"
               "(allow file-read* file-write-data (literal \"/dev/null\"))\n"
               "(allow file-read* (subpath \"/usr\") (subpath \"/System\") (subpath \"/Library\")\n"
               "  (subpath \"/opt/homebrew\") (subpath \"/private/var/db\")\n"
               "  (subpath \"/Applications/Xcode.app\"))\n"
               "(allow process-exec (literal ") ||
        sbpl_str(buf, cap, &len, git) ||
        append(buf, cap, &len, "))\n(allow file-read* (subpath ") ||
        sbpl_str(buf, cap, &len, project) || append(buf, cap, &len, "))\n"))
        return NULL;

    /* The project may be a subfolder of a repository: also allow reading that
     * repository's .git folder and the ignore/attribute files on the way up. */
    char dir[PATH_MAX], path[PATH_MAX];
    if (snprintf(dir, sizeof(dir), "%s", project) >= (int)sizeof(dir))
        return NULL;
    static const char *const names[] = { ".git", ".gitignore", ".gitattributes" };
    size_t rules = len;
    for (;;) {
        /* Listing the folder itself: git steps up through it to find .git. */
        if (append(buf, cap, &len, "(allow file-read-data (literal ") ||
            sbpl_str(buf, cap, &len, dir) || append(buf, cap, &len, "))\n"))
            return NULL;
        for (size_t i = 0; i < 3; i++) {
            if (snprintf(path, sizeof(path), "%s/%s", dir, names[i]) >= (int)sizeof(path))
                return NULL;
            if (append(buf, cap, &len, "(allow file-read* (subpath ") ||
                sbpl_str(buf, cap, &len, path) || append(buf, cap, &len, "))\n"))
                return NULL;
        }
        struct stat st;
        if (snprintf(path, sizeof(path), "%s/.git", dir) < (int)sizeof(path) &&
            lstat(path, &st) == 0)
            return buf;
        char *slash = strrchr(dir, '/');
        if (!slash || slash == dir)
            break;
        *slash = '\0';
    }
    buf[rules] = '\0'; /* no repository above the project: no extra access */
    return buf;
}

/* ------------------------------------------------------------------------ */
/* platform.h                                                                */
/* ------------------------------------------------------------------------ */

typedef struct {
    char sb_path[64];
    char d_project[PATH_MAX + 16], d_ssh[PATH_MAX + 16], d_aws[PATH_MAX + 16];
    char d_gasket[PATH_MAX + 16];
} macos_state;

static macos_state g_state;

int gasket_platform_prepare(gasket_sandbox *sb, char *policy, size_t cap)
{
    macos_state *st = &g_state;
    memset(st, 0, sizeof(*st));
    sb->impl = st;

    static char profile[8192 + GASKET_MAX_ALLOW_PATH * (2 * PATH_MAX + 16)];
    if (!gasket_profile_text(sb->opts, profile, sizeof(profile))) {
        fputs("gasket: internal error: profile too large\n", stderr);
        return -1;
    }
    snprintf(st->sb_path, sizeof(st->sb_path), "%s", "/private/tmp/gasket-XXXXXX.sb");
    int fd = mkstemps(st->sb_path, 3);
    if (fd < 0) {
        perror("gasket: cannot create sandbox profile");
        st->sb_path[0] = '\0';
        return -1;
    }
    size_t plen = strlen(profile);
    if (write(fd, profile, plen) != (ssize_t)plen) {
        perror("gasket: cannot write sandbox profile");
        close(fd);
        gasket_platform_cleanup(sb);
        return -1;
    }
    close(fd);

    snprintf(st->d_gasket, sizeof(st->d_gasket), "HOME_GASKET=%s", sb->home_gasket);
    snprintf(st->d_project, sizeof(st->d_project), "PROJECT_DIR=%s", sb->project);
    snprintf(st->d_ssh, sizeof(st->d_ssh), "HOME_SSH=%s", sb->home_ssh);
    snprintf(st->d_aws, sizeof(st->d_aws), "HOME_AWS=%s", sb->home_aws);

    /* Active policy = profile text + the parameter values it is bound to. */
    if (snprintf(policy, cap, "%s\n;; %s\n;; %s\n;; %s\n;; %s\n", profile, st->d_project,
                 st->d_ssh, st->d_aws, st->d_gasket) >= (int)cap) {
        fputs("gasket: internal error: policy too large\n", stderr);
        gasket_platform_cleanup(sb);
        return -1;
    }
    if (getenv("GASKET_DEBUG"))
        fprintf(stderr, "gasket: profile=%s\n", st->sb_path);
    return 0;
}

void gasket_platform_exec(gasket_sandbox *sb, char *const argv[], char *const env[])
{
    macos_state *st = sb->impl;
    /* sandbox-exec -f <sb> -D PROJECT_DIR=.. -D HOME_SSH=.. -D HOME_AWS=.. -D HOME_GASKET=.. -- cmd... */
    size_t n = 0;
    while (argv[n])
        n++;
    char **full = calloc(12 + n + 1, sizeof(char *));
    if (!full) {
        fputs("gasket: out of memory\n", stderr);
        _exit(GASKET_EXIT_SANDBOX);
    }
    size_t k = 0;
    full[k++] = (char *)SANDBOX_EXEC;
    full[k++] = (char *)"-f";
    full[k++] = st->sb_path;
    full[k++] = (char *)"-D";
    full[k++] = st->d_project;
    full[k++] = (char *)"-D";
    full[k++] = st->d_ssh;
    full[k++] = (char *)"-D";
    full[k++] = st->d_aws;
    full[k++] = (char *)"-D";
    full[k++] = st->d_gasket;
    full[k++] = (char *)"--";
    for (size_t i = 0; i < n; i++)
        full[k++] = argv[i];
    full[k] = NULL;
    execve(SANDBOX_EXEC, full, env);
    fprintf(stderr, "gasket: cannot execute %s: %s\n", SANDBOX_EXEC, strerror(errno));
    _exit(GASKET_EXIT_SANDBOX);
}

void gasket_platform_cleanup(gasket_sandbox *sb)
{
    macos_state *st = sb->impl;
    if (st && st->sb_path[0]) {
        unlink(st->sb_path);
        st->sb_path[0] = '\0';
    }
}

int gasket_platform_find_git(char out[PATH_MAX])
{
    static const char *const paths[] = {
        "/Library/Developer/CommandLineTools/usr/bin/git",
        "/Applications/Xcode.app/Contents/Developer/usr/bin/git",
        "/opt/homebrew/bin/git", "/usr/local/bin/git", NULL
    };
    for (size_t i = 0; paths[i]; i++)
        if (realpath(paths[i], out) && access(out, X_OK) == 0)
            return 0;
    return -1;
}

void gasket_platform_exec_git(const char *project, char *const argv[], char *const env[])
{
    size_t cap = 64 * (size_t)PATH_MAX;
    char *profile = malloc(cap);
    if (!profile || !gasket_git_profile(argv[0], project, profile, cap))
        _exit(127);
    size_t n = 0;
    while (argv[n])
        n++;
    char **full = calloc(4 + n + 1, sizeof(char *));
    if (!full)
        _exit(127);
    full[0] = (char *)SANDBOX_EXEC;
    full[1] = (char *)"-p";
    full[2] = profile;
    full[3] = (char *)"--";
    for (size_t i = 0; i < n; i++)
        full[4 + i] = argv[i];
    full[4 + n] = NULL;
    execve(SANDBOX_EXEC, full, env);
    _exit(127);
}
