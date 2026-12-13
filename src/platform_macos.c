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
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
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
    "(deny default (with message \"GASKET_RUN_TAG\"))\n"
    "\n"
    ";; Gasket v0.1 strict profile. Parameters: PROJECT_DIR, HOME_SSH, HOME_AWS.\n"
    "\n"
    ";; Processes\n"
    "(allow process-exec)\n"
    "(allow process-fork)\n"
    "(allow sysctl-read)\n"
    "(allow signal (target same-sandbox))\n"
    "\n"
    ";; Preferences. cfprefsd checks user-preference-read itself, so only the\n"
    ";; domains listed here are readable. Codex CLI stops at startup without its own.\n"
    "(allow mach-lookup\n"
    "  (global-name \"com.apple.cfprefsd.daemon\")\n"
    "  (global-name \"com.apple.cfprefsd.agent\")\n"
    "  (local-name \"com.apple.cfprefsd.agent\"))\n"
    "(allow ipc-posix-shm-read* (ipc-posix-name-prefix \"apple.cfprefs.\"))\n"
    "(allow user-preference-read (preference-domain \"com.openai.codex\"))\n"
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
    "  (regex #\".*/\\.env(\\..+)?$\")\n"
    "  (with message \"GASKET_RUN_TAG:secret\"))\n"
    ";; The flight recorder and receipt are written by Gasket, never by the child.\n"
    "(deny file-write*\n"
    "  (subpath (string-append (param \"PROJECT_DIR\") \"/.gasket\"))\n"
    "  (literal (string-append (param \"PROJECT_DIR\") \"/" GASKET_RECEIPT_FILE "\"))\n"
    "  (with message \"GASKET_RUN_TAG:secret\"))\n";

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
    if (opts->allow_read_count) {
        if (append(buf, cap, &len, ";; --allow-read (explicit, recorded and signed)\n(allow file-read*"))
            return NULL;
        for (size_t i = 0; i < opts->allow_read_count; i++)
            if (append(buf, cap, &len, "\n  (subpath ") ||
                sbpl_str(buf, cap, &len, opts->allow_read[i]) || append(buf, cap, &len, ")"))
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

#define TAG_PLACEHOLDER "GASKET_RUN_TAG"

typedef struct {
    char sb_path[64];
    char tag[32];   /* per-run marker on denials, so the log shows this run's */
    pid_t log_pid;  /* `log stream` watching for this run's denials */
    int log_fd;
    char d_project[PATH_MAX + 16], d_ssh[PATH_MAX + 16], d_aws[PATH_MAX + 16];
    char d_gasket[PATH_MAX + 16];
} macos_state;

static macos_state g_state;

int gasket_platform_prepare(gasket_sandbox *sb, char *policy, size_t cap)
{
    macos_state *st = &g_state;
    memset(st, 0, sizeof(*st));
    st->log_pid = -1;
    st->log_fd = -1;
    sb->impl = st;

    static char profile[8192 + 2 * GASKET_MAX_ALLOW_PATH * (2 * PATH_MAX + 16)];
    if (!gasket_profile_text(sb->opts, profile, sizeof(profile))) {
        fputs("gasket: internal error: profile too large\n", stderr);
        return -1;
    }
    /* The profile on disk carries this run's tag; the policy that is hashed
     * into the receipt keeps the placeholder, so the same options give the
     * same policy hash. */
    snprintf(st->tag, sizeof(st->tag), "gasket-%08x%08x", arc4random(), arc4random());
    static char disk[sizeof(profile) + 64 * 16];
    size_t dl = 0;
    for (const char *q = profile; *q;) {
        const char *hit = strstr(q, TAG_PLACEHOLDER);
        size_t take = hit ? (size_t)(hit - q) : strlen(q);
        if (dl + take + strlen(st->tag) + 1 > sizeof(disk)) {
            fputs("gasket: internal error: profile too large\n", stderr);
            return -1;
        }
        memcpy(disk + dl, q, take);
        dl += take;
        if (!hit)
            break;
        memcpy(disk + dl, st->tag, strlen(st->tag));
        dl += strlen(st->tag);
        q = hit + strlen(TAG_PLACEHOLDER);
    }
    disk[dl] = '\0';

    snprintf(st->sb_path, sizeof(st->sb_path), "%s", "/private/tmp/gasket-XXXXXX.sb");
    int fd = mkstemps(st->sb_path, 3);
    if (fd < 0) {
        perror("gasket: cannot create sandbox profile");
        st->sb_path[0] = '\0';
        return -1;
    }
    if (write(fd, disk, dl) != (ssize_t)dl) {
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

static void stop_log(macos_state *st)
{
    if (st->log_pid > 0) {
        kill(st->log_pid, SIGTERM);
        while (waitpid(st->log_pid, NULL, 0) < 0 && errno == EINTR)
            ;
        st->log_pid = -1;
    }
    if (st->log_fd >= 0) {
        close(st->log_fd);
        st->log_fd = -1;
    }
}

void gasket_platform_cleanup(gasket_sandbox *sb)
{
    macos_state *st = sb->impl;
    if (st)
        stop_log(st);
    if (st && st->sb_path[0]) {
        unlink(st->sb_path);
        st->sb_path[0] = '\0';
    }
}

/* ------------------------------------------------------------------------ */
/* Refusals from the unified log                                             */
/* ------------------------------------------------------------------------ */

static long long now_ms(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (long long)tv.tv_sec * 1000 + tv.tv_usec / 1000;
}

/* Read what `log stream` has written, until idle_ms pass with no data or
 * max_ms in total. Appends to buf. Returns 0, or -1 when the stream ended. */
static int read_log(macos_state *st, char **buf, size_t *len, size_t *cap, int idle_ms, int max_ms,
                    int stop_on_data)
{
    long long end = now_ms() + max_ms;
    for (;;) {
        long long left = end - now_ms();
        if (left <= 0)
            return 0;
        struct pollfd p = { .fd = st->log_fd, .events = POLLIN };
        int r = poll(&p, 1, (int)(left < idle_ms ? left : idle_ms));
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return 0; /* idle */
        if (*len + 4096 + 1 > *cap) {
            size_t nc = *cap ? *cap * 2 : 16384;
            if (nc > (size_t)8 << 20)
                return 0; /* enough */
            char *nb = realloc(*buf, nc);
            if (!nb)
                return 0;
            *buf = nb;
            *cap = nc;
        }
        ssize_t n = read(st->log_fd, *buf + *len, 4096);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -1;
        *len += (size_t)n;
        (*buf)[*len] = '\0';
        if (stop_on_data)
            return 0;
    }
}

void gasket_platform_watch_start(gasket_sandbox *sb)
{
    macos_state *st = sb->impl;
    if (!st || access("/usr/bin/log", X_OK) != 0)
        return;
    char pred[128];
    snprintf(pred, sizeof(pred), "sender == \"Sandbox\" AND eventMessage CONTAINS \"%s\"", st->tag);
    int p[2];
    if (pipe(p) < 0)
        return;
    pid_t pid = fork();
    if (pid < 0) {
        close(p[0]);
        close(p[1]);
        return;
    }
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDERR_FILENO);
        }
        dup2(p[1], STDOUT_FILENO);
        close(p[0]);
        close(p[1]);
        setpgid(0, 0); /* not in the terminal's group: Ctrl-C is for the agent */
        char *const argv[] = { "/usr/bin/log", "stream", "--style", "compact", "--predicate", pred, NULL };
        char *const env[] = { "PATH=/usr/bin:/bin", "LC_ALL=C", NULL };
        execve(argv[0], argv, env);
        _exit(127);
    }
    close(p[1]);
    fcntl(p[0], F_SETFD, FD_CLOEXEC);
    st->log_pid = pid;
    st->log_fd = p[0];
    /* Wait for its header line, so the first denials are not missed. */
    char *buf = NULL;
    size_t len = 0, cap = 0;
    if (read_log(st, &buf, &len, &cap, 2000, 2000, 1) != 0 || len == 0)
        stop_log(st); /* not available (for example, no permission to read the log) */
    free(buf);
}

/* Counted: refusals of secrets and of the recorder's files, writes outside
 * the allowed folders, and outbound network. Other refusals (an agent probing
 * for optional settings files, for example) are frequent and harmless. */
static int counted(const char *line, const char *tag)
{
    char secret[48];
    snprintf(secret, sizeof(secret), "%s:secret", tag);
    if (strstr(line, secret))
        return 1;
    return strstr(line, tag) && (strstr(line, "file-write") || strstr(line, "network-outbound"));
}

/* `log stream` starts each entry with its date ("2026-12-13 10:00:00.000"). */
static int entry_start(const char *line)
{
    return strlen(line) > 10 && line[0] >= '0' && line[0] <= '9' && line[4] == '-' && line[7] == '-';
}

static char *append_line(char *entry, const char *line)
{
    size_t a = strlen(entry), b = strlen(line);
    char *e = realloc(entry, a + b + 2);
    if (!e)
        return entry;
    e[a] = ' ';
    memcpy(e + a + 1, line, b + 1);
    return e;
}

typedef struct {
    char **v;
    size_t n, cap;
} line_list;

static void consider(const char *entry, const char *tag, line_list *out)
{
    const char *msg = strstr(entry, "Sandbox:");
    if (!msg || !counted(entry, tag))
        return;
    for (size_t i = 0; i < out->n; i++)
        if (strcmp(out->v[i], msg) == 0)
            return; /* macOS also merges repeats */
    if (out->n == out->cap) {
        size_t nc = out->cap ? out->cap * 2 : 16;
        char **nv = realloc(out->v, nc * sizeof(char *));
        if (!nv)
            return;
        out->v = nv;
        out->cap = nc;
    }
    out->v[out->n] = strdup(msg);
    if (out->v[out->n])
        out->n++;
}

long gasket_platform_watch_stop(gasket_sandbox *sb, char ***lines)
{
    macos_state *st = sb->impl;
    *lines = NULL;
    if (!st || st->log_pid <= 0)
        return -1;
    char *buf = NULL;
    size_t len = 0, cap = 0;
    read_log(st, &buf, &len, &cap, 400, 3000, 0); /* entries arrive within ~100 ms */
    stop_log(st);

    /* The rule's message (this run's tag) is printed on the line after the
     * denial, so join each entry's lines before matching. */
    line_list out = { NULL, 0, 0 };
    char *entry = NULL;
    for (char *line = buf; line && *line;) {
        char *nl = strchr(line, '\n');
        if (nl)
            *nl = '\0';
        if (entry_start(line)) {
            if (entry)
                consider(entry, st->tag, &out);
            free(entry);
            entry = strdup(line);
        } else if (entry && line[0]) {
            entry = append_line(entry, line);
        }
        line = nl ? nl + 1 : NULL;
    }
    if (entry)
        consider(entry, st->tag, &out);
    free(entry);
    free(buf);
    *lines = out.v;
    return (long)out.n;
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
