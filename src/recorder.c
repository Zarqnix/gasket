/*
 * Gasket: the local sandbox and flight recorder for AI coding agents.
 * Copyright 2026 Zarqnix Private Limited
 * SPDX-License-Identifier: Apache-2.0
 *
 * local flight recorder:
 *   - pipes the child's stdout/stderr through Gasket (filtering Apple's
 *     "sandbox-exec is deprecated" noise from stderr);
 *   - snapshots the workspace before and after the run (Git-aware; plain
 *     file-hash snapshots when the workspace is not a Git repository);
 *   - writes .gasket/runs/<run_id>.jsonl. Nothing ever leaves the machine.
 */
#define _DARWIN_C_SOURCE 1
#include "gasket.h"

#include "crypto.h"
#include "platform.h"

#include <errno.h>
#include <fcntl.h>
#include <fts.h>
#include <limits.h>
#include <poll.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define HEAD_BYTES 512
#define MAX_VIOLATIONS 256
#define MAX_CHANGES_LOGGED 1000
#define LINE_MAX_BUF 8192

/* ------------------------------------------------------------------------ */
/* Small utilities                                                           */
/* ------------------------------------------------------------------------ */

typedef struct {
    char *p;
    size_t len, cap;
} buf_t;

static int buf_add(buf_t *b, const void *data, size_t n)
{
    if (b->len + n + 1 > b->cap) {
        size_t cap = b->cap ? b->cap : 256;
        while (cap < b->len + n + 1)
            cap *= 2;
        char *np = realloc(b->p, cap);
        if (!np)
            return -1;
        b->p = np;
        b->cap = cap;
    }
    memcpy(b->p + b->len, data, n);
    b->len += n;
    b->p[b->len] = '\0';
    return 0;
}

static int buf_str(buf_t *b, const char *s) { return buf_add(b, s, strlen(s)); }

static int buf_fmt(buf_t *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static int buf_fmt(buf_t *b, const char *fmt, ...)
{
    char tmp[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0)
        return -1;
    if ((size_t)n < sizeof(tmp))
        return buf_add(b, tmp, (size_t)n);
    char *big = malloc((size_t)n + 1);
    if (!big)
        return -1;
    va_start(ap, fmt);
    vsnprintf(big, (size_t)n + 1, fmt, ap);
    va_end(ap);
    int rc = buf_add(b, big, (size_t)n);
    free(big);
    return rc;
}

static void buf_free(buf_t *b)
{
    free(b->p);
    b->p = NULL;
    b->len = b->cap = 0;
}

void gasket_sha256_hex(const void *data, size_t len, char out[65])
{
    unsigned char md[32];
    gasket_sha256(data, len, md);
    for (int i = 0; i < 32; i++)
        snprintf(out + 2 * i, 3, "%02x", md[i]);
}

static void digest_hex(const unsigned char *md, char out[65])
{
    for (int i = 0; i < 32; i++)
        snprintf(out + 2 * i, 3, "%02x", md[i]);
}

/* Append s (n bytes) as a JSON string literal. Invalid UTF-8 becomes U+FFFD. */
static int json_str_n(buf_t *b, const char *s, size_t n)
{
    if (buf_add(b, "\"", 1))
        return -1;
    const unsigned char *u = (const unsigned char *)s;
    size_t i = 0;
    while (i < n) {
        unsigned char c = u[i];
        if (c == '"' || c == '\\') {
            char e[2] = { '\\', (char)c };
            if (buf_add(b, e, 2))
                return -1;
            i++;
        } else if (c < 0x20) {
            char e[8];
            const char *esc = c == '\n' ? "\\n" : c == '\r' ? "\\r" : c == '\t' ? "\\t" : NULL;
            if (!esc) {
                snprintf(e, sizeof(e), "\\u%04x", c);
                esc = e;
            }
            if (buf_str(b, esc))
                return -1;
            i++;
        } else if (c < 0x80) {
            if (buf_add(b, &u[i], 1))
                return -1;
            i++;
        } else {
            size_t len = (c & 0xE0) == 0xC0 ? 2 : (c & 0xF0) == 0xE0 ? 3 : (c & 0xF8) == 0xF0 ? 4 : 0;
            int ok = len != 0 && i + len <= n;
            for (size_t k = 1; ok && k < len; k++)
                ok = (u[i + k] & 0xC0) == 0x80;
            if (ok) {
                if (buf_add(b, &u[i], len))
                    return -1;
                i += len;
            } else {
                if (buf_str(b, "\\ufffd"))
                    return -1;
                i++;
            }
        }
    }
    return buf_add(b, "\"", 1);
}

static int json_str(buf_t *b, const char *s) { return json_str_n(b, s, strlen(s)); }

static void iso_now(char out[32])
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    struct tm tm;
    gmtime_r(&tv.tv_sec, &tm);
    size_t n = strftime(out, 32, "%Y-%m-%dT%H:%M:%S", &tm);
    snprintf(out + n, 32 - n, ".%03dZ", (int)(tv.tv_usec / 1000));
}

static int64_t now_ms(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (int64_t)tv.tv_sec * 1000 + tv.tv_usec / 1000;
}

static int write_all(int fd, const void *data, size_t n)
{
    const char *p = data;
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

/*
 * Run git under its own read-only sandbox and capture its stdout. args is the
 * NULL-terminated subcommand. The project's Git configuration is untrusted, so
 * see gasket_platform_exec_git(); the flags below only avoid pointless failures.
 */
static int capture_git(const char *project, const char *const args[], buf_t *out, int *exit_code)
{
    char git[PATH_MAX];
    *exit_code = -1;
    if (gasket_platform_find_git(git) != 0)
        return -1;
    const char *argv[32] = { git, "-C", project,
                             "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null" };
    size_t n = 7;
    for (size_t i = 0; args[i] && n < 31; i++)
        argv[n++] = args[i];
    argv[n] = NULL;
    const char *env[] = { "PATH=/usr/bin:/bin", "LC_ALL=C", "GIT_CONFIG_GLOBAL=/dev/null",
                          "GIT_CONFIG_NOSYSTEM=1", "GIT_OPTIONAL_LOCKS=0",
                          "GIT_TERMINAL_PROMPT=0", NULL };

    int p[2];
    if (pipe(p) < 0)
        return -1;
    pid_t pid = fork();
    if (pid < 0) {
        close(p[0]);
        close(p[1]);
        return -1;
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
        gasket_platform_exec_git(project, (char *const *)argv, (char *const *)env);
        _exit(127);
    }
    close(p[1]);
    char chunk[16384];
    ssize_t r;
    int rc = 0;
    while ((r = read(p[0], chunk, sizeof(chunk))) != 0) {
        if (r < 0) {
            if (errno == EINTR)
                continue;
            rc = -1;
            break;
        }
        if (buf_add(out, chunk, (size_t)r)) {
            rc = -1;
            break;
        }
    }
    close(p[0]);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
        ;
    *exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    return rc;
}

/* ------------------------------------------------------------------------ */
/* Workspace snapshots                                                       */
/* ------------------------------------------------------------------------ */

typedef struct {
    char *path;     /* relative to project */
    char hex[65];   /* sha256 of contents (or link target) */
} entry_t;

typedef struct {
    entry_t *e;
    size_t n, cap;
    char manifest_hash[65];
    char git_diff_hash[65]; /* git mode only */
} snapshot_t;

static int excluded(const char *rel)
{
    return strcmp(rel, ".gasket") == 0 || strncmp(rel, ".gasket/", 8) == 0 ||
           strcmp(rel, ".git") == 0 || strncmp(rel, ".git/", 5) == 0 ||
           strcmp(rel, GASKET_RECEIPT_FILE) == 0;
}

static int hash_file(const char *abs, char hex[65])
{
    struct stat st;
    if (lstat(abs, &st) < 0)
        return -1;
    if (S_ISLNK(st.st_mode)) {
        char target[PATH_MAX];
        ssize_t n = readlink(abs, target, sizeof(target));
        if (n < 0)
            return -1;
        gasket_sha256_hex(target, (size_t)n, hex);
        return 0;
    }
    int fd = open(abs, O_RDONLY);
    if (fd < 0)
        return -1;
    gasket_sha256_ctx ctx;
    if (gasket_sha256_init(&ctx) != 0) {
        close(fd);
        return -1;
    }
    char chunk[65536];
    ssize_t r;
    while ((r = read(fd, chunk, sizeof(chunk))) != 0) {
        if (r < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            unsigned char discard[32];
            gasket_sha256_final(&ctx, discard);
            return -1;
        }
        gasket_sha256_update(&ctx, chunk, (size_t)r);
    }
    close(fd);
    unsigned char md[32];
    gasket_sha256_final(&ctx, md);
    digest_hex(md, hex);
    return 0;
}

static int snap_add(snapshot_t *s, const char *project, const char *rel)
{
    if (excluded(rel))
        return 0;
    if (s->n == s->cap) {
        size_t cap = s->cap ? s->cap * 2 : 256;
        entry_t *ne = realloc(s->e, cap * sizeof(entry_t));
        if (!ne)
            return -1;
        s->e = ne;
        s->cap = cap;
    }
    char abs[PATH_MAX];
    if (snprintf(abs, sizeof(abs), "%s/%s", project, rel) >= (int)sizeof(abs))
        return 0;
    entry_t *e = &s->e[s->n];
    if (hash_file(abs, e->hex) != 0)
        return 0; /* vanished or unreadable (e.g. deleted tracked file) */
    e->path = strdup(rel);
    if (!e->path)
        return -1;
    s->n++;
    return 0;
}

static int cmp_entry(const void *a, const void *b)
{
    return strcmp(((const entry_t *)a)->path, ((const entry_t *)b)->path);
}

static int is_git_repo(const char *project)
{
    const char *args[] = { "rev-parse", "--is-inside-work-tree", NULL };
    buf_t out = {0};
    int code = -1;
    int rc = capture_git(project, args, &out, &code);
    int yes = rc == 0 && code == 0 && out.p && strncmp(out.p, "true", 4) == 0;
    buf_free(&out);
    return yes;
}

static int snapshot_take(snapshot_t *s, const char *project, int git_mode)
{
    memset(s, 0, sizeof(*s));
    if (git_mode) {
        /* Tracked + untracked (not ignored) files, NUL-separated. */
        const char *ls[] = { "ls-files", "-z", "--cached", "--others", "--exclude-standard", NULL };
        buf_t out = {0};
        int code = -1;
        if (capture_git(project, ls, &out, &code) != 0 || code != 0) {
            buf_free(&out);
            return -1;
        }
        for (size_t i = 0; i < out.len;) {
            const char *rel = out.p + i;
            size_t l = strlen(rel);
            if (l && snap_add(s, project, rel) != 0) {
                buf_free(&out);
                return -1;
            }
            i += l + 1;
        }
        buf_free(&out);

        const char *diff[] = { "diff", "HEAD", "--binary", "--no-color", "--no-ext-diff",
                               "--no-textconv", "--ignore-submodules=all", NULL };
        buf_t d = {0};
        if (capture_git(project, diff, &d, &code) != 0) {
            buf_free(&d);
            return -1;
        }
        /* No HEAD yet (fresh repository): hash of the empty diff. */
        gasket_sha256_hex(code == 0 && d.p ? d.p : "", code == 0 ? d.len : 0, s->git_diff_hash);
        buf_free(&d);
    } else {
        char *roots[] = { (char *)project, NULL };
        FTS *fts = fts_open(roots, FTS_PHYSICAL | FTS_NOCHDIR, NULL);
        if (!fts)
            return -1;
        size_t plen = strlen(project);
        FTSENT *f;
        while ((f = fts_read(fts)) != NULL) {
            if (f->fts_level == 0)
                continue;
            const char *rel = f->fts_path + plen + 1;
            if (f->fts_info == FTS_D) {
                if (excluded(rel))
                    fts_set(fts, f, FTS_SKIP);
                continue;
            }
            if (f->fts_info == FTS_F || f->fts_info == FTS_SL || f->fts_info == FTS_SLNONE) {
                if (snap_add(s, project, rel) != 0) {
                    fts_close(fts);
                    return -1;
                }
            }
        }
        fts_close(fts);
    }
    qsort(s->e, s->n, sizeof(entry_t), cmp_entry);

    gasket_sha256_ctx ctx;
    gasket_sha256_init(&ctx);
    for (size_t i = 0; i < s->n; i++) {
        gasket_sha256_update(&ctx, s->e[i].path, strlen(s->e[i].path));
        gasket_sha256_update(&ctx, "\t", 1);
        gasket_sha256_update(&ctx, s->e[i].hex, 64);
        gasket_sha256_update(&ctx, "\n", 1);
    }
    unsigned char md[32];
    gasket_sha256_final(&ctx, md);
    digest_hex(md, s->manifest_hash);
    return 0;
}

static void snapshot_free(snapshot_t *s)
{
    for (size_t i = 0; i < s->n; i++)
        free(s->e[i].path);
    free(s->e);
    memset(s, 0, sizeof(*s));
}

/* Canonical change list "A|M|D <sha|-> <path>\n" (sorted by path). */
static int snapshot_diff(const snapshot_t *a, const snapshot_t *b, buf_t *out, size_t *count)
{
    size_t i = 0, j = 0;
    *count = 0;
    while (i < a->n || j < b->n) {
        int c = i >= a->n ? 1 : j >= b->n ? -1 : strcmp(a->e[i].path, b->e[j].path);
        int rc = 0;
        if (c < 0) {
            rc = buf_fmt(out, "D - %s\n", a->e[i].path);
            i++;
            (*count)++;
        } else if (c > 0) {
            rc = buf_fmt(out, "A %s %s\n", b->e[j].hex, b->e[j].path);
            j++;
            (*count)++;
        } else {
            if (strcmp(a->e[i].hex, b->e[j].hex) != 0) {
                rc = buf_fmt(out, "M %s %s\n", b->e[j].hex, b->e[j].path);
                (*count)++;
            }
            i++;
            j++;
        }
        if (rc)
            return -1;
    }
    return 0;
}

/* ------------------------------------------------------------------------ */
/* Recorder                                                                  */
/* ------------------------------------------------------------------------ */

typedef struct {
    size_t bytes, lines;
    gasket_sha256_ctx sha;
    char head[HEAD_BYTES];
    size_t head_len;
} stream_t;

struct gasket_recorder {
    int fd;                     /* .jsonl file */
    char run_id[64];
    char path[PATH_MAX + 128];
    char project[PATH_MAX];
    int git_mode;
    int pty;
    int64_t start_ms;
    snapshot_t pre;
    stream_t out, err;
    char errline[LINE_MAX_BUF]; /* pending partial stderr line */
    size_t errline_len;
    char outline[LINE_MAX_BUF]; /* pending partial stdout line (pipe mode) */
    size_t outline_len;
    size_t violations;
    long os_violations; /* -1: the OS log was not available */
    size_t filtered;
    gasket_run_result result;
};

static void stream_init(stream_t *s)
{
    memset(s, 0, sizeof(*s));
    gasket_sha256_init(&s->sha);
}

static void stream_feed(stream_t *s, const char *data, size_t n)
{
    s->bytes += n;
    for (size_t i = 0; i < n; i++)
        if (data[i] == '\n')
            s->lines++;
    gasket_sha256_update(&s->sha, data, n);
    if (s->head_len < HEAD_BYTES) {
        size_t k = HEAD_BYTES - s->head_len < n ? HEAD_BYTES - s->head_len : n;
        memcpy(s->head + s->head_len, data, k);
        s->head_len += k;
    }
}

static int stream_json(buf_t *b, stream_t *s)
{
    unsigned char md[32];
    char hex[65];
    gasket_sha256_final(&s->sha, md);
    digest_hex(md, hex);
    if (buf_fmt(b, "{\"bytes\":%zu,\"lines\":%zu,\"sha256\":\"%s\",\"head\":", s->bytes, s->lines, hex))
        return -1;
    if (json_str_n(b, s->head, s->head_len))
        return -1;
    return buf_fmt(b, ",\"truncated\":%s}", s->bytes > s->head_len ? "true" : "false");
}

static int rec_write_line(gasket_recorder *r, buf_t *line)
{
    if (buf_add(line, "\n", 1))
        return -1;
    return write_all(r->fd, line->p, line->len);
}

static int contains_ci(const char *hay, size_t n, const char *needle)
{
    size_t m = strlen(needle);
    for (size_t i = 0; i + m <= n; i++) {
        size_t k = 0;
        while (k < m) {
            char a = hay[i + k], c = needle[k];
            if (a >= 'A' && a <= 'Z')
                a = (char)(a - 'A' + 'a');
            if (c >= 'A' && c <= 'Z')
                c = (char)(c - 'A' + 'a');
            if (a != c)
                break;
            k++;
        }
        if (k == m)
            return 1;
    }
    return 0;
}

static void write_violation(gasket_recorder *r, const char *line, size_t n, const char *source)
{
    while (n && (line[n - 1] == '\n' || line[n - 1] == '\r'))
        n--;
    buf_t j = {0};
    char ts[32];
    iso_now(ts);
    if (buf_fmt(&j, "{\"type\":\"violation\",\"ts\":\"%s\",\"run_id\":\"%s\",\"source\":\"%s\",\"line\":",
                ts, r->run_id, source) == 0 &&
        json_str_n(&j, line, n) == 0 && buf_str(&j, "}") == 0)
        rec_write_line(r, &j);
    buf_free(&j);
}

/* A refusal as the command reports it. macOS says "Operation not permitted";
 * Linux (Landlock) says "Permission denied", or "Read-only file system" for
 * the recorder's own files. Some agents (OpenCode) print "PermissionDenied". */
static void rec_violation(gasket_recorder *r, const char *line, size_t n, const char *source)
{
    if (!(contains_ci(line, n, "Operation not permitted") || contains_ci(line, n, "deny(") ||
          contains_ci(line, n, "Permission denied") ||
          contains_ci(line, n, "PermissionDenied") || contains_ci(line, n, "Read-only file system")))
        return;
    r->violations++;
    if (r->violations > MAX_VIOLATIONS)
        return;
    write_violation(r, line, n, source);
}

void gasket_recorder_os_violations(gasket_recorder *r, char *const *lines, size_t n)
{
    r->os_violations = (long)n;
    for (size_t i = 0; i < n && i < MAX_VIOLATIONS; i++)
        write_violation(r, lines[i], strlen(lines[i]), "os");
}

/* Process one complete stderr line (including '\n' if present). */
static void rec_err_line(gasket_recorder *r, const char *line, size_t n)
{
    if (contains_ci(line, n, "sandbox-exec is deprecated")) {
        r->filtered++;
        return;
    }
    write_all(STDERR_FILENO, line, n);
    stream_feed(&r->err, line, n);
    rec_violation(r, line, n, "stderr");
}

static void rec_err_feed(gasket_recorder *r, const char *data, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        r->errline[r->errline_len++] = data[i];
        if (data[i] == '\n' || r->errline_len == sizeof(r->errline)) {
            rec_err_line(r, r->errline, r->errline_len);
            r->errline_len = 0;
        }
    }
}

static int mkdir_p(const char *path)
{
    char tmp[PATH_MAX];
    if (snprintf(tmp, sizeof(tmp), "%s", path) >= (int)sizeof(tmp))
        return -1;
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) < 0 && errno != EEXIST)
                return -1;
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) < 0 && errno != EEXIST)
        return -1;
    return 0;
}

gasket_recorder *gasket_recorder_begin(const gasket_run_opts *opts, const char *project,
                                       size_t env_stripped, const char *profile_text)
{
    gasket_recorder *r = calloc(1, sizeof(*r));
    if (!r)
        return NULL;
    r->fd = -1;
    r->os_violations = -1;
    snprintf(r->project, sizeof(r->project), "%s", project);
    stream_init(&r->out);
    stream_init(&r->err);
    r->start_ms = now_ms();

    /* run_id: UTC timestamp + 32 random bits. */
    time_t t = time(NULL);
    struct tm tm;
    gmtime_r(&t, &tm);
    char stamp[32];
    strftime(stamp, sizeof(stamp), "%Y%m%dT%H%M%SZ", &tm);
    snprintf(r->run_id, sizeof(r->run_id), "%s-%08x", stamp, gasket_platform_random32());

    char dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/.gasket/runs", project);
    if (mkdir_p(dir) != 0) {
        fprintf(stderr, "gasket: cannot create %s: %s\n", dir, strerror(errno));
        free(r);
        return NULL;
    }
    snprintf(r->path, sizeof(r->path), "%s/%s.jsonl", dir, r->run_id);
    r->fd = open(r->path, O_WRONLY | O_CREAT | O_EXCL | O_APPEND | O_CLOEXEC, 0644);
    if (r->fd < 0) {
        fprintf(stderr, "gasket: cannot create %s: %s\n", r->path, strerror(errno));
        free(r);
        return NULL;
    }

    r->git_mode = is_git_repo(project);
    if (snapshot_take(&r->pre, project, r->git_mode) != 0) {
        fputs("gasket: cannot snapshot the workspace\n", stderr);
        close(r->fd);
        free(r);
        return NULL;
    }

    char policy_hash[65];
    gasket_sha256_hex(profile_text, strlen(profile_text), policy_hash);
    snprintf(r->result.policy_sha256, sizeof(r->result.policy_sha256), "%s", policy_hash);

    /* Canonical command hash: argv joined with NUL separators. */
    gasket_sha256_ctx ctx;
    gasket_sha256_init(&ctx);
    for (int i = 0; i < opts->argc; i++)
        gasket_sha256_update(&ctx, opts->argv[i], strlen(opts->argv[i]) + 1);
    unsigned char md[32];
    gasket_sha256_final(&ctx, md);
    digest_hex(md, r->result.command_sha256);
    r->pty = opts->pty == 1;
    r->result.pty = r->pty;
    gasket_options_sha256(opts, r->pty, r->result.options_sha256);

    buf_t j = {0};
    char ts[32];
    iso_now(ts);
    int rc = buf_fmt(&j, "{\"type\":\"run_start\",\"ts\":\"%s\",\"run_id\":\"%s\",\"gasket_version\":\"%s\","
                         "\"cwd\":", ts, r->run_id, GASKET_VERSION);
    rc |= json_str(&j, project);
    rc |= buf_str(&j, ",\"command\":[");
    for (int i = 0; i < opts->argc; i++) {
        if (i)
            rc |= buf_str(&j, ",");
        rc |= json_str(&j, opts->argv[i]);
    }
    rc |= buf_fmt(&j, "],\"command_sha256\":\"%s\",\"allow_net\":%s,\"allow_env\":[",
                  r->result.command_sha256, opts->allow_net ? "true" : "false");
    for (size_t i = 0; i < opts->allow_env_count; i++) {
        if (i)
            rc |= buf_str(&j, ",");
        rc |= json_str(&j, opts->allow_env[i]);
    }
    rc |= buf_str(&j, "],\"allow_path\":[");
    for (size_t i = 0; i < opts->allow_path_count; i++) {
        if (i)
            rc |= buf_str(&j, ",");
        rc |= json_str(&j, opts->allow_path[i]);
    }
    if (opts->allow_read_count) {
        rc |= buf_str(&j, "],\"allow_read\":[");
        for (size_t i = 0; i < opts->allow_read_count; i++) {
            if (i)
                rc |= buf_str(&j, ",");
            rc |= json_str(&j, opts->allow_read[i]);
        }
    }
    rc |= buf_fmt(&j, "],\"pty\":%s,\"options_sha256\":\"%s\"", opts->pty == 1 ? "true" : "false",
                  r->result.options_sha256);
    rc |= buf_fmt(&j, ",\"env_stripped\":%zu,\"policy_sha256\":\"%s\","
                      "\"workspace\":{\"mode\":\"%s\",\"files\":%zu,\"manifest_sha256\":\"%s\"",
                  env_stripped, policy_hash, r->git_mode ? "git" : "snapshot", r->pre.n,
                  r->pre.manifest_hash);
    if (r->git_mode)
        rc |= buf_fmt(&j, ",\"git_diff_sha256\":\"%s\"", r->pre.git_diff_hash);
    rc |= buf_str(&j, "}}");
    if (rc || rec_write_line(r, &j) != 0) {
        buf_free(&j);
        fputs("gasket: cannot write run record\n", stderr);
        snapshot_free(&r->pre);
        close(r->fd);
        free(r);
        return NULL;
    }
    buf_free(&j);
    return r;
}

void gasket_recorder_pump(gasket_recorder *r, int out_fd, int err_fd)
{
    struct pollfd pfd[2] = { { out_fd, POLLIN, 0 }, { err_fd, POLLIN, 0 } };
    int open_fds = 2;
    char chunk[16384];
    while (open_fds > 0) {
        int n = poll(pfd, 2, -1);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        for (int i = 0; i < 2; i++) {
            if (pfd[i].fd < 0 || !(pfd[i].revents & (POLLIN | POLLHUP | POLLERR)))
                continue;
            ssize_t got = read(pfd[i].fd, chunk, sizeof(chunk));
            if (got < 0 && errno == EINTR)
                continue;
            if (got <= 0) {
                close(pfd[i].fd);
                pfd[i].fd = -1;
                open_fds--;
                continue;
            }
            if (i == 0) {
                write_all(STDOUT_FILENO, chunk, (size_t)got);
                stream_feed(&r->out, chunk, (size_t)got);
                /* Agents often report a refusal on stdout. Output counts are
                 * used only when the OS log found nothing (see the receipt). */
                for (ssize_t k = 0; k < got; k++) {
                    r->outline[r->outline_len++] = chunk[k];
                    if (chunk[k] == '\n' || r->outline_len == sizeof(r->outline)) {
                        rec_violation(r, r->outline, r->outline_len, "stdout");
                        r->outline_len = 0;
                    }
                }
            } else {
                rec_err_feed(r, chunk, (size_t)got);
            }
        }
    }
    if (r->errline_len) {
        rec_err_line(r, r->errline, r->errline_len);
        r->errline_len = 0;
    }    if (r->outline_len) {
        rec_violation(r, r->outline, r->outline_len, "stdout");
        r->outline_len = 0;
    }
}

/* Canonical hash of everything that widened the sandbox for this run. */
void gasket_options_sha256(const gasket_run_opts *opts, int pty, char out[65])
{
    gasket_sha256_ctx ctx;
    gasket_sha256_init(&ctx);
    const char *net = opts->allow_net ? "allow_net=1\n" : "allow_net=0\n";
    gasket_sha256_update(&ctx, net, strlen(net));
    for (size_t i = 0; i < opts->allow_env_count; i++) {
        gasket_sha256_update(&ctx, "allow_env=", 10);
        gasket_sha256_update(&ctx, opts->allow_env[i], strlen(opts->allow_env[i]));
        gasket_sha256_update(&ctx, "\n", 1);
    }
    for (size_t i = 0; i < opts->allow_path_count; i++) {
        gasket_sha256_update(&ctx, "allow_path=", 11);
        gasket_sha256_update(&ctx, opts->allow_path[i], strlen(opts->allow_path[i]));
        gasket_sha256_update(&ctx, "\n", 1);
    }
    for (size_t i = 0; i < opts->allow_read_count; i++) { /* absent: same hash as before */
        gasket_sha256_update(&ctx, "allow_read=", 11);
        gasket_sha256_update(&ctx, opts->allow_read[i], strlen(opts->allow_read[i]));
        gasket_sha256_update(&ctx, "\n", 1);
    }
    gasket_sha256_update(&ctx, pty ? "pty=1\n" : "pty=0\n", 6);
    unsigned char md[32];
    gasket_sha256_final(&ctx, md);
    digest_hex(md, out);
}

volatile sig_atomic_t gasket_winch_pending = 0;

/* Remove complete "WARNING: sandbox-exec is deprecated..." lines from a chunk. */
static size_t strip_deprecation(gasket_recorder *r, char *data, size_t n)
{
    const char *needle = "WARNING: sandbox-exec is deprecated";
    size_t m = strlen(needle);
    size_t i = 0;
    while (i + m <= n) {
        if (memcmp(data + i, needle, m) == 0) {
            size_t e = i + m;
            while (e < n && data[e] != '\n')
                e++;
            if (e < n)
                e++;
            memmove(data + i, data + e, n - e);
            n -= e - i;
            r->filtered++;
        } else {
            i++;
        }
    }
    return n;
}

/*
 * Terminal mode: relay the user's keystrokes to the pseudo-terminal and the
 * child's terminal output to our stdout, recording it as "stdout" (stdout and
 * stderr are one stream on a terminal). Returns when the child closes it.
 */
void gasket_recorder_pump_pty(gasket_recorder *r, int master)
{
    struct pollfd pfd[2] = { { STDIN_FILENO, POLLIN, 0 }, { master, POLLIN, 0 } };
    char chunk[16384];
    char line[LINE_MAX_BUF];
    size_t line_len = 0;
    for (;;) {
        if (gasket_winch_pending) {
            gasket_winch_pending = 0;
            struct winsize ws;
            if (ioctl(STDIN_FILENO, TIOCGWINSZ, &ws) == 0)
                ioctl(master, TIOCSWINSZ, &ws);
        }
        int n = poll(pfd, 2, -1);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (pfd[0].fd >= 0 && (pfd[0].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t got = read(STDIN_FILENO, chunk, sizeof(chunk));
            if (got > 0)
                write_all(master, chunk, (size_t)got);
            else if (got == 0 || errno != EINTR)
                pfd[0].fd = -1; /* stdin closed: stop relaying input */
        }
        if (pfd[1].revents & (POLLIN | POLLHUP | POLLERR)) {
            ssize_t got = read(master, chunk, sizeof(chunk));
            if (got < 0 && errno == EINTR)
                continue;
            if (got <= 0)
                break; /* EIO once the child side is closed */
            size_t len = strip_deprecation(r, chunk, (size_t)got);
            write_all(STDOUT_FILENO, chunk, len);
            stream_feed(&r->out, chunk, len);
            for (size_t i = 0; i < len; i++) {
                line[line_len++] = chunk[i];
                if (chunk[i] == '\n' || line_len == sizeof(line)) {
                    rec_violation(r, line, line_len, "pty");
                    line_len = 0;
                }
            }
        }
    }
    if (line_len)
        rec_violation(r, line, line_len, "pty");
}

int gasket_recorder_end(gasket_recorder *r, int exit_code, const gasket_run_result **result)
{
    snapshot_t post;
    memset(&post, 0, sizeof(post));
    int rc = 0;
    buf_t changes = {0};
    size_t nchanges = 0;
    char diff_hash[65] = "";

    if (snapshot_take(&post, r->project, r->git_mode) != 0 ||
        snapshot_diff(&r->pre, &post, &changes, &nchanges) != 0) {
        fputs("gasket: cannot snapshot the workspace after the run\n", stderr);
        rc = -1;
    }
    gasket_sha256_hex(changes.p ? changes.p : "", changes.len, diff_hash);

    buf_t j = {0};
    char ts[32];
    iso_now(ts);
    int e = buf_fmt(&j, "{\"type\":\"run_end\",\"ts\":\"%s\",\"run_id\":\"%s\",\"exit_code\":%d,"
                        "\"duration_ms\":%lld,\"pty\":%s,\"stdout\":",
                    ts, r->run_id, exit_code, (long long)(now_ms() - r->start_ms),
                    r->pty ? "true" : "false");
    e |= stream_json(&j, &r->out);
    e |= buf_str(&j, ",\"stderr\":");
    e |= stream_json(&j, &r->err);
    /* The OS log sees refusals the command never prints, and does not count
     * an agent repeating an error in its own words, so it is used when it
     * found any. It can still drop entries in a heavy burst, so a log count
     * of 0 never hides refusals seen in the output. */
    int use_os = r->os_violations > 0 || (r->os_violations == 0 && r->violations == 0);
    size_t violations = use_os ? (size_t)r->os_violations : r->violations;
    e |= buf_fmt(&j, ",\"stderr_filtered_lines\":%zu,\"violation_count\":%zu,"
                     "\"violation_sources\":\"%s\","
                     "\"workspace\":{\"mode\":\"%s\",\"pre_manifest_sha256\":\"%s\","
                     "\"post_manifest_sha256\":\"%s\"",
                 r->filtered, violations, use_os ? "os" : "output",
                 r->git_mode ? "git" : "snapshot",
                 r->pre.manifest_hash, rc == 0 ? post.manifest_hash : "");
    if (r->git_mode)
        e |= buf_fmt(&j, ",\"pre_git_diff_sha256\":\"%s\",\"post_git_diff_sha256\":\"%s\"",
                     r->pre.git_diff_hash, rc == 0 ? post.git_diff_hash : "");
    e |= buf_fmt(&j, ",\"diff_sha256\":\"%s\",\"changed_files\":%zu,\"changes\":[", diff_hash, nchanges);
    /* changes: [{"op":"A","path":"..."}] (first MAX_CHANGES_LOGGED) */
    size_t logged = 0;
    for (size_t i = 0; changes.p && i < changes.len && logged < MAX_CHANGES_LOGGED;) {
        char *nl = memchr(changes.p + i, '\n', changes.len - i);
        size_t llen = nl ? (size_t)(nl - (changes.p + i)) : changes.len - i;
        const char *line = changes.p + i;
        const char *sp1 = memchr(line, ' ', llen);
        const char *sp2 = sp1 ? memchr(sp1 + 1, ' ', llen - (size_t)(sp1 + 1 - line)) : NULL;
        if (sp2) {
            if (logged)
                e |= buf_str(&j, ",");
            e |= buf_fmt(&j, "{\"op\":\"%c\",\"path\":", line[0]);
            e |= json_str_n(&j, sp2 + 1, llen - (size_t)(sp2 + 1 - line));
            e |= buf_str(&j, "}");
            logged++;
        }
        i += llen + 1;
    }
    e |= buf_fmt(&j, "],\"changes_truncated\":%s}}", nchanges > logged ? "true" : "false");
    if (e || rec_write_line(r, &j) != 0) {
        fputs("gasket: cannot write run record\n", stderr);
        rc = -1;
    }
    buf_free(&j);
    buf_free(&changes);

    r->result.exit_code = exit_code;
    r->result.violation_count = violations;
    snprintf(r->result.diff_sha256, sizeof(r->result.diff_sha256), "%s", diff_hash);
    snprintf(r->result.run_id, sizeof(r->result.run_id), "%s", r->run_id);
    snprintf(r->result.record_path, sizeof(r->result.record_path), "%s", r->path);
    if (result)
        *result = &r->result;

    snapshot_free(&post);
    snapshot_free(&r->pre);
    close(r->fd);
    r->fd = -1;
    return rc;
}

void gasket_recorder_free(gasket_recorder *r)
{
    if (!r)
        return;
    if (r->fd >= 0)
        close(r->fd);
    snapshot_free(&r->pre);
    free(r);
}
