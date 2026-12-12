/*
 * Gasket — the local sandbox and flight recorder for AI coding agents.
 * Copyright 2026 Zarqnix Private Limited
 * SPDX-License-Identifier: Apache-2.0
 *
 * sandbox.c — OS-level containment:
 *   1. scrub sensitive inherited environment variables (--allow-env opts back in);
 *   2. write a temporary (deny default) Seatbelt profile bound to the cwd;
 *   3. run the command under /usr/bin/sandbox-exec and return its exit status.
 */
#define _DARWIN_C_SOURCE 1
#include "gasket.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
#include <util.h>

extern char **environ;

#define SANDBOX_EXEC "/usr/bin/sandbox-exec"

/* ------------------------------------------------------------------------ */
/* Environment scrubbing                                                     */
/* ------------------------------------------------------------------------ */

/* Exact names always stripped unless allowed. */
static const char *const SENSITIVE_EXACT[] = {
    "AWS_SECRET_ACCESS_KEY", "AWS_ACCESS_KEY_ID", "AWS_SESSION_TOKEN",
    "GITHUB_TOKEN", "GH_TOKEN", "GITLAB_TOKEN", "NPM_TOKEN",
    "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY",
    "GOOGLE_APPLICATION_CREDENTIALS", "AZURE_CLIENT_SECRET",
    "SSH_AUTH_SOCK", "GPG_AGENT_INFO", "DATABASE_URL",
    NULL
};

/* Upper-cased substrings that mark a variable as a credential. */
static const char *const SENSITIVE_SUBSTR[] = {
    "SECRET", "TOKEN", "PASSWORD", "PASSWD", "API_KEY", "APIKEY",
    "PRIVATE_KEY", "ACCESS_KEY", "CREDENTIAL", "AUTH",
    NULL
};

/* Prefixes whose whole namespace is credential material. */
static const char *const SENSITIVE_PREFIX[] = { "AWS_", NULL };

static int name_matches(const char *entry, size_t len, const char *name)
{
    return strlen(name) == len && strncmp(entry, name, len) == 0;
}

int gasket_env_is_sensitive(const char *name, size_t len)
{
    char up[256];
    if (len >= sizeof(up))
        return 1; /* absurdly long names are suspicious; drop them */
    for (size_t i = 0; i < len; i++)
        up[i] = (char)toupper((unsigned char)name[i]);
    up[len] = '\0';

    for (size_t i = 0; SENSITIVE_EXACT[i]; i++)
        if (strcmp(up, SENSITIVE_EXACT[i]) == 0)
            return 1;
    for (size_t i = 0; SENSITIVE_PREFIX[i]; i++)
        if (strncmp(up, SENSITIVE_PREFIX[i], strlen(SENSITIVE_PREFIX[i])) == 0)
            return 1;
    for (size_t i = 0; SENSITIVE_SUBSTR[i]; i++)
        if (strstr(up, SENSITIVE_SUBSTR[i]) != NULL)
            return 1;
    return 0;
}

static int env_allowed(const gasket_run_opts *opts, const char *entry, size_t len)
{
    for (size_t i = 0; i < opts->allow_env_count; i++)
        if (name_matches(entry, len, opts->allow_env[i]))
            return 1;
    return 0;
}

/*
 * Build the scrubbed environment for the child. TMPDIR is pointed at
 * /private/tmp (the only writable area outside the project) unless the
 * caller explicitly allowed TMPDIR through. Returned array and strings
 * are heap-allocated; the caller frees them with free_env().
 */
static char **build_env(const gasket_run_opts *opts, size_t *stripped)
{
    size_t n = 0;
    while (environ[n])
        n++;
    char **env = calloc(n + 2, sizeof(char *));
    if (!env)
        return NULL;

    size_t out = 0;
    int tmpdir_allowed = 0;
    *stripped = 0;
    for (size_t i = 0; i < n; i++) {
        const char *e = environ[i];
        const char *eq = strchr(e, '=');
        if (!eq)
            continue;
        size_t len = (size_t)(eq - e);
        int allowed = env_allowed(opts, e, len);
        if (name_matches(e, len, "TMPDIR")) {
            if (allowed) {
                tmpdir_allowed = 1;
            } else {
                continue; /* replaced below */
            }
        } else if (!allowed && gasket_env_is_sensitive(e, len)) {
            (*stripped)++;
            continue;
        }
        env[out] = strdup(e);
        if (!env[out])
            goto oom;
        out++;
    }
    if (!tmpdir_allowed) {
        env[out] = strdup("TMPDIR=/private/tmp/");
        if (!env[out])
            goto oom;
        out++;
    }
    env[out] = NULL;
    return env;
oom:
    for (size_t i = 0; i < out; i++)
        free(env[i]);
    free(env);
    return NULL;
}

static void free_env(char **env)
{
    if (!env)
        return;
    for (size_t i = 0; env[i]; i++)
        free(env[i]);
    free(env);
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

const char *gasket_profile_text(const gasket_run_opts *opts, char *buf, size_t cap)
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
const char *gasket_git_profile(const char *git, const char *project, char *buf, size_t cap)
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

/* realpath() that also works for paths that do not exist yet: resolve the
 * parent and append the last component. */
static int resolve_path(const char *in, char out[PATH_MAX])
{
    if (realpath(in, out))
        return 0;
    if (errno != ENOENT)
        return -1;
    char tmp[PATH_MAX];
    if (snprintf(tmp, sizeof(tmp), "%s", in) >= (int)sizeof(tmp))
        return -1;
    char *slash = strrchr(tmp, '/');
    if (!slash || slash == tmp)
        return -1;
    *slash = '\0';
    char parent[PATH_MAX];
    if (!realpath(tmp, parent))
        return -1;
    if (snprintf(out, PATH_MAX, "%s/%s", parent, slash + 1) >= PATH_MAX)
        return -1;
    return 0;
}

static const char *home_dir(void)
{
    const char *h = getenv("HOME");
    if (h && h[0] == '/')
        return h;
    struct passwd *pw = getpwuid(getuid());
    return (pw && pw->pw_dir) ? pw->pw_dir : NULL;
}

/* ------------------------------------------------------------------------ */
/* Launch                                                                    */
/* ------------------------------------------------------------------------ */

static void on_winch(int sig)
{
    (void)sig;
    gasket_winch_pending = 1;
}

static volatile pid_t g_child = 0;
static void on_term(int sig)
{
    if (g_child > 0)
        kill(g_child, sig); /* forward; we exit when the child does */
}

int gasket_sandbox_run(const gasket_run_opts *in_opts)
{
    gasket_run_opts eff = *in_opts;
    if (eff.pty < 0)
        eff.pty = isatty(STDIN_FILENO) && isatty(STDOUT_FILENO);
    const gasket_run_opts *opts = &eff;
    char project[PATH_MAX], ssh[PATH_MAX], aws[PATH_MAX], tmp[PATH_MAX];

    if (!getcwd(tmp, sizeof(tmp)) || !realpath(tmp, project)) {
        perror("gasket: cannot resolve working directory");
        return GASKET_EXIT_SANDBOX;
    }
    if (strcmp(project, "/") == 0) {
        fputs("gasket: refusing to use / as the project workspace\n", stderr);
        return GASKET_EXIT_SANDBOX;
    }
    const char *home = home_dir();
    if (!home) {
        fputs("gasket: cannot determine HOME\n", stderr);
        return GASKET_EXIT_SANDBOX;
    }
    char home_real[PATH_MAX];
    if (resolve_path(home, home_real) != 0) {
        fprintf(stderr, "gasket: cannot resolve HOME %s\n", home);
        return GASKET_EXIT_SANDBOX;
    }
    if (snprintf(tmp, sizeof(tmp), "%s/.ssh", home_real) >= (int)sizeof(tmp) ||
        resolve_path(tmp, ssh) != 0 ||
        snprintf(tmp, sizeof(tmp), "%s/.aws", home_real) >= (int)sizeof(tmp) ||
        resolve_path(tmp, aws) != 0) {
        fputs("gasket: cannot resolve ~/.ssh or ~/.aws\n", stderr);
        return GASKET_EXIT_SANDBOX;
    }

    /* Write the temporary profile. */
    static char profile[8192 + GASKET_MAX_ALLOW_PATH * (2 * PATH_MAX + 16)];
    if (!gasket_profile_text(opts, profile, sizeof(profile))) {
        fputs("gasket: internal error: profile too large\n", stderr);
        return GASKET_EXIT_SANDBOX;
    }
    char sb_path[] = "/private/tmp/gasket-XXXXXX.sb";
    int fd = mkstemps(sb_path, 3);
    if (fd < 0) {
        perror("gasket: cannot create sandbox profile");
        return GASKET_EXIT_SANDBOX;
    }
    size_t plen = strlen(profile);
    if (write(fd, profile, plen) != (ssize_t)plen) {
        perror("gasket: cannot write sandbox profile");
        close(fd);
        unlink(sb_path);
        return GASKET_EXIT_SANDBOX;
    }
    close(fd);

    size_t stripped = 0;
    char **env = build_env(opts, &stripped);
    if (!env) {
        fputs("gasket: out of memory\n", stderr);
        unlink(sb_path);
        return GASKET_EXIT_SANDBOX;
    }

    /* sandbox-exec -f <sb> -D PROJECT_DIR=.. -D HOME_SSH=.. -D HOME_AWS=.. -- cmd... */
    char d_project[PATH_MAX + 16], d_ssh[PATH_MAX + 16], d_aws[PATH_MAX + 16];
    char d_gasket[PATH_MAX + 16], gasket_home[PATH_MAX];
    if (snprintf(tmp, sizeof(tmp), "%s/.gasket", home_real) >= (int)sizeof(tmp) ||
        resolve_path(tmp, gasket_home) != 0) {
        fputs("gasket: cannot resolve ~/.gasket\n", stderr);
        free_env(env);
        unlink(sb_path);
        return GASKET_EXIT_SANDBOX;
    }
    snprintf(d_gasket, sizeof(d_gasket), "HOME_GASKET=%s", gasket_home);
    snprintf(d_project, sizeof(d_project), "PROJECT_DIR=%s", project);
    snprintf(d_ssh, sizeof(d_ssh), "HOME_SSH=%s", ssh);
    snprintf(d_aws, sizeof(d_aws), "HOME_AWS=%s", aws);

    size_t fixed = 12;
    char **argv = calloc(fixed + (size_t)opts->argc + 1, sizeof(char *));
    if (!argv) {
        free_env(env);
        unlink(sb_path);
        fputs("gasket: out of memory\n", stderr);
        return GASKET_EXIT_SANDBOX;
    }
    size_t k = 0;
    argv[k++] = (char *)SANDBOX_EXEC;
    argv[k++] = (char *)"-f";
    argv[k++] = sb_path;
    argv[k++] = (char *)"-D";
    argv[k++] = d_project;
    argv[k++] = (char *)"-D";
    argv[k++] = d_ssh;
    argv[k++] = (char *)"-D";
    argv[k++] = d_aws;
    argv[k++] = (char *)"-D";
    argv[k++] = d_gasket;
    argv[k++] = (char *)"--";
    for (int i = 0; i < opts->argc; i++)
        argv[k++] = opts->argv[i];
    argv[k] = NULL;

    if (getenv("GASKET_DEBUG"))
        fprintf(stderr, "gasket: project=%s ssh=%s aws=%s stripped_env=%zu net=%s pty=%d allow_paths=%zu profile=%s\n",
                project, ssh, aws, stripped, opts->allow_net ? "open" : "localhost", opts->pty,
                opts->allow_path_count, sb_path);

    /* Active policy = profile text + the parameter values it is bound to. */
    static char policy[sizeof(profile) + 4 * (PATH_MAX + 16)];
    snprintf(policy, sizeof(policy), "%s\n;; %s\n;; %s\n;; %s\n;; %s\n", profile, d_project, d_ssh,
             d_aws, d_gasket);

    gasket_recorder *rec = gasket_recorder_begin(opts, project, stripped, policy);
    if (!rec) {
        free(argv);
        free_env(env);
        unlink(sb_path);
        return GASKET_EXIT_SANDBOX;
    }

    /* Ignore terminal signals in the parent while the child runs (the child
     * still receives them); forward SIGTERM/SIGHUP to the child. */
    struct sigaction ign, act, old_int, old_quit, old_pipe, old_term, old_hup, old_winch;
    memset(&ign, 0, sizeof(ign));
    ign.sa_handler = SIG_IGN;
    sigemptyset(&ign.sa_mask);
    memset(&act, 0, sizeof(act));
    sigemptyset(&act.sa_mask);

    int out_pipe[2] = { -1, -1 }, err_pipe[2] = { -1, -1 }, master = -1;
    struct termios orig;
    int have_termios = 0;
    pid_t pid;

    if (opts->pty) {
        struct winsize ws, *wsp = NULL;
        if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 || ioctl(STDIN_FILENO, TIOCGWINSZ, &ws) == 0)
            wsp = &ws;
        have_termios = tcgetattr(STDIN_FILENO, &orig) == 0;
        pid = forkpty(&master, NULL, have_termios ? &orig : NULL, wsp);
    } else {
        if (pipe(out_pipe) < 0 || pipe(err_pipe) < 0) {
            perror("gasket: pipe");
            gasket_recorder_free(rec);
            free(argv);
            free_env(env);
            unlink(sb_path);
            return GASKET_EXIT_SANDBOX;
        }
        pid = fork();
    }
    if (pid < 0) {
        perror(opts->pty ? "gasket: forkpty" : "gasket: fork");
        gasket_recorder_free(rec);
        free(argv);
        free_env(env);
        unlink(sb_path);
        return GASKET_EXIT_SANDBOX;
    }
    if (pid == 0) {
        if (!opts->pty) {
            dup2(out_pipe[1], STDOUT_FILENO);
            dup2(err_pipe[1], STDERR_FILENO);
            close(out_pipe[0]);
            close(out_pipe[1]);
            close(err_pipe[0]);
            close(err_pipe[1]);
        }
        execve(SANDBOX_EXEC, argv, env);
        fprintf(stderr, "gasket: cannot execute %s: %s\n", SANDBOX_EXEC, strerror(errno));
        _exit(GASKET_EXIT_SANDBOX);
    }

    g_child = pid;
    sigaction(SIGINT, &ign, &old_int);
    sigaction(SIGQUIT, &ign, &old_quit);
    sigaction(SIGPIPE, &ign, &old_pipe);
    act.sa_handler = on_term;
    sigaction(SIGTERM, &act, &old_term);
    sigaction(SIGHUP, &act, &old_hup);

    if (opts->pty) {
        act.sa_handler = on_winch; /* no SA_RESTART: poll() wakes with EINTR */
        sigaction(SIGWINCH, &act, &old_winch);
        if (have_termios) {
            struct termios raw = orig;
            cfmakeraw(&raw);
            tcsetattr(STDIN_FILENO, TCSANOW, &raw);
        }
        gasket_recorder_pump_pty(rec, master);
        if (have_termios)
            tcsetattr(STDIN_FILENO, TCSANOW, &orig);
        sigaction(SIGWINCH, &old_winch, NULL);
        close(master);
    } else {
        close(out_pipe[1]);
        close(err_pipe[1]);
        gasket_recorder_pump(rec, out_pipe[0], err_pipe[0]);
    }

    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
        ;
    g_child = 0;
    sigaction(SIGINT, &old_int, NULL);
    sigaction(SIGQUIT, &old_quit, NULL);
    sigaction(SIGPIPE, &old_pipe, NULL);
    sigaction(SIGTERM, &old_term, NULL);
    sigaction(SIGHUP, &old_hup, NULL);
    free(argv);
    free_env(env);
    unlink(sb_path);

    int code = WIFEXITED(status) ? WEXITSTATUS(status)
             : WIFSIGNALED(status) ? 128 + WTERMSIG(status) : GASKET_EXIT_SANDBOX;
    const gasket_run_result *res = NULL;
    int rec_rc = gasket_recorder_end(rec, code, &res);
    if (rec_rc == 0 && res && getenv("GASKET_DEBUG"))
        fprintf(stderr, "gasket: recorded %s\n", res->record_path);
    int rcpt_rc = (rec_rc == 0 && res) ? gasket_receipt_write(project, opts, res) : -1;
    gasket_recorder_free(rec);
    if (rec_rc != 0 || rcpt_rc != 0)
        return GASKET_EXIT_SANDBOX;
    return code;
}
