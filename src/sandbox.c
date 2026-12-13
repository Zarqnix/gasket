/*
 * Gasket: the local sandbox and flight recorder for AI coding agents.
 * Copyright 2026 Zarqnix Private Limited
 * SPDX-License-Identifier: Apache-2.0
 *
 * OS-level containment, the parts that are the same on every platform:
 *   1. scrub sensitive inherited environment variables (--allow-env opts back in);
 *   2. prepare the platform sandbox (platform.h) bound to the cwd;
 *   3. run the command inside it, record the run and sign the receipt.
 */
#define _DARWIN_C_SOURCE 1
#include "gasket.h"
#include "platform.h"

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
#ifdef __APPLE__
#include <util.h>
#else
#include <pty.h>
#endif

extern char **environ;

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
 * Build the scrubbed environment for the child. TMPDIR is pointed at the
 * sandbox's temporary folder (the only writable area outside the project)
 * unless the caller explicitly allowed TMPDIR through. Returned array and strings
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
        size_t tl = strlen(gasket_platform_tmpdir()) + sizeof("TMPDIR=");
        env[out] = malloc(tl);
        if (env[out])
            snprintf(env[out], tl, "TMPDIR=%s", gasket_platform_tmpdir());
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
    gasket_sandbox sb;
    memset(&sb, 0, sizeof(sb));
    sb.opts = opts;
    char tmp[PATH_MAX];
    char *project = sb.project, *ssh = sb.home_ssh, *aws = sb.home_aws;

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
    if (snprintf(tmp, sizeof(tmp), "%s/.gasket", home_real) >= (int)sizeof(tmp) ||
        resolve_path(tmp, sb.home_gasket) != 0) {
        fputs("gasket: cannot resolve ~/.gasket\n", stderr);
        return GASKET_EXIT_SANDBOX;
    }

    /* Active policy: hashed into the receipt. */
    static char policy[16384 + 2 * GASKET_MAX_ALLOW_PATH * (2 * PATH_MAX + 16) + 4 * (PATH_MAX + 16)];
    if (gasket_platform_prepare(&sb, policy, sizeof(policy)) != 0)
        return GASKET_EXIT_SANDBOX;

    size_t stripped = 0;
    char **env = build_env(opts, &stripped);
    if (!env) {
        fputs("gasket: out of memory\n", stderr);
        gasket_platform_cleanup(&sb);
        return GASKET_EXIT_SANDBOX;
    }

    char **argv = calloc((size_t)opts->argc + 1, sizeof(char *));
    if (!argv) {
        free_env(env);
        gasket_platform_cleanup(&sb);
        fputs("gasket: out of memory\n", stderr);
        return GASKET_EXIT_SANDBOX;
    }
    for (int i = 0; i < opts->argc; i++)
        argv[i] = opts->argv[i];
    argv[opts->argc] = NULL;

    if (getenv("GASKET_DEBUG"))
        fprintf(stderr, "gasket: project=%s ssh=%s aws=%s stripped_env=%zu net=%s pty=%d allow_paths=%zu\n",
                project, ssh, aws, stripped, opts->allow_net ? "open" : "localhost", opts->pty,
                opts->allow_path_count);

    gasket_recorder *rec = gasket_recorder_begin(opts, project, stripped, policy);
    if (!rec) {
        free(argv);
        free_env(env);
        gasket_platform_cleanup(&sb);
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

    gasket_platform_watch_start(&sb);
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
            gasket_platform_cleanup(&sb);
            return GASKET_EXIT_SANDBOX;
        }
        pid = fork();
    }
    if (pid < 0) {
        perror(opts->pty ? "gasket: forkpty" : "gasket: fork");
        gasket_recorder_free(rec);
        free(argv);
        free_env(env);
        gasket_platform_cleanup(&sb);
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
        gasket_platform_exec(&sb, argv, env);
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
    char **os_lines = NULL;
    long os_n = gasket_platform_watch_stop(&sb, &os_lines);
    if (os_n >= 0)
        gasket_recorder_os_violations(rec, os_lines, (size_t)os_n);
    for (long i = 0; os_lines && i < os_n; i++)
        free(os_lines[i]);
    free(os_lines);
    sigaction(SIGINT, &old_int, NULL);
    sigaction(SIGQUIT, &old_quit, NULL);
    sigaction(SIGPIPE, &old_pipe, NULL);
    sigaction(SIGTERM, &old_term, NULL);
    sigaction(SIGHUP, &old_hup, NULL);
    free(argv);
    free_env(env);
    gasket_platform_cleanup(&sb);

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
