/*
 * Gasket: the local sandbox and flight recorder for AI coding agents.
 * Copyright 2026 Zarqnix Private Limited
 * SPDX-License-Identifier: Apache-2.0
 *
 * platform.h on Linux. No root and no third-party code:
 *   - Landlock (kernel 6.2+, ABI 3+) is the deny-by-default file policy: read
 *     the system folders, read and write the project, the temporary folder and
 *     every --allow-path folder, nothing else.
 *   - A user namespace makes the rest possible without root. A mount namespace
 *     covers secrets inside allowed folders (.env files, ~/.ssh, ~/.aws,
 *     ~/.gasket) with an unreadable file or folder, makes the recorder's files
 *     read-only, and hides desktop sockets (the session bus that reaches the
 *     keyring, X11). Landlock cannot express a deny, so this is how Gasket's
 *     last-match denials are kept.
 *   - A PID namespace with a fresh /proc hides every other process, and with
 *     it their environment variables. Background processes the agent starts
 *     end with the run.
 *   - Without --allow-net, a network namespace gives the agent its own
 *     loopback and no route out. Services on the host's localhost are not
 *     reachable at all.
 *   - Every capability is dropped and no_new_privs is set before the command
 *     runs, so the agent cannot undo any of the above.
 */
#define _GNU_SOURCE 1
#include "platform.h"

#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <limits.h>
#include <linux/capability.h>
#include <net/if.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

/* ------------------------------------------------------------------------ */
/* Landlock (declared here so that old kernel headers still build)          */
/* ------------------------------------------------------------------------ */

#ifndef SYS_landlock_create_ruleset
#define SYS_landlock_create_ruleset 444
#define SYS_landlock_add_rule 445
#define SYS_landlock_restrict_self 446
#endif

#define LL_CREATE_RULESET_VERSION (1U << 0)
#define LL_RULE_PATH_BENEATH 1

#define LL_FS_EXECUTE (1ULL << 0)
#define LL_FS_WRITE_FILE (1ULL << 1)
#define LL_FS_READ_FILE (1ULL << 2)
#define LL_FS_READ_DIR (1ULL << 3)
#define LL_FS_REMOVE_DIR (1ULL << 4)
#define LL_FS_REMOVE_FILE (1ULL << 5)
#define LL_FS_MAKE_CHAR (1ULL << 6)
#define LL_FS_MAKE_DIR (1ULL << 7)
#define LL_FS_MAKE_REG (1ULL << 8)
#define LL_FS_MAKE_SOCK (1ULL << 9)
#define LL_FS_MAKE_FIFO (1ULL << 10)
#define LL_FS_MAKE_BLOCK (1ULL << 11)
#define LL_FS_MAKE_SYM (1ULL << 12)
#define LL_FS_REFER (1ULL << 13)    /* ABI 2 */
#define LL_FS_TRUNCATE (1ULL << 14) /* ABI 3 */
#define LL_FS_IOCTL_DEV (1ULL << 15) /* ABI 5 */

#define LL_SCOPE_ABSTRACT_UNIX_SOCKET (1ULL << 0) /* ABI 6 */
#define LL_SCOPE_SIGNAL (1ULL << 1)               /* ABI 6 */

struct ll_ruleset_attr {
    uint64_t handled_access_fs;
    uint64_t handled_access_net;
    uint64_t scoped;
};

struct ll_path_beneath_attr {
    uint64_t allowed_access;
    int32_t parent_fd;
} __attribute__((packed));

#define LL_MIN_ABI 3

#define LL_READ (LL_FS_EXECUTE | LL_FS_READ_FILE | LL_FS_READ_DIR)
#define LL_FILE_RIGHTS (LL_FS_EXECUTE | LL_FS_WRITE_FILE | LL_FS_READ_FILE | LL_FS_TRUNCATE | LL_FS_IOCTL_DEV)

static int ll_abi(void)
{
    long abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LL_CREATE_RULESET_VERSION);
    return abi < 0 ? -1 : (int)abi;
}

static uint64_t ll_all_fs(int abi)
{
    uint64_t a = LL_FS_EXECUTE | LL_FS_WRITE_FILE | LL_FS_READ_FILE | LL_FS_READ_DIR |
                 LL_FS_REMOVE_DIR | LL_FS_REMOVE_FILE | LL_FS_MAKE_CHAR | LL_FS_MAKE_DIR |
                 LL_FS_MAKE_REG | LL_FS_MAKE_SOCK | LL_FS_MAKE_FIFO | LL_FS_MAKE_BLOCK |
                 LL_FS_MAKE_SYM;
    if (abi >= 2)
        a |= LL_FS_REFER;
    if (abi >= 3)
        a |= LL_FS_TRUNCATE;
    if (abi >= 5)
        a |= LL_FS_IOCTL_DEV;
    return a;
}

static int ll_ruleset(int abi)
{
    struct ll_ruleset_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.handled_access_fs = ll_all_fs(abi);
    size_t size = offsetof(struct ll_ruleset_attr, handled_access_net); /* ABI 1-3 layout */
    if (abi >= 6) {
        attr.scoped = LL_SCOPE_ABSTRACT_UNIX_SOCKET | LL_SCOPE_SIGNAL;
        size = sizeof(attr);
    } else if (abi >= 4) {
        size = offsetof(struct ll_ruleset_attr, scoped);
    }
    return (int)syscall(SYS_landlock_create_ruleset, &attr, size, 0);
}

/* Allow access beneath path. Missing paths are skipped (returns 0). */
static int ll_allow(int rs, int abi, const char *path, uint64_t access)
{
    int fd = open(path, O_PATH | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT || errno == ENOTDIR || errno == EACCES ? 0 : -1;
    struct stat st;
    if (fstat(fd, &st) < 0) {
        close(fd);
        return -1;
    }
    struct ll_path_beneath_attr pb = { .allowed_access = access & ll_all_fs(abi), .parent_fd = fd };
    if (!S_ISDIR(st.st_mode))
        pb.allowed_access &= LL_FILE_RIGHTS;
    int rc = pb.allowed_access == 0 ? 0
           : (int)syscall(SYS_landlock_add_rule, rs, LL_RULE_PATH_BENEATH, &pb, 0);
    close(fd);
    return rc;
}

/* ------------------------------------------------------------------------ */
/* Policy                                                                    */
/* ------------------------------------------------------------------------ */

/* Read-only system locations. */
static const char *const RO_PATHS[] = {
    "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/opt", "/snap", "/nix/store",
    "/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d", "/etc/alternatives",
    "/etc/passwd", "/etc/group", "/etc/nsswitch.conf", "/etc/hosts", "/etc/host.conf",
    "/etc/gai.conf", "/etc/services", "/etc/protocols", "/etc/localtime", "/etc/timezone",
    "/etc/ssl", "/etc/ca-certificates", "/etc/ca-certificates.conf", "/etc/pki",
    "/etc/crypto-policies", "/etc/gitconfig", "/etc/terminfo", "/etc/mime.types",
    "/etc/os-release", "/etc/inputrc", "/etc/locale.alias", "/etc/papersize",
    "/sys/devices/system/cpu", "/sys/fs/cgroup", "/proc",
    NULL
};
/* Read only with --allow-net: DNS configuration. */
static const char *const NET_RO_PATHS[] = { "/etc/resolv.conf", NULL };
/* Device nodes (read, write and ioctl, never execute). */
static const char *const DEV_PATHS[] = {
    "/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom", "/dev/tty",
    "/dev/ptmx", "/dev/pts", NULL
};

typedef struct {
    int abi;
    int private_tmp;           /* 1: fresh tmpfs on /tmp; 0: TMPDIR is run_dir */
    char run_dir[PATH_MAX];    /* /tmp/gasket-XXXXXX, created by the parent */
    char tmpdir[PATH_MAX + 2]; /* TMPDIR for the command */
    char blocked_file[PATH_MAX];
    char blocked_dir[PATH_MAX];
} linux_state;

static linux_state g_state;
static char g_tmpdir[PATH_MAX + 2] = "/tmp/";
const char *gasket_platform_tmpdir(void)
{
    return g_tmpdir;
}

static int path_within(const char *path, const char *dir)
{
    size_t n = strlen(dir);
    return strncmp(path, dir, n) == 0 && (path[n] == '\0' || path[n] == '/' || (n == 1 && dir[0] == '/'));
}

static void die(const char *what)
{
    fprintf(stderr, "gasket: sandbox setup failed: %s: %s\n", what, strerror(errno));
    _exit(GASKET_EXIT_SANDBOX);
}

static int try_write(const char *path, const char *text)
{
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    ssize_t n = (ssize_t)strlen(text);
    int ok = write(fd, text, (size_t)n) == n;
    close(fd);
    return ok ? 0 : -1;
}

/* Can this process create a user namespace and map itself into it? Ubuntu
 * 23.10+ can forbid it. Without Gasket's AppArmor profile, unshare() can still
 * succeed there while the mapping fails, so test the mapping too. */
static int userns_works(void)
{
    uid_t uid = getuid();
    pid_t pid = fork();
    if (pid < 0)
        return 0;
    if (pid == 0) {
        char map[64];
        snprintf(map, sizeof(map), "%u %u 1\n", (unsigned)uid, (unsigned)uid);
        _exit(unshare(CLONE_NEWUSER) == 0 && try_write("/proc/self/setgroups", "deny") == 0 &&
                      try_write("/proc/self/uid_map", map) == 0
                  ? 0
                  : 1);
    }
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
        ;
    return WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

static int append(char *buf, size_t cap, size_t *len, const char *fmt, const char *a)
{
    int n = snprintf(buf + *len, cap - *len, fmt, a);
    if (n < 0 || (size_t)n >= cap - *len)
        return -1;
    *len += (size_t)n;
    return 0;
}

int gasket_platform_prepare(gasket_sandbox *sb, char *policy, size_t cap)
{
    linux_state *st = &g_state;
    memset(st, 0, sizeof(*st));
    sb->impl = st;

    st->abi = ll_abi();
    if (st->abi < LL_MIN_ABI) {
        if (st->abi < 0)
            fputs("gasket: this kernel has no Landlock support (Linux 6.2 or later with Landlock "
                  "enabled is needed). Refusing to run without a sandbox.\n", stderr);
        else
            fprintf(stderr, "gasket: Landlock ABI %d is too old (need %d, Linux 6.2 or later). "
                            "Refusing to run without a sandbox.\n", st->abi, LL_MIN_ABI);
        return -1;
    }
    if (!userns_works()) {
        fputs("gasket: this system does not let Gasket create its sandbox (unprivileged user\n"
              "  namespaces are blocked). Refusing to run without a sandbox.\n"
              "  On Ubuntu 23.10 or later, install Gasket's AppArmor profile once:\n"
              "    curl -fsSLo gasket.apparmor https://raw.githubusercontent.com/Zarqnix/gasket/main/packaging/apparmor/gasket\n"
              "    sudo install -m 0644 gasket.apparmor /etc/apparmor.d/gasket\n"
              "    sudo apparmor_parser -r /etc/apparmor.d/gasket\n"
              "  It covers gasket in /usr/local/bin, /usr/bin and ~/.local/bin.\n", stderr);
        return -1;
    }

    /* The per-run folder holds the unreadable stand-ins for secrets, and is
     * the temporary folder when the project itself lives under /tmp. */
    snprintf(st->run_dir, sizeof(st->run_dir), "%s", "/tmp/gasket-XXXXXX");
    if (!mkdtemp(st->run_dir)) {
        perror("gasket: cannot create a temporary folder in /tmp");
        st->run_dir[0] = '\0';
        return -1;
    }
    snprintf(st->blocked_file, sizeof(st->blocked_file), "%s/.blocked-file", st->run_dir);
    snprintf(st->blocked_dir, sizeof(st->blocked_dir), "%s/.blocked-dir", st->run_dir);
    int fd = open(st->blocked_file, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0);
    if (fd < 0 || close(fd) != 0 || mkdir(st->blocked_dir, 0) != 0) {
        perror("gasket: cannot prepare the sandbox");
        gasket_platform_cleanup(sb);
        return -1;
    }

    /* A fresh /tmp, unless the project or an allowed folder lives there. */
    st->private_tmp = 1;
    char tmp_real[PATH_MAX];
    if (!realpath("/tmp", tmp_real))
        snprintf(tmp_real, sizeof(tmp_real), "%s", "/tmp");
    if (path_within(sb->project, tmp_real))
        st->private_tmp = 0;
    for (size_t i = 0; i < sb->opts->allow_path_count; i++)
        if (path_within(sb->opts->allow_path[i], tmp_real) || path_within(tmp_real, sb->opts->allow_path[i]))
            st->private_tmp = 0;
    snprintf(st->tmpdir, sizeof(st->tmpdir), "%s/", st->private_tmp ? "/tmp" : st->run_dir);
    snprintf(g_tmpdir, sizeof(g_tmpdir), "%s", st->tmpdir);

    /* Describe the active policy. It is hashed into the receipt. */
    size_t len = 0;
    char abi[16];
    snprintf(abi, sizeof(abi), "%d", st->abi);
    int e = append(policy, cap, &len, "gasket-linux-policy 1\nlandlock_abi %s\n", abi);
    e |= append(policy, cap, &len, "namespaces user,mount,pid%s\n", sb->opts->allow_net ? "" : ",net");
    e |= append(policy, cap, &len, "network %s\n", sb->opts->allow_net ? "open" : "loopback-only");
    for (size_t i = 0; RO_PATHS[i]; i++)
        e |= append(policy, cap, &len, "read %s\n", RO_PATHS[i]);
    if (sb->opts->allow_net)
        for (size_t i = 0; NET_RO_PATHS[i]; i++)
            e |= append(policy, cap, &len, "read %s\n", NET_RO_PATHS[i]);
    for (size_t i = 0; DEV_PATHS[i]; i++)
        e |= append(policy, cap, &len, "device %s\n", DEV_PATHS[i]);
    e |= append(policy, cap, &len, "write %s\n", sb->project);
    e |= append(policy, cap, &len, "write %s (temporary)\n", st->private_tmp ? "/tmp" : st->run_dir);
    for (size_t i = 0; i < sb->opts->allow_path_count; i++)
        e |= append(policy, cap, &len, "write %s (--allow-path)\n", sb->opts->allow_path[i]);
    for (size_t i = 0; i < sb->opts->allow_read_count; i++)
        e |= append(policy, cap, &len, "read %s (--allow-read)\n", sb->opts->allow_read[i]);
    e |= append(policy, cap, &len, "deny %s\n", sb->home_ssh);
    e |= append(policy, cap, &len, "deny %s\n", sb->home_aws);
    e |= append(policy, cap, &len, "deny %s\n", sb->home_gasket);
    e |= append(policy, cap, &len, "deny %s\n", ".env and .env.* files in allowed folders");
    e |= append(policy, cap, &len, "read-only %s/.gasket\n", sb->project);
    e |= append(policy, cap, &len, "read-only %s/" GASKET_RECEIPT_FILE "\n", sb->project);
    e |= append(policy, cap, &len, "hidden %s\n", "/run/user/<uid>, /tmp/.X11-unix, /tmp/.ICE-unix");
    if (e) {
        fputs("gasket: internal error: policy too large\n", stderr);
        gasket_platform_cleanup(sb);
        return -1;
    }
    if (getenv("GASKET_DEBUG"))
        fprintf(stderr, "gasket: landlock abi=%d tmp=%s\n", st->abi, st->tmpdir);
    return 0;
}

static int remove_cb(const char *path, const struct stat *st, int type, struct FTW *ftw)
{
    (void)st;
    (void)ftw;
    if (type == FTW_DP)
        rmdir(path);
    else
        unlink(path);
    return 0;
}

void gasket_platform_cleanup(gasket_sandbox *sb)
{
    linux_state *st = sb->impl;
    if (!st || !st->run_dir[0])
        return;
    /* Every process of the run has ended (they die with the PID namespace),
     * so nothing can change the folder while it is removed. Links are
     * removed, never followed. */
    chmod(st->blocked_dir, 0700);
    nftw(st->run_dir, remove_cb, 16, FTW_DEPTH | FTW_PHYS | FTW_MOUNT);
    st->run_dir[0] = '\0';
}

/* ------------------------------------------------------------------------ */
/* Child setup                                                               */
/* ------------------------------------------------------------------------ */

static void write_file(const char *path, const char *text)
{
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0)
        die(path);
    ssize_t n = (ssize_t)strlen(text);
    if (write(fd, text, (size_t)n) != n)
        die(path);
    close(fd);
}

/* Enter new user and mount namespaces (plus net when asked), keeping our own
 * uid and gid. */
static void enter_namespaces(int flags)
{
    uid_t uid = getuid();
    gid_t gid = getgid();
    if (unshare(CLONE_NEWUSER | CLONE_NEWNS | flags) != 0)
        die("unshare");
    char map[64];
    write_file("/proc/self/setgroups", "deny");
    snprintf(map, sizeof(map), "%u %u 1\n", (unsigned)uid, (unsigned)uid);
    write_file("/proc/self/uid_map", map);
    snprintf(map, sizeof(map), "%u %u 1\n", (unsigned)gid, (unsigned)gid);
    write_file("/proc/self/gid_map", map);
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0)
        die("mount propagation");
    if (flags & CLONE_NEWNET) {
        int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        struct ifreq ifr;
        memset(&ifr, 0, sizeof(ifr));
        snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", "lo");
        ifr.ifr_flags = IFF_UP | IFF_RUNNING;
        if (s < 0 || ioctl(s, SIOCSIFFLAGS, &ifr) != 0)
            die("loopback");
        close(s);
    }
}

/* Drop every capability held in the user namespace and forbid gaining any. */
static void drop_privileges(void)
{
    for (int c = 0; c <= 63; c++)
        prctl(PR_CAPBSET_DROP, c, 0, 0, 0);
    prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
    struct __user_cap_header_struct h = { _LINUX_CAPABILITY_VERSION_3, 0 };
    struct __user_cap_data_struct d[2];
    memset(d, 0, sizeof(d));
    if (syscall(SYS_capset, &h, d) != 0)
        die("drop capabilities");
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        die("no_new_privs");
}

static linux_state *g_walk;

/* Cover one secret with the unreadable stand-in of the same kind. */
static void cover(const char *path, int required)
{
    struct stat st;
    if (stat(path, &st) != 0)
        return; /* missing, or a dangling link: nothing to read */
    const char *src = S_ISDIR(st.st_mode) ? g_walk->blocked_dir : g_walk->blocked_file;
    if (mount(src, path, NULL, MS_BIND, NULL) != 0 && required)
        die(path);
}

static int is_env_name(const char *base)
{
    return strcmp(base, ".env") == 0 || (strncmp(base, ".env.", 5) == 0 && base[5] != '\0');
}

static int walk_cb(const char *path, const struct stat *st, int type, struct FTW *ftw)
{
    (void)st;
    const char *base = path + ftw->base;
    if (type == FTW_D && strcmp(base, ".git") == 0)
        return FTW_SKIP_SUBTREE;
    if ((type == FTW_F || type == FTW_SL) && is_env_name(base))
        cover(path, type == FTW_F);
    return FTW_CONTINUE;
}

static void cover_env_files(const char *root)
{
    nftw(root, walk_cb, 64, FTW_PHYS | FTW_MOUNT | FTW_ACTIONRETVAL);
}

static void bind_read_only(const char *path)
{
    if (mount(path, path, NULL, MS_BIND, NULL) != 0 ||
        mount(NULL, path, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV, NULL) != 0)
        die(path);
}

static void hide_dir(const char *path)
{
    struct stat st;
    if (stat(path, &st) == 0 && S_ISDIR(st.st_mode) &&
        mount("tmpfs", path, "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "mode=0700,size=64k") != 0)
        die(path);
}

static void setup_mounts(gasket_sandbox *sb, linux_state *st)
{
    g_walk = st;
    /* 1. Secrets inside folders the command may read. */
    cover_env_files(sb->project);
    for (size_t i = 0; i < sb->opts->allow_path_count; i++)
        cover_env_files(sb->opts->allow_path[i]);
    for (size_t i = 0; i < sb->opts->allow_read_count; i++)
        cover_env_files(sb->opts->allow_read[i]);
    cover(sb->home_ssh, 1);
    cover(sb->home_aws, 1);
    cover(sb->home_gasket, 1);

    /* 2. The recorder's files: read-only for the command. */
    char path[PATH_MAX + 32];
    snprintf(path, sizeof(path), "%s/.gasket", sb->project);
    struct stat s;
    if (stat(path, &s) == 0 && S_ISDIR(s.st_mode))
        bind_read_only(path);
    snprintf(path, sizeof(path), "%s/%s", sb->project, GASKET_RECEIPT_FILE);
    if (lstat(path, &s) != 0) {
        int fd = open(path, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0644);
        if (fd < 0)
            die(path);
        close(fd);
    } else if (!S_ISREG(s.st_mode)) {
        errno = EEXIST;
        die("gasket_receipt.json is not a regular file");
    }
    bind_read_only(path);

    /* 3. Desktop sockets: the session bus (and through it the keyring),
     * the user's runtime folder, X11. */
    char run_user[64];
    snprintf(run_user, sizeof(run_user), "/run/user/%u", (unsigned)getuid());
    hide_dir(run_user);

    /* 4. Temporary folder. */
    if (st->private_tmp) {
        if (mount("tmpfs", "/tmp", "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777") != 0)
            die("/tmp");
    } else {
        hide_dir("/tmp/.X11-unix");
        hide_dir("/tmp/.ICE-unix");
    }

    /* 5. A /proc that shows only this sandbox's processes. */
    if (mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) != 0)
        die("/proc");
}

static void apply_landlock(gasket_sandbox *sb, linux_state *st)
{
    int abi = st->abi;
    int rs = ll_ruleset(abi);
    if (rs < 0)
        die("landlock_create_ruleset");
    uint64_t all = ll_all_fs(abi);
    int e = 0;
    for (size_t i = 0; RO_PATHS[i]; i++)
        e |= ll_allow(rs, abi, RO_PATHS[i], LL_READ);
    if (sb->opts->allow_net)
        for (size_t i = 0; NET_RO_PATHS[i]; i++)
            e |= ll_allow(rs, abi, NET_RO_PATHS[i], LL_READ);
    for (size_t i = 0; DEV_PATHS[i]; i++)
        e |= ll_allow(rs, abi, DEV_PATHS[i], all & ~LL_FS_EXECUTE);
    e |= ll_allow(rs, abi, sb->project, all);
    e |= ll_allow(rs, abi, st->private_tmp ? "/tmp" : st->run_dir, all);
    for (size_t i = 0; i < sb->opts->allow_path_count; i++)
        e |= ll_allow(rs, abi, sb->opts->allow_path[i], all);
    for (size_t i = 0; i < sb->opts->allow_read_count; i++)
        e |= ll_allow(rs, abi, sb->opts->allow_read[i], LL_READ);
    if (e)
        die("landlock_add_rule");
    drop_privileges();
    if (syscall(SYS_landlock_restrict_self, rs, 0) != 0)
        die("landlock_restrict_self");
    close(rs);
}

/* ------------------------------------------------------------------------ */
/* Process tree: relay -> init (PID 1) -> command                            */
/* ------------------------------------------------------------------------ */

static volatile pid_t g_forward = 0;
static void forward_signal(int sig)
{
    if (g_forward > 0)
        kill(g_forward, sig);
}

/* Wait for pid, forwarding SIGTERM and SIGHUP to it. Terminal signals reach
 * every process in the foreground group directly, so they are ignored here
 * rather than delivered twice. Reaps other children when reap_all is set.
 * Returns the wait status of pid. */
static int supervise(pid_t pid, int reap_all)
{
    g_forward = pid;
    struct sigaction act;
    memset(&act, 0, sizeof(act));
    sigemptyset(&act.sa_mask);
    act.sa_handler = forward_signal;
    sigaction(SIGTERM, &act, NULL);
    sigaction(SIGHUP, &act, NULL);
    act.sa_handler = SIG_IGN;
    sigaction(SIGINT, &act, NULL);
    sigaction(SIGQUIT, &act, NULL);
    for (;;) {
        int status = 0;
        pid_t w = waitpid(reap_all ? -1 : pid, &status, 0);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (w == pid && (WIFEXITED(status) || WIFSIGNALED(status)))
            return status;
    }
}

static void exit_like(int status)
{
    if (WIFEXITED(status))
        _exit(WEXITSTATUS(status));
    if (WIFSIGNALED(status)) {
        int sig = WTERMSIG(status);
        signal(sig, SIG_DFL);
        prctl(PR_SET_DUMPABLE, 0, 0, 0, 0); /* no core dump from the relay */
        kill(getpid(), sig);
        _exit(128 + sig);
    }
    _exit(GASKET_EXIT_SANDBOX);
}

void gasket_platform_exec(gasket_sandbox *sb, char *const argv[], char *const env[])
{
    linux_state *st = sb->impl;
    enter_namespaces(CLONE_NEWPID | (sb->opts->allow_net ? 0 : CLONE_NEWNET));

    pid_t init = fork(); /* PID 1 of the new PID namespace */
    if (init < 0)
        die("fork");
    if (init > 0)
        exit_like(supervise(init, 0));

    /* init: owns the mounts, then starts the command as PID 2. When the
     * command ends, init exits, and the kernel ends everything else left in
     * the namespace. */
    prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
    setup_mounts(sb, st);
    pid_t cmd = fork();
    if (cmd < 0)
        die("fork");
    if (cmd > 0)
        exit_like(supervise(cmd, 1));

    if (chdir(sb->project) != 0)
        die("chdir");
    apply_landlock(sb, st);
    execvpe(argv[0], argv, env);
    fprintf(stderr, "gasket: cannot execute %s: %s\n", argv[0], strerror(errno));
    _exit(errno == ENOENT ? 127 : 126);
}

/* Landlock's audit records go to the kernel audit log, which needs root to
 * read, so the refusal count comes from the command's output only. */
void gasket_platform_watch_start(gasket_sandbox *sb)
{
    (void)sb;
}

long gasket_platform_watch_stop(gasket_sandbox *sb, char ***lines)
{
    (void)sb;
    *lines = NULL;
    return -1;
}

/* ------------------------------------------------------------------------ */
/* Git                                                                       */
/* ------------------------------------------------------------------------ */

int gasket_platform_find_git(char out[PATH_MAX])
{
    static const char *const paths[] = { "/usr/bin/git", "/usr/local/bin/git", "/bin/git", NULL };
    for (size_t i = 0; paths[i]; i++)
        if (realpath(paths[i], out) && access(out, X_OK) == 0)
            return 0;
    return -1;
}

void gasket_platform_exec_git(const char *project, char *const argv[], char *const env[])
{
    int abi = ll_abi();
    if (abi < LL_MIN_ABI)
        _exit(127);
    enter_namespaces(CLONE_NEWNET); /* no network for git */
    int rs = ll_ruleset(abi);
    if (rs < 0)
        _exit(127);
    /* Read the system and the repository. Execute only git itself and the
     * shared libraries and helpers it needs: no shell, so a planted
     * core.fsmonitor, filter or hook cannot start a program. */
    static const char *const ro[] = {
        "/usr/share", "/etc/ld.so.cache", "/etc/passwd", "/etc/group", "/etc/nsswitch.conf",
        "/etc/localtime", NULL
    };
    static const char *const exec_dirs[] = { "/usr/lib", "/lib", "/lib64", "/usr/lib64",
                                             "/usr/libexec", NULL };
    int e = 0;
    for (size_t i = 0; ro[i]; i++)
        e |= ll_allow(rs, abi, ro[i], LL_FS_READ_FILE | LL_FS_READ_DIR);
    for (size_t i = 0; exec_dirs[i]; i++)
        e |= ll_allow(rs, abi, exec_dirs[i], LL_READ);
    e |= ll_allow(rs, abi, "/dev/null", LL_FS_READ_FILE | LL_FS_WRITE_FILE);
    e |= ll_allow(rs, abi, argv[0], LL_FS_EXECUTE | LL_FS_READ_FILE);
    e |= ll_allow(rs, abi, project, LL_FS_READ_FILE | LL_FS_READ_DIR);
    /* The project may be a subfolder of a repository: also read that
     * repository's .git folder and the ignore/attribute files on the way up. */
    char dir[PATH_MAX], path[PATH_MAX + 32];
    snprintf(dir, sizeof(dir), "%s", project);
    for (;;) {
        static const char *const names[] = { ".git", ".gitignore", ".gitattributes" };
        e |= ll_allow(rs, abi, dir, LL_FS_READ_DIR);
        for (size_t i = 0; i < 3; i++) {
            snprintf(path, sizeof(path), "%s/%s", dir, names[i]);
            e |= ll_allow(rs, abi, path, LL_FS_READ_FILE | LL_FS_READ_DIR);
        }
        struct stat st;
        snprintf(path, sizeof(path), "%s/.git", dir);
        if (lstat(path, &st) == 0)
            break;
        char *slash = strrchr(dir, '/');
        if (!slash || slash == dir)
            break;
        *slash = '\0';
    }
    if (e)
        _exit(127);
    drop_privileges();
    if (syscall(SYS_landlock_restrict_self, rs, 0) != 0)
        _exit(127);
    execve(argv[0], argv, env);
    _exit(127);
}

uint32_t gasket_platform_random32(void)
{
    uint32_t v;
    ssize_t n;
    do {
        n = getrandom(&v, sizeof(v), 0);
    } while (n < 0 && errno == EINTR);
    if (n != (ssize_t)sizeof(v)) {
        fprintf(stderr, "gasket: getrandom failed: %s\n", strerror(errno));
        _exit(GASKET_EXIT_SANDBOX);
    }
    return v;
}
