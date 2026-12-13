# Gasket design

This document explains how Gasket works and why. For installation and usage, see the
[README](../README.md).

## Goals

- Limit what an AI coding agent can read, write and connect to on a developer's Mac or Linux
  machine.
- Keep a local record of each run, with no telemetry.
- Produce a signed receipt that can be checked offline.
- Stay small: C11, no third-party dependencies beyond the platform, one binary.

Gasket does not judge whether an agent's work is correct, and it does not protect the project
folder from the agent.

## Source layout

| File | Responsibility |
|---|---|
| `src/main.c` | Command-line parsing |
| `src/sandbox.c` | Environment filtering, starting the command, the terminal, recording and signing |
| `src/platform.h` | The operating-system sandbox: prepare, enter, clean up, Gasket's own `git` calls |
| `src/platform_macos.c` | Seatbelt profiles and `sandbox-exec`; refusals from the system log |
| `src/platform_linux.c` | Landlock and user, mount, PID and network namespaces |
| `src/crypto.h` | SHA-256 and ECDSA P-256: `crypto_apple.c` (Security.framework), `crypto_openssl.c` (OpenSSL 3) |
| `src/recorder.c` | Output capture, project snapshots, run records |
| `src/receipt.c` | Signing key, receipts, offline verification |

## Sandbox on macOS

Gasket writes a temporary Seatbelt profile and starts the command with
`/usr/bin/sandbox-exec`. The profile denies everything by default and then grants:

- running and forking processes, and sending signals within the same sandbox;
- read access to `/usr`, `/bin`, `/sbin`, `/System`, `/Library`, `/opt/homebrew` and
  `/private/var/db`;
- read and write access to the project folder, `/private/tmp` and any `--allow-path` folder;
- the null, zero, random and terminal devices;
- `/private/etc/hosts`, `services`, `protocols` and `ssl`, which ordinary tools need to resolve
  `localhost` and find public certificates;
- file metadata everywhere. The dynamic linker and path lookups need it. It reveals names and
  sizes, but not contents.

Rules that refuse `~/.ssh`, `~/.aws`, `~/.gasket`, `.env` and `.env.*` come last. Seatbelt applies
the last matching rule, so `--allow-path` cannot override them. The command also cannot write to
`.gasket/` or `gasket_receipt.json` in the project.

**Network.** Only `localhost` is reachable by default. `--allow-net` allows all outbound traffic,
along with the system services needed for DNS and certificate checks. Keychain services are never
allowed.

**Environment.** Variables whose names look like credentials are removed unless they are named with
`--allow-env`. `TMPDIR` is set to `/private/tmp/`, because the usual location is not writable.

**Refusals in the system log.** Every denial rule carries a marker unique to the run
(`with message`). A helper process follows `log stream` for it while the agent runs, because the
log drops entries when its reader falls behind; Gasket itself stays single-threaded. It counts refused
secrets and recorder files, writes and outbound network; other refusals are frequent and harmless.
The policy hash uses a fixed placeholder for the marker, so the same options give the same hash.

**Preferences.** The profile lets the agent ask `cfprefsd` for preferences, which checks the
sandbox's `user-preference-read` rules itself. Only Codex CLI's own domain is readable.

## Sandbox on Linux

Landlock cannot express a denial, so the Linux sandbox has two layers, both set up without root
in a child process before the command starts:

1. **Namespaces.** A user namespace makes the rest possible. In a new mount namespace, every
   `.env` and `.env.*` file in an allowed folder, and `~/.ssh`, `~/.aws` and `~/.gasket`, is
   covered with an unreadable stand-in; `.gasket/` and `gasket_receipt.json` become read-only;
   `/run/user/<uid>` (the session bus that reaches the desktop keyring) and the X11 socket folders
   are hidden; `/tmp` is a fresh, private `tmpfs` unless the project is under `/tmp`. A PID
   namespace with its own `/proc` hides every other process and their environment variables, and
   ends any process the agent leaves running. Without `--allow-net`, a network namespace gives
   the agent its own loopback and no route out.
2. **Landlock.** A deny-by-default file policy: read system folders and a few files in `/etc`,
   read and write the project, the temporary folder and `--allow-path` folders, read
   `--allow-read` folders. Kernels with Landlock ABI 6 also confine abstract sockets and signals
   to the sandbox. Gasket needs ABI 3 (Linux 6.2) and refuses to run on older kernels.

Then every capability is dropped and `no_new_privs` is set, so the agent cannot undo either layer.
Gasket's own `git` calls run in their own namespaces with no network, read-only access, and
permission to execute only `git` and its helpers, never a shell.

Landlock's own audit log needs root to read, so on Linux the refusal count comes from the output.
Landlock reports refusals as "Permission denied".

## Run records

Each run writes `.gasket/runs/<run_id>.jsonl` with a `run_start` record, any `violation` records and
a `run_end` record.

Gasket takes a snapshot of the project before and after the run, as a sorted list of paths and
SHA-256 hashes. In a Git repository, the list covers tracked files and untracked files that are not
ignored. Elsewhere, it covers every file. `diff_sha256` is the hash of the list of added, modified
and deleted files.

When the system log is not available, and on Linux, Gasket counts refusal messages ("Operation not
permitted", "Permission denied", "Read-only file system") in the output instead. The record's
`violation_sources` says which was used. A log count of 0 never hides refusals seen in the output.
The count is approximate: in a very fast burst the log can still drop an entry.

When Gasket is started from a terminal, it gives the command a pseudo-terminal, so interactive
agents work normally. Otherwise it uses pipes.

### Why Git runs in its own sandbox

Gasket calls `git` to list files, and the agent may have edited the project's Git configuration.
That configuration can name programs for Git to run. Gasket therefore runs `git` under a separate
read-only profile that cannot start other programs, write files or use the network. It uses fixed
locations for the `git` binary instead of searching `PATH`.

## Receipts

The first run creates an ECDSA P-256 key in `~/.gasket/keys/`. The private key file is readable only
by its owner, and the sandbox refuses the command any access to that folder.

`gasket_receipt.json` contains a one-line JSON payload, the payload's SHA-256, the public key and a
signature over the exact payload bytes. The payload includes the command, exit code, options, number
of refused attempts, and hashes of the sandbox profile and file changes.

`gasket verify` checks that the file has exactly the expected layout, then the payload hash, the key
identifier and the signature. Changing any byte makes it fail. The public key travels with the
receipt, so a valid result shows that the receipt has not been altered, not who signed it. `verify`
also reports whether the receipt was signed by the current machine's key.

## Known gaps

- Services already running outside Gasket are not contained, even when the agent asks them to do
  work over `localhost`. See [issue 1](https://github.com/Zarqnix/gasket/issues/1).
- Secrets in the project under other names, such as `.pem` files, are readable.
- `sandbox-exec` is deprecated by Apple, although current macOS versions still include it.
- On Linux, `.env` files created during the run are not covered, and kernels before Landlock ABI 6
  do not confine abstract sockets when `--allow-net` shares the host network.
- Release binaries are not yet signed or notarized by Apple.
