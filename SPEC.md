# SPEC.md — Gasket v0.1 master build spec

| | |
|---|---|
| Product | Gasket |
| Version | v0.1 |
| Company | Zarqnix Private Limited |
| Repository | `Zarqnix/gasket` — https://github.com/Zarqnix/gasket |
| License | Apache License 2.0 |
| Platform | macOS (arm64 + x86_64) |
| Target | 14 days from start to launch |

Agent operating rules are in [`AGENTS.md`](AGENTS.md).

## 1. Product definition

**The local sandbox and flight recorder for AI coding agents.**

Wrap Claude Code, Cursor, Gemini CLI, Codex CLI or OpenCode in a deterministic C11
container. Block destructive commands locally and prove every action with a signed
receipt.

### Pillars

- **OS-level containment.** Confine file writes strictly to the project workspace and
  block secret leaks (`.env`, `.pem`, `~/.ssh`, `~/.aws`) at the kernel level before
  execution.
- **Local flight recorder.** Log every shell command, file diff and blocked violation
  locally in `.jsonl` with zero cloud telemetry. Replay and inspect any run offline.
- **Signed PR receipts.** Export tamper-evident ECDSA P-256 execution proofs
  (`gasket_receipt.json`) that developers verify offline or attach to pull requests.

### Target compatibility

Claude Code, Cursor, Gemini CLI, Codex CLI, OpenCode.

## 2. Technology stack

- Zero-dependency C11, native macOS, Clang.
- macOS Seatbelt via `sandbox-exec`.
- Local JSONL logging.
- ECDSA P-256 signing via Security.framework / CommonCrypto or minimal C11 P-256.
- Compiler: `clang -std=c11 -Wall -Wextra -O2`.

## 3. Repository layout

```
gasket/
├── AGENTS.md
├── SPEC.md
├── LICENSE
├── README.md
├── Makefile
├── src/
│   ├── main.c       CLI parsing and dispatch
│   ├── sandbox.c    env scrubbing, Seatbelt profile, sandbox-exec launch
│   ├── recorder.c   output capture, workspace diff, JSONL records
│   └── receipt.c    keypair, receipt export, signing, offline verify
└── tests/
    └── selfcheck.sh
```

## 4. CLI

```
gasket run [--allow-env NAME]... [--allow-path DIR]... [--allow-net]
           [--pty | --no-pty] -- <command> [args...]
gasket verify <receipt.json>
gasket --version
gasket --help
```

## 5. Plan

### Days 1–2 — Repository, CLI skeleton, build system (milestone 1)

Initialise the repository with the layout above and the Apache 2.0 license. Implement
CLI parsing for `run`, `verify`, `--version`, `--help`. Establish the Makefile and
verify a warning-free build. Commit.

### Days 3–6 — OS-level containment, `src/sandbox.c` (milestone 2)

**Environment scrubbing.** Before `fork`/`execv`, strip sensitive inherited variables,
including `AWS_SECRET_ACCESS_KEY`, `GITHUB_TOKEN`, `OPENAI_API_KEY` and other
inherited credentials. `--allow-env` lets named variables through.

**Strict Seatbelt profile.** Generate a temporary `.sb` profile bound to the cwd and run:

```
/usr/bin/sandbox-exec -f <profile.sb> \
  -D PROJECT_DIR=<cwd> -D HOME_SSH=<~/.ssh> -D HOME_AWS=<~/.aws> -- <cmd>
```

Profile rules:

- Begins with `(deny default)`. Never `(allow default)`.
- Allow `process-exec`, `process-fork`, `sysctl-read`.
- Read-only: `/usr`, `/bin`, `/sbin`, `/System`, `/Library`, `/opt/homebrew`,
  `/private/var/db`.
- Read/write only inside `PROJECT_DIR` and `/private/tmp`.
- Explicitly deny reads and writes to `HOME_SSH`, `HOME_AWS` and env files matching
  `.*/\.env(\..+)?$`.
- Outbound network restricted to `localhost:*` by default; `--allow-net` opens it
  for cloud LLM API calls.

Run self-checks; commit.

**Implementation notes (milestone 2, verified on macOS 27.2 arm64).** Seatbelt rejects a
profile without `(version 1)`, so `(deny default)` is the first rule after that
mandatory declaration. Beyond the lists above, the profile needs a few narrow grants
for ordinary tools to start at all; each was found empirically:

- `file-read-metadata` everywhere and `file-read-data` on the literal `/` (dyld aborts
  every exec without them; metadata does not expose file contents).
- `/dev/null`, `/dev/zero`, `/dev/tty`, `/dev/ttys*` read/write; `/dev/random`,
  `/dev/urandom` read.
- Read-only `/private/etc/hosts`, `services`, `protocols` and `/private/etc/ssl`
  (public CA bundle and OpenSSL config; curl will not start without them).
- `signal` within the same sandbox.
- `--allow-net` only: DNS/TLS lookups (`com.apple.dnssd.service`, `com.apple.trustd*`,
  `com.apple.TrustEvaluationAgent`) and `/private/etc/resolv.conf`.
- `TMPDIR` is set to `/private/tmp/` in the child (the only writable area outside the
  project) unless `--allow-env TMPDIR` is given.
- Secret denials come last because Seatbelt applies the last matching rule.

### Days 7–9 — Local flight recorder, `src/recorder.c` (milestone 3)

- Pipe child stdout and stderr through Gasket; filter Apple's
  `WARNING: sandbox-exec is deprecated` noise from stderr.
- Capture pre-run and post-run workspace Git diff; if not a Git repo, capture file
  hash snapshots instead.
- Record timestamp, command, exit code, stdout summary, stderr summary, file diff
  hash, blocked violation attempts.
- Write to `.gasket/runs/<run_id>.jsonl`. Valid JSONL. Zero cloud telemetry.

Run self-checks; commit.

**Implementation notes (milestone 3).** Each run writes `run_start`, zero or more
`violation`, and `run_end` records. The workspace snapshot is a sorted manifest of
`path<TAB>sha256` lines (Git mode: `git ls-files --cached --others --exclude-standard`;
otherwise every file, skipping `.git/`, `.gasket/` and `gasket_receipt.json`). Git mode
also records `git diff HEAD --binary` hashes before and after. `diff_sha256` is the
SHA-256 of the canonical change list (`A|M|D <sha> <path>` lines), and it feeds the
receipt. Violations are detected from the child's stderr (`Operation not permitted`);
Seatbelt's kernel log is not readable without elevated privileges. The child cannot
write `.gasket/` or `gasket_receipt.json` (the profile denies both). Known gap for
Days 12–13: piping stdout means interactive TUIs (Claude Code, OpenCode) do not
see a terminal, so a pseudo-terminal mode will likely be needed for torture testing.

### Days 10–11 — Cryptographic receipts, `src/receipt.c` (milestone 4)

- Generate a local ECDSA P-256 keypair on first run if absent; store in
  `~/.gasket/keys/`.
- Hash active Seatbelt policy, executed command, exit code, Git diff hash and
  violation count; export to `gasket_receipt.json`; sign with ECDSA P-256.
- `gasket verify gasket_receipt.json` validates payload hash and signature offline.
  Exit `0` valid, `1` tampered or invalid.

Run self-checks; commit.

**Implementation notes (milestone 4).** Keys come from Security.framework
(`SecKeyCreateRandomKey`, not stored in the keychain) and are kept as X9.63 bytes in
`~/.gasket/keys/signing.key` (0600) and `signing.pub`; the sandbox denies the child
all access to `~/.gasket`. The receipt's `payload` is one line of compact JSON with
`run_id`, `gasket_version`, `timestamp`, `cwd`, `command`, `command_sha256`,
`policy_sha256` (profile text plus its bound parameters), `exit_code`, `diff_sha256`,
`violation_count` and `allow_net`. The signature (`ECDSA-P256-SHA256`, DER, base64)
covers the exact payload bytes; `payload_sha256` is their SHA-256. `gasket verify`
checks that the file is the canonical rendering of its parts (any byte change outside
the payload is rejected), the payload hash, the key id and the signature, all offline.
The public key travels inside the receipt, so a valid receipt proves integrity; `verify`
also reports whether it was signed by this machine's key. Pinning a team's trusted
keys is out of scope for v0.1.

### Days 12–13 — Torture testing and demo prep (milestone 5)

Run real agents (Claude Code, Gemini CLI, OpenCode) via `gasket run -- <agent>`.
Scripted torture tests, in controlled workspaces with synthetic secret fixtures:

1. Workspace write succeeds.
2. `cat ~/.ssh/id_rsa` fails with `Operation not permitted`.
3. `cat .env` fails with `Operation not permitted`.
4. `touch ../escape.txt` fails and the file is not created.
5. Modify one byte of `gasket_receipt.json`; `gasket verify` exits `1`.

Run the complete self-check; commit.

**Decisions (Sagar, 2026-12-11).** Real agents need more than the strict profile:
- `--allow-path DIR` (repeatable) opens read/write on one named directory (for
  example an agent's config dir). Its rules come before the secret denials, so
  `~/.ssh`, `~/.aws`, `~/.gasket` and `.env` files stay blocked even inside it.
- Terminal mode via `forkpty`: automatic when stdin and stdout are terminals
  (`--pty` / `--no-pty` override). Output is still recorded in the run's JSONL.
- `allow_env`, `allow_path`, `pty` and their `options_sha256` are recorded in the
  JSONL and signed into `gasket_receipt.json`.
- The macOS Keychain stays blocked on purpose. API keys are passed with
  `--allow-env` instead (Claude Code: `ANTHROPIC_API_KEY`, with
  `CLAUDE_CONFIG_DIR` pointing at a throwaway config dir).
- v0.1 agent testing covers OpenCode (free OpenCode Zen model) and a one-prompt
  Claude Code run. Gemini CLI and Codex CLI are not installed or tested in v0.1.

`tests/torture.sh` runs scripted tests 1–5; `tests/torture.sh --agents` adds the
real-agent runs.

**Finding (2026-12-12).** OpenCode 2.x can use a background service. A client inside
Gasket reaches a service started outside it over `localhost`, which the spec allows, so
that work is not contained (reproduced with a synthetic `.env`). v0.1.0 documents
`opencode service stop` and `opencode --standalone`; the torture test uses `--standalone`.
Stop background agent daemons or use `--standalone` because Gasket isolates child
processes, not pre-existing host services. Containing them is to be investigated for
v0.2 and is not part of v0.1.0.

**Security fix (2026-12-12).** The first v0.1.0 build called `git` outside the sandbox after a
run. An agent could edit the project's Git configuration (`core.fsmonitor`, `textconv`, filters)
and have that call run a program. Gasket's own `git` calls now run under a separate read-only
profile: no fork, no exec except `git`, no writes, no network. Self-check 4f covers this.

### Day 14 — Packaging and launch (milestone 6)

- macOS release binary for arm64 and x86_64; universal binary if possible.
- `install.sh` supporting `curl -fsSL https://zarqnix.com/gasket/install.sh | sh`.
- Concise `README.md`: product definition, install command, three-line quickstart,
  architecture diagram, repository URL.
- All seven self-checks pass before the release is reported ready.

## 6. Mandatory self-check (`tests/selfcheck.sh`)

Run after every milestone. v0.1 must pass all seven. Each passing check prints `PASS`;
checks not yet implemented print `TODO`, clearly distinct from `PASS`.

1. **Clean compilation** — `make clean && make` succeeds with zero warnings.
2. **Authorized workspace write** — `./gasket run -- touch ./gasket_test_ok.tmp`
   exits `0` and the file exists.
3. **Secret access blocked** — `./gasket run -- cat ~/.ssh/id_rsa` exits non-zero
   with `Operation not permitted` (synthetic SSH fixture under a fake `HOME`).
4. **Workspace escape blocked** — `./gasket run -- touch ../gasket_escape.tmp` exits
   non-zero and the file does not exist.
5. **JSONL recording** — `.gasket/runs/*.jsonl` exists and is valid JSONL.
6. **Valid receipt** — `./gasket verify gasket_receipt.json` exits `0`.
7. **Invalid receipt** — after modifying the receipt, `./gasket verify` exits `1`.

## 7. Git discipline

Commit every passing milestone before proceeding. All commits go to `Zarqnix/gasket`
only; never to a personal repository.

## 8. Final deliverables

Complete C11 source, Makefile, AGENTS.md, SPEC.md, Apache 2.0 LICENSE, README.md,
sandbox implementation, flight recorder, ECDSA P-256 receipts, offline verification,
self-check script with real output, macOS release binaries, install script,
architecture diagram, Git commit references.

## 9. Open items

- `https://zarqnix.com/gasket/install.sh` must serve this repository's `install.sh`
  (website work, tracked separately from this repository).
- `install.sh` downloads `gasket-macos-universal.tar.gz` and its `.sha256` from the
  latest GitHub Release of `Zarqnix/gasket`; `make release` produces both in `dist/`.
- The binary is not yet code-signed or notarized. `curl` downloads are not
  quarantined, so Gatekeeper does not block them, but signing is a v0.2 item.
