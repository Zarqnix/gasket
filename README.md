# Gasket

**The local sandbox and flight recorder for AI coding agents.**

Wrap Claude Code, Cursor, Gemini CLI, Codex CLI or OpenCode in a deterministic C11
container. Block destructive commands locally and prove every action with a signed
receipt.

- **OS-level containment.** Writes are confined to the project. `~/.ssh`, `~/.aws` and
  `.env` files are blocked by the macOS kernel (Seatbelt) before the agent can read them.
- **Local flight recorder.** Every run's output, workspace changes and blocked attempts
  go to `.gasket/runs/<run_id>.jsonl`. Zero cloud telemetry.
- **Signed receipts.** Each run exports `gasket_receipt.json`, signed with ECDSA P-256,
  which anyone can verify offline.

## Install

```sh
curl -fsSL https://zarqnix.com/gasket/install.sh | sh
```

macOS 13 or later, Apple silicon or Intel (universal binary). Or build from source:
`make` (Clang, zero dependencies).

## Quickstart

```sh
cd your-project
gasket run --allow-net -- opencode            # agent runs inside the sandbox
gasket verify gasket_receipt.json             # exit 0 = valid, 1 = tampered
```

## Usage

```
gasket run [--allow-env NAME]... [--allow-path DIR]... [--allow-net]
           [--pty | --no-pty] -- <command> [args...]
gasket verify <receipt.json>
gasket --version
gasket --help
```

| Option | Effect |
|---|---|
| `--allow-net` | Outbound network beyond `localhost` (cloud LLM APIs). Off by default. |
| `--allow-env NAME` | Pass one scrubbed variable through, e.g. an API key. Repeatable. |
| `--allow-path DIR` | Read/write one extra directory, e.g. an agent's config dir. Repeatable. Secrets inside it stay blocked. |
| `--pty` / `--no-pty` | Force terminal mode on or off (default: on when run from a terminal). |

Every `--allow-*` choice is written to the run record and signed into the receipt.
The macOS Keychain is never opened to the sandboxed agent.

## Architecture

```
            you
             │  gasket run -- <agent>
             ▼
┌──────────────────────────── gasket (C11) ─────────────────────────────┐
│ main.c      parse CLI                                                 │
│ sandbox.c   scrub env (AWS_*, *TOKEN*, *API_KEY*, …)                  │
│             write (deny default) Seatbelt profile bound to the cwd    │
│ recorder.c  snapshot workspace (git-aware) ─┐                         │
│             relay stdout/stderr or PTY ◄────┼──── output ──┐          │
│             write .gasket/runs/<id>.jsonl   │              │          │
│ receipt.c   sign payload (ECDSA P-256) ─────┴─► gasket_receipt.json   │
└───────────────────────────────┬───────────────────────────┼───────────┘
                                │ fork + exec               │
                                ▼                           │
           /usr/bin/sandbox-exec -f profile.sb -D PROJECT_DIR=… -- <agent>
                                │                           │
        ┌───────────────────────▼──────── macOS kernel (Seatbelt) ─────────┐
        │ allow  read  /usr /bin /System /Library /opt/homebrew …          │
        │ allow  r/w   PROJECT_DIR, /private/tmp, --allow-path dirs        │
        │ deny   r/w   ~/.ssh  ~/.aws  ~/.gasket  **/.env*                 │
        │ deny   net   everything but localhost (unless --allow-net)       │
        └──────────────────────────────────────────────────────────────────┘
```

`gasket verify` rebuilds the receipt from its parts, checks the payload hash and the
ECDSA P-256 signature with Security.framework, and needs no network.

## Development

```sh
make && ./tests/selfcheck.sh          # mandatory self-check (all must PASS)
./tests/torture.sh --agents           # torture tests, incl. real agents
make release                          # universal binary + tarball + sha256
```

Product plan: [`SPEC.md`](SPEC.md). Agent operating rules: [`AGENTS.md`](AGENTS.md).

---

Gasket is a product of **Zarqnix Private Limited**. Licensed under the
[Apache License 2.0](LICENSE). https://github.com/Zarqnix/gasket
