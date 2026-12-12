# Gasket

**The local sandbox and flight recorder for AI coding agents.**

Run an AI coding agent inside a macOS Seatbelt sandbox, keep a local record of the run,
and get a signed receipt for it. Written in C11 with no third-party dependencies.

- **OS-level containment.** Writes are confined to the project, `/private/tmp` and any
  folder you allow. `~/.ssh`, `~/.aws`, `.env` and `.env.*` files are blocked by the
  operating system, not by asking the agent to behave.
- **Local flight recorder.** The command, output summary, workspace changes and detected
  blocked attempts go to `.gasket/runs/<run_id>.jsonl`. Gasket sends no telemetry.
- **Signed receipts.** Each run writes `gasket_receipt.json`, signed with ECDSA P-256.
  Anyone can check offline that it has not been altered.

## Install

```sh
curl -fsSL https://zarqnix.com/gasket/install.sh | sh
```

The installer checks the download's SHA-256 and does not use sudo. Or build from source
with `make` (needs Apple's Command Line Tools).

Use the command above rather than downloading the archive in a browser: v0.1.0 is not
signed or notarized by Apple, so macOS stops a browser-downloaded copy from running.

## Quickstart

See the sandbox work, no agent needed:

```sh
mkdir gasket-demo && cd gasket-demo && echo "KEY=not-a-real-secret" > .env
gasket run -- cat .env                        # cat: .env: Operation not permitted
gasket verify gasket_receipt.json             # exit 0 = valid, 1 = altered
```

Run OpenCode (start it once without Gasket first, so it is logged in and its folders exist):

```sh
cd your-project
opencode service stop                         # important, see below
gasket run --allow-net \
  --allow-path ~/.config/opencode --allow-path ~/.local/share/opencode \
  --allow-path ~/.local/state/opencode --allow-path ~/.cache/opencode \
  -- opencode --standalone
```

Agents need `--allow-net` to reach their model, and `--allow-path` for their own config
folders. Without those folders OpenCode exits with `EPERM`.

**Always use `--standalone` with OpenCode, and stop its background service first.**
OpenCode 2 can hand work to a background service. If that service was started outside
Gasket, its commands are not sandboxed, even though the receipt is still valid.

### What has been tested

| | Status in v0.1.0 |
|---|---|
| OpenCode 2.5.1 | Works with `--standalone`: live prompt and interactive screen, on macOS 27.2 (Apple silicon) |
| Claude Code 2.1.191 | Starts inside Gasket. A live prompt is untested; it needs `ANTHROPIC_API_KEY` via `--allow-env`, because the Keychain is blocked |
| Cursor, Gemini CLI, Codex CLI | Not tested |
| Intel Macs | The binary includes x86_64 and targets macOS 13+, but has not been run on Intel |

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
        │ deny   r/w   ~/.ssh  ~/.aws  ~/.gasket  **/.env, .env.*          │
        │ deny   net   everything but localhost (unless --allow-net)       │
        └──────────────────────────────────────────────────────────────────┘
```

`gasket verify` rebuilds the receipt from its parts, checks the payload hash and the
ECDSA P-256 signature with Security.framework, and needs no network.

## Limits

- The agent can still change or delete files inside your project. Commit first.
- Only `.env` and `.env.*` are blocked by name. Other secrets in the project, such as
  `.pem` files or `.envrc`, are readable. So are secrets committed to Git history.
- **Stop background agent daemons or use `--standalone`, because Gasket isolates child
  processes, not pre-existing host services.** The agent can reach
  services already running on `localhost`. What they do is not contained or recorded, and
  the receipt still verifies.
- `/private/tmp` (also `/tmp`) is writable. Do not keep your project there: the agent
  could then write outside it.
- `--allow-net` opens all outbound network, not only your model provider.
- `--allow-path` gives the agent everything in that folder, including its own login file.
- File names and sizes outside the project are visible, even where contents are blocked.
- Blocked attempts are counted from "Operation not permitted" in the output, so an agent
  that hides the error is still blocked but not counted.
- A receipt proves it was not altered after signing. It does not prove who signed it, and
  it records the command you ran, not each command the agent ran.
- Gasket relies on Apple's `sandbox-exec`, which Apple marks as deprecated.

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
