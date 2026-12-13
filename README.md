<p align="center">
  <a href="https://zarqnix.com">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/assets/zarqnix-white.png">
      <img src="docs/assets/zarqnix-black.png" alt="Zarqnix" width="180">
    </picture>
  </a>
</p>

<h1 align="center">Gasket</h1>

<p align="center"><strong>The local sandbox and flight recorder for AI coding agents.</strong></p>

<p align="center">
  <a href="https://github.com/Zarqnix/gasket/actions/workflows/ci.yml"><img src="https://github.com/Zarqnix/gasket/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI status"></a>
  <a href="https://github.com/Zarqnix/gasket/releases/latest"><img src="https://img.shields.io/github/v/release/Zarqnix/gasket" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/Zarqnix/gasket" alt="Apache 2.0 license"></a>
  <img src="https://img.shields.io/badge/platform-macOS-lightgrey" alt="Platform: macOS">
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="#platform-and-agent-support">Support</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#known-limitations">Limitations</a>
</p>

Gasket runs an AI coding agent inside a macOS sandbox, keeps a local record of the run, and
signs a receipt you can verify offline.

- **Containment by the operating system.** Writes are limited to your project, `/private/tmp`
  and any folder you allow. `~/.ssh`, `~/.aws`, `.env` and `.env.*` files are blocked.
- **A local flight recorder.** Each run saves its command, an output summary, the files that
  changed and detected blocked attempts. Gasket sends no telemetry.
- **Signed receipts.** Each run produces a receipt signed with ECDSA P-256. Anyone can check
  offline that it has not been altered.

Gasket is written in C11 with no third-party dependencies.

## Demo

OpenCode running inside Gasket. It writes a file in the project, then is refused when it tries
to read `.env` and to write outside the project.

![Recording of OpenCode running inside Gasket: the project write succeeds, reading .env and writing outside the project are refused, and the receipt verifies](docs/assets/gasket-demo.gif)

<sub>A real session on 12 December 2026, shown at real speed: the first build of Gasket 0.1.0, OpenCode 2.5.1,
macOS 27.2.1 on Apple silicon. The `.env` value is fake. Highlight colours were added. The
images below are stills from the same session.</sub>

## Install

```sh
curl -fsSL https://zarqnix.com/gasket/install.sh | sh
```

The [installer](install.sh) downloads the latest [release](https://github.com/Zarqnix/gasket/releases),
checks its SHA-256 and installs to `/usr/local/bin` if that is writable, otherwise to
`~/.local/bin`. It does not use sudo. Set `GASKET_INSTALL_DIR` to choose another folder.

> [!NOTE]
> Use the command above rather than downloading the archive in a browser. v0.1.1 is not signed
> or notarized by Apple, so macOS stops a browser-downloaded copy from running.

<details>
<summary>Build from source, or uninstall</summary>

Building needs Apple's Command Line Tools (`xcode-select --install`).

```sh
git clone https://github.com/Zarqnix/gasket.git
cd gasket && make
./gasket --version
```

To uninstall, delete the `gasket` program (`command -v gasket` shows where it is). Your signing
key is in `~/.gasket`, and each project's records are in its `.gasket` folder.

</details>

## Quickstart

### 1. See the sandbox work

No agent or account needed. Use a folder outside `/tmp`.

```sh
mkdir gasket-demo && cd gasket-demo
echo "API_KEY=not-a-real-secret" > .env
gasket run -- cat .env
```

![The same file is readable normally, and refused with Operation not permitted inside Gasket](docs/assets/screenshot-blocked.png)

### 2. Run an agent

For [OpenCode](https://opencode.ai), start it once without Gasket first, so it is logged in and
its folders exist. Then, in your project:

```sh
opencode service stop

gasket run --allow-net \
  --allow-path ~/.config/opencode \
  --allow-path ~/.local/share/opencode \
  --allow-path ~/.local/state/opencode \
  --allow-path ~/.cache/opencode \
  -- opencode --standalone
```

The agent needs `--allow-net` to reach its model and `--allow-path` for its own settings.

If you have a `~/.gitconfig` file, Git inside Gasket stops with "unable to access". To let the
agent use Git, add `--allow-path ~/.gitconfig`. The agent can then read and edit that file.

> [!IMPORTANT]
> **Stop background agent daemons or use `--standalone` because Gasket isolates child processes,
> not pre-existing host services.** If OpenCode hands work to a service that was started outside
> Gasket, that work is not sandboxed, and the receipt still verifies.

![OpenCode inside Gasket: the project write works, while reading .env and creating a file in the parent folder are refused](docs/assets/screenshot-opencode.png)

### 3. Verify the receipt

```sh
gasket verify gasket_receipt.json
```

![gasket verify reports the receipt as VALID](docs/assets/screenshot-verify.png)

## Platform and agent support

| Platform | Status in v0.1.1 |
|---|---|
| macOS, Apple silicon | **Supported.** Tested on macOS 27.2.1 |
| macOS, Intel | Included in the universal binary, but not yet run on an Intel Mac |
| Linux | Not supported |
| Windows | Not supported |

The binary targets macOS 13 and later. Gasket depends on Apple's Seatbelt sandbox and Security
framework, so it does not build or run on Linux or Windows.

| Agent | Status in v0.1.1 |
|---|---|
| OpenCode 2.5.1 | **Works** with `--standalone`, for single prompts and the interactive screen |
| Claude Code 2.1.191 | **Works** for single prompts, with a token from `claude setup-token` (see below). Interactive sessions are untested |
| Codex CLI 0.177.4 | Stops at startup in v0.1.1. A fix is planned for the next release |
| Gemini CLI 0.73.0 | Google no longer accepts personal accounts in Gemini CLI, so it is untested |
| Antigravity CLI 1.5.30 | **Works** for single prompts with a Gemini API key (see below). Interactive sessions are untested |
| Cursor | Not tested |

Claude Code normally keeps its sign-in in the macOS Keychain, which Gasket blocks. Create a
sign-in token once with `claude setup-token`, load it into `CLAUDE_CODE_OAUTH_TOKEN` in your shell
without saving it to a file, and pass it through:

```sh
gasket run --no-pty --allow-net --allow-env CLAUDE_CODE_OAUTH_TOKEN --allow-path ~/.claude \
  -- claude -p "your prompt" --permission-mode acceptEdits
```

Claude, and anything it runs, can read the token during the run, so use this only in projects you
trust. The token is not written to the run record or the receipt.

Antigravity's Google sign-in is also kept in the Keychain, so use a Gemini API key instead. Load it
into `GEMINI_API_KEY` in your shell the same way. On a free key, choose a Flash model, because the
default Pro model has no free requests:

```sh
gasket run --no-pty --allow-net --allow-env GEMINI_API_KEY --allow-path ~/.gemini \
  -- ~/.gemini/bin/agy --settings '{"modelProvider":"gemini"}' --model gemini-3.8-flash-low \
  --dangerously-skip-permissions -p "your prompt"
```

Use `--dangerously-skip-permissions`, like Codex's bypass flag, only inside Gasket.

## Command reference

```
gasket run [options] -- <command> [args...]
gasket verify <receipt.json>
gasket --version
gasket --help
```

| Option for `run` | Effect |
|---|---|
| `--allow-net` | Allow outbound network access beyond `localhost`. Off by default. |
| `--allow-path DIR` | Allow reading and writing one more folder. Repeatable. `~/.ssh`, `~/.aws`, `~/.gasket` and `.env` files stay blocked, even inside it. |
| `--allow-env NAME` | Pass through one environment variable that would otherwise be removed, such as an API key. Repeatable. |
| `--pty`, `--no-pty` | Turn terminal mode on or off. By default it is on when you run Gasket from a terminal. |

| Exit code | Meaning |
|---|---|
| The command's own code | `run` finished. If a signal stopped the command, the code is 128 plus the signal number. |
| `0` / `1` | `verify`: the receipt is valid / altered, invalid or unreadable |
| `2` | Wrong command-line usage |
| `71` | Gasket could not set up the sandbox, or could not save the record or receipt |

## How it works

1. **Prepare.** Gasket removes credential variables and takes a snapshot of the project.
2. **Contain.** It starts the agent under Apple's `sandbox-exec` with a deny-by-default profile.
   macOS then allows or refuses each access.
3. **Record.** When the run ends, it compares the project with the snapshot and saves the record.
4. **Sign.** It signs the receipt with a key the agent cannot read.

| Default policy | |
|---|---|
| Read and write | Your project folder and `/private/tmp` |
| Read only | System folders, `/Library`, `/opt/homebrew` and a few system network settings |
| Blocked | `~/.ssh`, `~/.aws`, `~/.gasket`, `.env` and `.env.*` files, the Keychain, and file contents anywhere else |
| Network | `localhost` only |
| Environment | Variables that look like credentials are removed, such as `AWS_*`, `*TOKEN*` and `*API_KEY*` |

### What gets saved

| File | Contents |
|---|---|
| `.gasket/runs/<run_id>.jsonl` | Command, options, times, exit code, the start of the output, changed files and detected blocked attempts |
| `gasket_receipt.json` | Command, options, exit code, hashes of the sandbox policy and file changes, number of detected blocked attempts, and the signature |
| `~/.gasket/keys/` | Your signing key, created on the first run. The sandboxed agent cannot read it. |

Both the record and the receipt include the full command line, so do not put secrets in it. Read
a receipt before you share it. You may want to add `.gasket/` to your `.gitignore`.

## Known limitations

Gasket reduces what an agent can reach. It is not a guarantee against every attack.

- **Background services are not contained.** The agent can reach services already running on
  `localhost`. What they do is neither sandboxed nor recorded. See
  [issue 1](https://github.com/Zarqnix/gasket/issues/1).
- **Your project is not protected from the agent.** It can change or delete files there. Commit
  your work first.
- **The agent can change the project's Git settings and hooks.** Those can run programs later,
  when you use Git there yourself. Check `.git/config` and `.git/hooks` after a run you do not trust.
- **Ignored files are not listed** as changes when the project is a Git repository.
- **Only `.env` and `.env.*` are blocked by name.** Other secrets in your project, such as `.pem`
  files, `.envrc` or anything in Git history, are readable.
- **Keep projects out of `/tmp`.** That area is writable, so an agent working there could write
  outside its project.
- **`--allow-net` opens all outbound traffic,** not only your model provider.
- **`--allow-path` shares the whole folder,** including the agent's own login file if it is there.
- **File names and sizes are visible** outside the project, even where contents are blocked.
- **The blocked-attempt count is approximate.** Gasket counts "Operation not permitted" in the
  output. It can miss hidden errors and count an error again when the agent repeats it.
- **A receipt shows it was not altered after signing.** It does not prove who signed it, and it
  records the command you ran, not each command the agent ran.
- **Gasket relies on `sandbox-exec`,** which Apple marks as deprecated.

## Development

```sh
make                              # build
./tests/selfcheck.sh --release    # self-check: every check must pass
./tests/torture.sh                # containment and tampering tests, with fake secrets
make release                      # universal binary, archive and checksum
```

Every push and pull request is built with warnings as errors and tested on macOS, including with
AddressSanitizer and UndefinedBehaviorSanitizer. See the
[design notes](docs/DESIGN.md) and the [contributing guide](CONTRIBUTING.md).

## Feedback

Gasket is new, and reports from real projects help most. Please
[open an issue](https://github.com/Zarqnix/gasket/issues/new) with your macOS version, your agent
and its version, and the command you ran. Remove any secrets first.

## License

[Apache License 2.0](LICENSE). Built by [Zarqnix](https://zarqnix.com).
