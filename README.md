# Gasket

**The local sandbox and flight recorder for AI coding agents.**

Wrap Claude Code, Cursor, Gemini CLI, Codex CLI or OpenCode in a deterministic C11
container. Block destructive commands locally and prove every action with a signed
receipt.

> **Status: v0.1 in development.** Milestone 1 (repository, CLI skeleton, build system)
> is in place. Containment, recording and receipts land in later milestones — see
> [`SPEC.md`](SPEC.md). `gasket run` currently refuses to run anything rather than run
> it unsandboxed.

## Build

```sh
make            # clang -std=c11 -Wall -Wextra -O2, zero dependencies
./tests/selfcheck.sh
```

## Usage

```
gasket run [--allow-env NAME]... [--allow-net] -- <command> [args...]
gasket verify <receipt.json>
gasket --version
gasket --help
```

---

Gasket is a product of **Zarqnix Private Limited**. Licensed under the
[Apache License 2.0](LICENSE). https://github.com/Zarqnix/gasket
