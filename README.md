# Gasket

**The local sandbox and flight recorder for AI coding agents.**

Wrap Claude Code, Cursor, Gemini CLI, Codex CLI or OpenCode in a deterministic C11
container. Block destructive commands locally and prove every action with a signed
receipt.

> **Status: v0.1 in development.** Milestones 1–4 (CLI, OS-level containment, local
> flight recorder, signed receipts) are in place. Torture testing and packaging are next — see
> [`SPEC.md`](SPEC.md).

## Build

```sh
make            # clang -std=c11 -Wall -Wextra -O2, zero dependencies
./tests/selfcheck.sh
```

## Usage

```
gasket run [--allow-env NAME]... [--allow-path DIR]... [--allow-net]
           [--pty | --no-pty] -- <command> [args...]
gasket verify <receipt.json>
gasket --version
gasket --help
```

---

Gasket is a product of **Zarqnix Private Limited**. Licensed under the
[Apache License 2.0](LICENSE). https://github.com/Zarqnix/gasket
