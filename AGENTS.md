# AGENTS.md — Operating rules for every agent session on Gasket

These rules bind every human or AI agent working in this repository.
The full product plan is in [`SPEC.md`](SPEC.md). Read both before changing anything.

## 1. Agent operating rules

1. **Work autonomously.** Execute all file edits, builds and tests yourself. Only ask
   the owner when a decision cannot be inferred from `SPEC.md`.
2. **Transparency.** Before installing any tool or running a destructive or system
   command, print one line explaining what it is and why.
3. **Zero-claim policy.** Never claim a feature or milestone is "done" until its
   automated self-check (`tests/selfcheck.sh`) passes with real terminal output.
4. **Git discipline.** Commit every passing milestone cleanly to Git before moving to
   the next step.
5. **Save rules.** These rules live in `AGENTS.md`; the product development plan lives
   in `SPEC.md`. Keep both current so every future session stays aligned.

## 2. Repository rules

- Product: **Gasket** v0.1, a product of **Zarqnix Private Limited**.
- Canonical repository: `Zarqnix/gasket` — https://github.com/Zarqnix/gasket
- Never create or push Gasket source to the personal GitHub account `isagarpinninti`
  or any other personal repository.
- License: Apache License 2.0 (`LICENSE`).

## 3. Engineering rules

- Zero-dependency **C11**, native **macOS**, built with **Clang**:
  `clang -std=c11 -Wall -Wextra -O2`. The build must produce **zero warnings**.
- Containment uses macOS Seatbelt via `/usr/bin/sandbox-exec`. Profiles start with
  `(deny default)`. **Never** use `(allow default)`.
- Logging is local JSONL only. **Zero cloud telemetry.**
- Receipts use ECDSA P-256 via Security.framework / CommonCrypto or minimal C11 P-256.
- Do not introduce unrelated functionality, alternative technology stacks, additional
  product directions or architectural redesigns.

## 4. Testing rules

- Run `tests/selfcheck.sh` after every milestone.
- Self-checks use **synthetic secret fixtures** (a fake `HOME` inside a temporary
  test workspace). Never read, copy or print a real `~/.ssh`, `~/.aws`, `.env` or
  production credential, even to prove the sandbox blocks it.
- Checks not yet implemented must print `TODO` (not `PASS`). Only a check that
  really ran and met its expectation prints `PASS`.

## 5. Milestones (commit each when its checks pass)

1. Repository and CLI skeleton (Days 1–2)
2. OS-level containment (Days 3–6)
3. Local flight recorder (Days 7–9)
4. Cryptographic receipts (Days 10–11)
5. Torture testing (Days 12–13)
6. Packaging and documentation (Day 14)
