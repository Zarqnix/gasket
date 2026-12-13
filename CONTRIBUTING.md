# Contributing to Gasket

Thank you for helping improve Gasket. Bug reports and small, focused pull requests are welcome.

## Report a problem

[Open an issue](https://github.com/Zarqnix/gasket/issues/new) with:

- your macOS version and whether your Mac has Apple silicon or Intel, or your Linux distribution,
  kernel version (`uname -r`) and architecture;
- the agent and its version;
- the command you ran, what you expected and what happened.

Remove passwords, keys and private paths before posting. Run records and receipts contain the full
command line.

## Build and test

You need a Mac with Apple's Command Line Tools, or Linux 6.2+ with `clang`, `make` and the
OpenSSL 3 headers.

```sh
make
./tests/selfcheck.sh --release
./tests/torture.sh
```

The tests use a temporary home folder with fake secrets. They must never read real keys or
credentials. `./tests/torture.sh --agents` also runs real agents, and uses your own accounts for them.

## Pull requests

- For a larger change, open an issue first so we can agree on the approach.
- Keep the code in C11 with no third-party dependencies beyond the platform (Apple's frameworks;
  the Linux kernel and OpenSSL 3), and no compiler warnings.
- Keep platform code in `platform_macos.c` / `platform_linux.c` and `crypto_*.c`. Check changes to
  the sandbox on both platforms; CI runs both.
- Keep sandbox profiles closed by default. Explain any new permission and why it is needed.
- Add a test for each bug fix or change in behaviour.
- Update the README when usage or limits change. Only claim support for what has been tested.

Read the [design notes](docs/DESIGN.md) for how the parts fit together. Contributions are accepted
under the [Apache License 2.0](LICENSE).
