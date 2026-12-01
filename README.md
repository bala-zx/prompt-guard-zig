# prompt-guard

small cli wrapper in zig that inspects shell commands before running them.

autonomous coding agents often run shell commands unattended. prompt injection or bad tool outputs can trick an agent into piping remote scripts into a shell, reading `.ssh` / `.env` files, or passing obfuscated flags with non-ascii bytes. `prompt-guard` checks the argument vector first and exits with `126` if anything looks suspicious.

## build

requires zig 0.13+.

```sh
zig build test
zig build -Doptimize=ReleaseFast