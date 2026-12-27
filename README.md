# makevet

Fast, zero-dependency **Makefile** security, shell-injection, portability, and reliability linter — built in pure Go 1.22+ with a 0–100 hardening score and Table / JSON / SARIF 2.1.0 output.

## Why makevet?

- **Zero dependencies, sub-5ms runs**: Single static Go binary using only the standard library — audits `Makefile`, `GNUmakefile`, and `*.mk` files in CI without external runtimes.
- **14 high-signal Makefile rules (`MK001`–`MK014`)**: Catches `curl | sh` remote execution, hardcoded credentials, unguarded `rm -rf $(VAR)`, `sudo` / `chmod 777`, disabled TLS verification (`curl -k`), dynamic `eval` injection, piped recipes missing `SHELL := /bin/bash` + `pipefail`, silent error suppression (`-` / `|| true`), unpinned `@latest`/`:latest` installs, missing `.PHONY`, missing `.DELETE_ON_ERROR:`, plaintext `http://` downloads, hardcoded `/Users/` or `/home/` paths, and recursive `= $(shell ...)`.
- **0–100 Hardening Score & CI Gates**: Scores each Makefile (`HARDENED`/`MODERATE`/`WEAK`/`CRITICAL`), emits SARIF 2.1.0 for GitHub Code Scanning, supports inline `# makevet:ignore` suppressions, and reads stdin (`-`).
- **One-command demo**: Run `makevet --demo` with no files needed to inspect all 14 checks.

## Quick Start

```bash
go install github.com/zhaizhoux/makevet/cmd/makevet@latest

# Try immediately with built-in insecure Makefile demo
makevet --demo

# Audit all Makefiles in a repository recursively
makevet .

# Emit SARIF 2.1.0 for GitHub Code Scanning
makevet --format sarif --fail-on high . > makevet.sarif

# Audit from stdin
cat Makefile | makevet -
```

## Sample Output (`makevet --demo --fail-on none`)

```text
FILE  demo/Makefile — hardening score 0/100 [CRITICAL] (15 issue(s))

CRITICAL MK002  demo/Makefile:2  Hardcoded credential assigned to variable "DEPLOY_API_KEY"
         fix: Read secrets from environment variables (e.g. `?=`, `$$API_TOKEN`) or a secrets manager instead of hardcoding values.
CRITICAL MK001  demo/Makefile:6  Target "build" pipes remote download directly into shell
         fix: Download the artifact to a file, verify its SHA-256 checksum, and execute only verified scripts or pinned packages.
CRITICAL MK004  demo/Makefile:8  Target "build" uses `sudo` or world-writable `chmod 777`
         fix: Remove `sudo` from build recipes and use least-privilege permissions such as `chmod 755` or `chmod 600`.
CRITICAL MK003  demo/Makefile:12  Target "clean" executes unguarded `rm -rf` on root or variable path
         fix: Validate variables with `$(if $(BUILD_DIR),,$(error BUILD_DIR unset))` or restrict deletion to relative paths like `./dist`.
HIGH     MK007  demo/Makefile:6  Piped recipe runs without `SHELL := /bin/bash` and `.SHELLFLAGS := -eu -o pipefail -c`
         fix: Set `SHELL := /bin/bash` and `.SHELLFLAGS := -eu -o pipefail -c` at the top of the Makefile.
HIGH     MK005  demo/Makefile:7  Target "build" disables TLS certificate verification
         fix: Remove `-k`/`--insecure`/`--no-check-certificate` and configure trusted CA certificates instead.
HIGH     MK009  demo/Makefile:9  Target "build" installs an unpinned `:latest`/`@latest` or unversioned package
         fix: Pin exact semantic versions or immutable digests for every downloaded tool and container image.
HIGH     MK008  demo/Makefile:12  Target "clean" suppresses command failures with `-` prefix or `|| true`
         fix: Handle expected non-zero exits explicitly (e.g. `rm -f` instead of `-rm`) rather than ignoring all failures.
HIGH     MK006  demo/Makefile:13  Target "clean" passes interpolated variable to `eval`
         fix: Invoke commands directly with quoted arguments instead of `eval`.
MEDIUM   MK011  demo/Makefile:1  Makefile omits `.DELETE_ON_ERROR:` special target
         fix: Add `.DELETE_ON_ERROR:` near the top of your Makefile.
MEDIUM   MK013  demo/Makefile:3  Hardcoded machine-specific home directory path in Makefile
         fix: Use relative paths, `$(CURDIR)`, or configurable variables (`?=`) instead of hardcoded user home directories.
MEDIUM   MK010  demo/Makefile:5  Target "build" should be declared in `.PHONY`
         fix: Declare non-file targets in `.PHONY: build test clean ...`.
MEDIUM   MK012  demo/Makefile:7  Target "build" downloads remote resource over plaintext `http://`
         fix: Switch external download URLs from `http://` to `https://`.
MEDIUM   MK010  demo/Makefile:11  Target "clean" should be declared in `.PHONY`
         fix: Declare non-file targets in `.PHONY: build test clean ...`.
LOW      MK014  demo/Makefile:1  Variable "GIT_SHA" uses recursive `=` with `$(shell ...)`; use `:=` instead
         fix: Replace `=` with simple expansion `:=` for `$(shell ...)` assignments.

Summary: 1 file(s) scanned, 15 issue(s) (critical=4 high=5 medium=5 low=1)
```

## Built-in Rules (14)

| ID | Severity | Category | CWE | Summary |
|---|---|---|---|---|
| `MK001` | CRITICAL | supply-chain | CWE-829 | Remote script piped directly into shell (`curl \| sh` / `wget \| bash`) |
| `MK002` | CRITICAL | secrets | CWE-798 | Hardcoded credential, token, or password in Makefile variable or recipe |
| `MK003` | CRITICAL | execution | CWE-78 | Unguarded `rm -rf` with variable expansion or root path |
| `MK004` | CRITICAL | privilege | CWE-250 | Recipe invokes `sudo` or grants world-writable permissions (`chmod 777`) |
| `MK005` | HIGH | tls | CWE-295 | Recipe disables TLS certificate verification (`curl -k`, `--no-check-certificate`) |
| `MK006` | HIGH | execution | CWE-78 | Dynamic `eval` executes interpolated Make/shell expressions |
| `MK007` | HIGH | reliability | — | Piped recipes lack `SHELL := /bin/bash` and `.SHELLFLAGS := -eu -o pipefail -c` |
| `MK008` | HIGH | reliability | — | Recipe ignores command failures with leading `-` prefix or `\|\| true` |
| `MK009` | HIGH | supply-chain | CWE-829 | Unpinned `@latest`/`:latest` or unversioned tool/package install |
| `MK010` | MEDIUM | reliability | — | Conventional non-file target is not listed in `.PHONY` |
| `MK011` | MEDIUM | reliability | — | Makefile omits `.DELETE_ON_ERROR:` special target |
| `MK012` | MEDIUM | tls | CWE-319 | Plaintext `http://` URL used to download remote resources |
| `MK013` | MEDIUM | portability | — | Hardcoded user home directory (`/Users/...` or `/home/...`) |
| `MK014` | LOW | hygiene | — | Recursive `=` assignment with `$(shell ...)` instead of `:=` |

## License

[MIT](LICENSE) — see [中文文档](README_CN.md).
