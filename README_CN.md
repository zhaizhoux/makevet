# makevet

零外部依赖的 **Makefile** 安全、命令注入、可移植性与可靠性静态审计 CLI，纯 Go 1.22+ 标准库实现，内置 0–100 加固评分，支持 Table / JSON / SARIF 2.1.0 输出。

## 核心特性

- **零依赖单二进制**：自动扫描 `Makefile`、`GNUmakefile` 与 `*.mk`，无需额外运行时。
- **14 条高信号规则（`MK001`–`MK014`）**：拦截 `curl | sh`、硬编码凭据、未校验变量的 `rm -rf $(VAR)`、`sudo`/`chmod 777`、跳过 TLS 校验、动态 `eval` 注入、管道缺失 `pipefail`、静默吞错（`-`/`|| true`）、未锁版本安装、缺失 `.PHONY`/`.DELETE_ON_ERROR:`、明文 `http://`、硬编码个人路径与低效 `= $(shell ...)`。
- **CI 原生与行内抑制**：支持 `--format sarif` 对接 GitHub Code Scanning、`--fail-on` 门禁、`# makevet:ignore` 豁免与 `-` 标准输入。

## 快速开始

```bash
go install github.com/zhaizhoux/makevet/cmd/makevet@latest
makevet --demo
makevet --format sarif --fail-on high . > makevet.sarif
```

## 开源协议

[MIT](LICENSE) — 完整规则表见 [README.md](README.md)。
