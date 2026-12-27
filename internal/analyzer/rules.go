package analyzer

// Severity represents the impact level of a makevet finding.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
)

// SeverityRank orders severities from critical (4) down to low (1).
func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

// Rule describes a built-in Makefile security, reliability, or portability rule.
type Rule struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Severity    Severity `json:"severity"`
	Category    string   `json:"category"`
	CWE         string   `json:"cwe,omitempty"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Fix         string   `json:"fix"`
}

// Finding represents a single issue detected in a Makefile.
type Finding struct {
	RuleID   string   `json:"rule_id"`
	RuleName string   `json:"rule_name"`
	Severity Severity `json:"severity"`
	Category string   `json:"category"`
	CWE      string   `json:"cwe,omitempty"`
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Target   string   `json:"target,omitempty"`
	Message  string   `json:"message"`
	Fix      string   `json:"fix"`
}

// FileScore summarizes the 0-100 hardening score of a Makefile.
type FileScore struct {
	File     string `json:"file"`
	Score    int    `json:"score"` // 0-100
	Grade    string `json:"grade"` // HARDENED, MODERATE, WEAK, CRITICAL
	Findings int    `json:"findings"`
}

// Rules is the canonical catalog of all 14 makevet rules.
var Rules = []Rule{
	{
		ID:          "MK001",
		Name:        "curl-pipe-shell",
		Severity:    SeverityCritical,
		Category:    "supply-chain",
		CWE:         "CWE-829",
		Title:       "Remote script piped directly into shell (`curl | sh` / `wget | bash`)",
		Description: "Piping remote downloads directly into `sh` or `bash` executes unverified remote code without integrity checksums.",
		Fix:         "Download the artifact to a file, verify its SHA-256 checksum, and execute only verified scripts or pinned packages.",
	},
	{
		ID:          "MK002",
		Name:        "hardcoded-secret",
		Severity:    SeverityCritical,
		Category:    "secrets",
		CWE:         "CWE-798",
		Title:       "Hardcoded credential, token, or password in Makefile variable or recipe",
		Description: "Assigning literal credentials in a Makefile commits secrets to Git and leaks them in CI build traces.",
		Fix:         "Read secrets from environment variables (e.g. `?=`, `$$API_TOKEN`) or a secrets manager instead of hardcoding values.",
	},
	{
		ID:          "MK003",
		Name:        "unguarded-rm-rf",
		Severity:    SeverityCritical,
		Category:    "execution",
		CWE:         "CWE-78",
		Title:       "Unguarded `rm -rf` with variable expansion or root path",
		Description: "Running `rm -rf $(BUILD_DIR)/` without checking if the variable is non-empty can expand to `rm -rf /` when unset.",
		Fix:         "Validate variables with `$(if $(BUILD_DIR),,$(error BUILD_DIR unset))` or restrict deletion to relative paths like `./dist`.",
	},
	{
		ID:          "MK004",
		Name:        "sudo-or-world-writable-chmod",
		Severity:    SeverityCritical,
		Category:    "privilege",
		CWE:         "CWE-250",
		Title:       "Recipe invokes `sudo` or grants world-writable permissions (`chmod 777`)",
		Description: "Running `sudo` inside build scripts escalates privilege unexpectedly, and `chmod 777` lets any local user tamper with artifacts.",
		Fix:         "Remove `sudo` from build recipes and use least-privilege permissions such as `chmod 755` or `chmod 600`.",
	},
	{
		ID:          "MK005",
		Name:        "insecure-tls-skip-verify",
		Severity:    SeverityHigh,
		Category:    "tls",
		CWE:         "CWE-295",
		Title:       "Recipe disables TLS certificate verification (`curl -k`, `wget --no-check-certificate`, `GIT_SSL_NO_VERIFY`)",
		Description: "Skipping TLS verification exposes artifact downloads and Git clones to man-in-the-middle tampering.",
		Fix:         "Remove `-k`/`--insecure`/`--no-check-certificate` and configure trusted CA certificates instead.",
	},
	{
		ID:          "MK006",
		Name:        "shell-eval-injection",
		Severity:    SeverityHigh,
		Category:    "execution",
		CWE:         "CWE-78",
		Title:       "Dynamic `eval` or `bash -c` executes interpolated Make/shell expressions",
		Description: "Passing interpolated variables into `eval` enables arbitrary command injection when inputs contain shell metacharacters.",
		Fix:         "Invoke commands directly with quoted arguments instead of `eval`.",
	},
	{
		ID:          "MK007",
		Name:        "missing-strict-shell-flags",
		Severity:    SeverityHigh,
		Category:    "reliability",
		Title:       "Makefile with piped recipes lacks `SHELL := /bin/bash` and `.SHELLFLAGS := -eu -o pipefail -c`",
		Description: "By default GNU Make uses `/bin/sh -c` without `pipefail`, so failing commands on the left side of a pipe exit 0 silently.",
		Fix:         "Set `SHELL := /bin/bash` and `.SHELLFLAGS := -eu -o pipefail -c` at the top of the Makefile.",
	},
	{
		ID:          "MK008",
		Name:        "suppressed-recipe-error",
		Severity:    SeverityHigh,
		Category:    "reliability",
		Title:       "Recipe ignores command failures with leading `-` prefix or `|| true`",
		Description: "Silently ignoring exit codes masks broken tests, failed linters, or partial deployments in CI.",
		Fix:         "Handle expected non-zero exits explicitly (e.g. `rm -f` instead of `-rm`) rather than ignoring all failures.",
	},
	{
		ID:          "MK009",
		Name:        "unpinned-tool-install",
		Severity:    SeverityHigh,
		Category:    "supply-chain",
		CWE:         "CWE-829",
		Title:       "Unpinned `@latest` or unversioned tool/image install in recipe",
		Description: "Using `go install ...@latest`, `docker pull ...:latest`, or unpinned `pip install`/`npm install -g` breaks build reproducibility and invites supply-chain drift.",
		Fix:         "Pin exact semantic versions or immutable digests for every downloaded tool and container image.",
	},
	{
		ID:          "MK010",
		Name:        "missing-phony-declaration",
		Severity:    SeverityMedium,
		Category:    "reliability",
		Title:       "Conventional non-file target is not listed in `.PHONY`",
		Description: "If a file or directory named `test`, `build`, `clean`, or `deploy` exists, Make silently skips the recipe unless the target is `.PHONY`.",
		Fix:         "Declare non-file targets in `.PHONY: build test clean ...`.",
	},
	{
		ID:          "MK011",
		Name:        "missing-delete-on-error",
		Severity:    SeverityMedium,
		Category:    "reliability",
		Title:       "Makefile omits `.DELETE_ON_ERROR:` special target",
		Description: "Without `.DELETE_ON_ERROR:`, interrupted or failed build recipes leave truncated target files on disk that subsequent runs treat as up-to-date.",
		Fix:         "Add `.DELETE_ON_ERROR:` near the top of your Makefile.",
	},
	{
		ID:          "MK012",
		Name:        "plaintext-http-download",
		Severity:    SeverityMedium,
		Category:    "tls",
		CWE:         "CWE-319",
		Title:       "Plaintext `http://` URL used to download remote resources",
		Description: "Fetching build assets over unencrypted `http://` allows network tampering in transit.",
		Fix:         "Switch external download URLs from `http://` to `https://`.",
	},
	{
		ID:          "MK013",
		Name:        "hardcoded-user-home-path",
		Severity:    SeverityMedium,
		Category:    "portability",
		Title:       "Hardcoded user home directory (`/Users/...` or `/home/...`) breaks build portability",
		Description: "Machine-specific home paths fail on CI runners and other contributors' workstations.",
		Fix:         "Use relative paths, `$(CURDIR)`, or configurable variables (`?=`) instead of hardcoded user home directories.",
	},
	{
		ID:          "MK014",
		Name:        "recursive-shell-assignment",
		Severity:    SeverityLow,
		Category:    "hygiene",
		Title:       "Recursive `=` assignment with `$(shell ...)` re-runs subshell on every reference",
		Description: "Using `VAR = $(shell ...)` spawns a new subprocess every time `$(VAR)` is expanded, slowing builds and risking inconsistent timestamps/commits.",
		Fix:         "Replace `=` with simple expansion `:=` for `$(shell ...)` assignments.",
	},
}

var ruleByID = func() map[string]Rule {
	m := make(map[string]Rule, len(Rules))
	for _, r := range Rules {
		m[r.ID] = r
	}
	return m
}()

// GetRule returns a rule definition by ID.
func GetRule(id string) (Rule, bool) {
	r, ok := ruleByID[id]
	return r, ok
}
