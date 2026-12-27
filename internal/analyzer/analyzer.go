package analyzer

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Options controls rule suppression.
type Options struct {
	Ignore map[string]bool
}

// Result aggregates findings and scores across all scanned Makefiles.
type Result struct {
	FilesScanned int         `json:"files_scanned"`
	Findings     []Finding   `json:"findings"`
	Scores       []FileScore `json:"scores"`
}

// Summary counts findings by severity.
type Summary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Total    int `json:"total"`
}

// Summarize counts findings by severity.
func (r Result) Summarize() Summary {
	var s Summary
	for _, f := range r.Findings {
		switch f.Severity {
		case SeverityCritical:
			s.Critical++
		case SeverityHigh:
			s.High++
		case SeverityMedium:
			s.Medium++
		case SeverityLow:
			s.Low++
		}
		s.Total++
	}
	return s
}

// ShouldFail reports whether any finding meets or exceeds failOn.
func (r Result) ShouldFail(failOn Severity) bool {
	threshold := SeverityRank(failOn)
	if threshold == 0 {
		return false
	}
	for _, f := range r.Findings {
		if SeverityRank(f.Severity) >= threshold {
			return true
		}
	}
	return false
}

// IsMakefile reports whether path is a Makefile or included .mk file.
func IsMakefile(path string) bool {
	base := filepath.Base(path)
	low := strings.ToLower(base)
	return low == "makefile" || low == "gnumakefile" ||
		strings.HasPrefix(low, "makefile.") ||
		strings.HasSuffix(low, ".mk")
}

// AnalyzePaths walks files and directories recursively and audits Makefiles.
func AnalyzePaths(paths []string, opts Options) (Result, error) {
	var files []string
	seen := make(map[string]bool)

	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return Result{}, err
		}
		if !info.IsDir() {
			if !seen[p] {
				seen[p] = true
				files = append(files, p)
			}
			continue
		}
		err = filepath.WalkDir(p, func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				name := d.Name()
				if name == ".git" || name == "node_modules" || name == "vendor" || name == ".terraform" {
					return filepath.SkipDir
				}
				return nil
			}
			if IsMakefile(path) && !seen[path] {
				seen[path] = true
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			return Result{}, err
		}
	}

	sort.Strings(files)

	var res Result
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return Result{}, err
		}
		sub := AnalyzeContent(f, string(data), opts)
		res.FilesScanned += sub.FilesScanned
		res.Findings = append(res.Findings, sub.Findings...)
		res.Scores = append(res.Scores, sub.Scores...)
	}
	sortFindings(res.Findings)
	return res, nil
}

var (
	curlPipeShRe  = regexp.MustCompile(`(?i)\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(sh|bash|zsh|dash)\b`)
	secretVarRe   = regexp.MustCompile(`(?i)^\s*(?:export\s+)?([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CLIENT_?SECRET)[A-Z0-9_]*)\s*[:?+]?=\s*(.+)$`)
	unguardedRmRe = regexp.MustCompile(`\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+(/|\$\([A-Za-z0-9_]+\)/?|\$\{[A-Za-z0-9_]+\}/?|\$\$[A-Za-z0-9_]+/?)(\s|$|;|&&)`)
	sudoOrChmodRe = regexp.MustCompile(`\b(sudo\s+|chmod\s+(-R\s+)?(0?777|a\+rwx))\b`)
	insecureTLSRe = regexp.MustCompile(`(?i)(curl\s+([^#\n]*\s)?(-k\b|--insecure\b)|wget\s+([^#\n]*\s)?--no-check-certificate\b|GIT_SSL_NO_VERIFY\s*=\s*(1|true))`)
	evalInjectRe  = regexp.MustCompile(`(?i)(^|[;&|]\s*)eval\s+["']?.*(\$\(|\$\{|\$\$)`)
	orTrueRe      = regexp.MustCompile(`\|\|\s*(true|:)\b`)
	unpinnedRe    = regexp.MustCompile(`(?i)(go\s+install\s+\S+@latest\b|docker\s+(pull|run)\s+[^#\n]*:latest\b|npm\s+install\s+(-g|--global)\s+[a-zA-Z0-9_/-]+(\s|$))`)
	pipInstallRe  = regexp.MustCompile(`(?i)\bpip3?\s+install\s+([^\n#|&;]+)`)
	plainHTTPRe   = regexp.MustCompile(`(?i)\b(curl|wget)\b[^#\n]*http://([A-Za-z0-9._:-]+)`)
	homePathRe    = regexp.MustCompile(`(/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|/root/)`)
	recShellRe    = regexp.MustCompile(`^\s*([A-Za-z0-9_.-]+)\s*=\s*.*\$\(shell\b`)
	targetHeadRe  = regexp.MustCompile(`^([A-Za-z0-9_./-]+)\s*:(?:[^=]|$)`)
	ignoreFileRe  = regexp.MustCompile(`(?i)#\s*makevet:ignore-file\s+([A-Z0-9,*_\s-]+)`)
	ignoreLineRe  = regexp.MustCompile(`(?i)#\s*makevet:ignore\s+([A-Z0-9,*_\s-]+)`)
)

var commonPhonyTargets = map[string]bool{
	"all": true, "build": true, "test": true, "clean": true, "lint": true,
	"fmt": true, "format": true, "vet": true, "check": true, "run": true,
	"install": true, "deploy": true, "release": true, "help": true,
	"docker": true, "dev": true, "ci": true, "verify": true, "docs": true,
}

// AnalyzeContent parses and audits a single Makefile.
func AnalyzeContent(file, content string, opts Options) Result {
	fileIg, lineIg := parseIgnores(content)

	var findings []Finding
	emit := func(ruleID string, line int, target, msg string) {
		if opts.Ignore[ruleID] || fileIg[ruleID] || fileIg["*"] {
			return
		}
		if li := lineIg[line]; li != nil && (li[ruleID] || li["*"]) {
			return
		}
		if li := lineIg[line-1]; li != nil && (li[ruleID] || li["*"]) {
			return
		}
		rule, ok := GetRule(ruleID)
		if !ok {
			return
		}
		findings = append(findings, Finding{
			RuleID:   rule.ID,
			RuleName: rule.Name,
			Severity: rule.Severity,
			Category: rule.Category,
			CWE:      rule.CWE,
			File:     file,
			Line:     line,
			Target:   target,
			Message:  msg,
			Fix:      rule.Fix,
		})
	}

	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")

	phonyDeclared := make(map[string]bool)
	hasDeleteOnError := false
	hasBashShell := false
	hasPipefailFlags := false
	hasPipedRecipe := false
	firstPipeLine := 1
	currentTarget := ""
	declaredTargets := make(map[string]int)

	// First pass: collect .PHONY, SHELL, .SHELLFLAGS, .DELETE_ON_ERROR
	for _, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, ".PHONY:") {
			rest := strings.TrimSpace(strings.TrimPrefix(trimmed, ".PHONY:"))
			for _, t := range strings.Fields(rest) {
				phonyDeclared[t] = true
			}
		}
		if strings.HasPrefix(trimmed, ".DELETE_ON_ERROR:") || trimmed == ".DELETE_ON_ERROR" {
			hasDeleteOnError = true
		}
		if strings.HasPrefix(trimmed, "SHELL") && strings.Contains(trimmed, "bash") {
			hasBashShell = true
		}
		if strings.HasPrefix(trimmed, ".SHELLFLAGS") && strings.Contains(trimmed, "pipefail") {
			hasPipefailFlags = true
		}
	}

	// Second pass: inspect variable assignments, target headers, and recipe lines
	for i, raw := range lines {
		lineNo := i + 1
		isRecipe := strings.HasPrefix(raw, "\t")
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		if !isRecipe {
			// Check target header
			if m := targetHeadRe.FindStringSubmatch(raw); m != nil {
				tgt := m[1]
				if !strings.HasPrefix(tgt, ".") {
					currentTarget = tgt
					if _, exists := declaredTargets[tgt]; !exists {
						declaredTargets[tgt] = lineNo
					}
				}
			}

			// MK002: Hardcoded secret in variable assignment
			if m := secretVarRe.FindStringSubmatch(raw); m != nil {
				key := m[1]
				val := strings.Trim(strings.TrimSpace(stripTrailingComment(m[2])), `"'`)
				if isLiteralSecret(val) {
					emit("MK002", lineNo, "", fmt.Sprintf("Hardcoded credential assigned to variable %q", key))
				}
			}

			// MK013: Hardcoded home path in assignment
			if homePathRe.MatchString(raw) {
				emit("MK013", lineNo, "", "Hardcoded machine-specific home directory path in Makefile")
			}

			// MK014: Recursive assignment with $(shell ...)
			if m := recShellRe.FindStringSubmatch(raw); m != nil {
				emit("MK014", lineNo, "", fmt.Sprintf("Variable %q uses recursive `=` with `$(shell ...)`; use `:=` instead", m[1]))
			}
			continue
		}

		// Recipe line checks
		cmd := strings.TrimSpace(raw)
		if strings.HasPrefix(cmd, "#") {
			continue
		}

		// Track pipes for MK007
		if hasShellPipe(cmd) {
			if !hasPipedRecipe {
				firstPipeLine = lineNo
			}
			hasPipedRecipe = true
		}

		// MK001: curl | sh
		if curlPipeShRe.MatchString(cmd) {
			emit("MK001", lineNo, currentTarget, fmt.Sprintf("Target %q pipes remote download directly into shell", currentTarget))
		}

		// MK003: Unguarded rm -rf
		if unguardedRmRe.MatchString(cmd) {
			emit("MK003", lineNo, currentTarget, fmt.Sprintf("Target %q executes unguarded `rm -rf` on root or variable path", currentTarget))
		}

		// MK004: sudo or chmod 777
		if sudoOrChmodRe.MatchString(cmd) {
			emit("MK004", lineNo, currentTarget, fmt.Sprintf("Target %q uses `sudo` or world-writable `chmod 777`", currentTarget))
		}

		// MK005: Disabled TLS verification
		if insecureTLSRe.MatchString(cmd) {
			emit("MK005", lineNo, currentTarget, fmt.Sprintf("Target %q disables TLS certificate verification", currentTarget))
		}

		// MK006: Dynamic eval injection
		if evalInjectRe.MatchString(cmd) {
			emit("MK006", lineNo, currentTarget, fmt.Sprintf("Target %q passes interpolated variable to `eval`", currentTarget))
		}

		// MK008: Ignored errors (-prefix or || true)
		strippedAt := strings.TrimLeft(cmd, "@+")
		if strings.HasPrefix(strippedAt, "-") || orTrueRe.MatchString(cmd) {
			emit("MK008", lineNo, currentTarget, fmt.Sprintf("Target %q suppresses command failures with `-` prefix or `|| true`", currentTarget))
		}

		// MK009: Unpinned tool/image install
		if isUnpinnedInstall(cmd) {
			emit("MK009", lineNo, currentTarget, fmt.Sprintf("Target %q installs an unpinned `:latest`/`@latest` or unversioned package", currentTarget))
		}

		// MK012: Plaintext http:// download
		if hasExternalHTTP(cmd) {
			emit("MK012", lineNo, currentTarget, fmt.Sprintf("Target %q downloads remote resource over plaintext `http://`", currentTarget))
		}

		// MK013: Hardcoded home path in recipe
		if homePathRe.MatchString(cmd) {
			emit("MK013", lineNo, currentTarget, fmt.Sprintf("Target %q references hardcoded user home directory", currentTarget))
		}
	}

	// MK007: Missing strict bash pipefail when recipes use pipes
	if hasPipedRecipe && (!hasBashShell || !hasPipefailFlags) {
		emit("MK007", firstPipeLine, "", "Piped recipe runs without `SHELL := /bin/bash` and `.SHELLFLAGS := -eu -o pipefail -c`")
	}

	// MK010: Conventional targets missing from .PHONY
	var missingPhony []string
	for tgt := range declaredTargets {
		if commonPhonyTargets[tgt] && !phonyDeclared[tgt] {
			missingPhony = append(missingPhony, tgt)
		}
	}
	sort.Strings(missingPhony)
	for _, tgt := range missingPhony {
		emit("MK010", declaredTargets[tgt], tgt, fmt.Sprintf("Target %q should be declared in `.PHONY`", tgt))
	}

	// MK011: Missing .DELETE_ON_ERROR:
	if len(declaredTargets) > 0 && !hasDeleteOnError {
		emit("MK011", 1, "", "Makefile omits `.DELETE_ON_ERROR:` special target")
	}

	sortFindings(findings)
	score := computeScore(file, findings)
	return Result{
		FilesScanned: 1,
		Findings:     findings,
		Scores:       []FileScore{score},
	}
}

func isUnpinnedInstall(cmd string) bool {
	if unpinnedRe.MatchString(cmd) {
		return true
	}
	if m := pipInstallRe.FindStringSubmatch(cmd); m != nil {
		for _, tok := range strings.Fields(m[1]) {
			if strings.HasPrefix(tok, "-") || tok == "." || strings.HasPrefix(tok, "./") || strings.Contains(tok, "==") {
				continue
			}
			return true
		}
	}
	return false
}

func hasExternalHTTP(cmd string) bool {
	for _, m := range plainHTTPRe.FindAllStringSubmatch(cmd, -1) {
		host := strings.ToLower(m[2])
		if strings.HasPrefix(host, "localhost") || strings.HasPrefix(host, "127.0.0.1") || strings.HasPrefix(host, "0.0.0.0") || strings.HasPrefix(host, "[::1]") {
			continue
		}
		return true
	}
	return false
}

func hasShellPipe(cmd string) bool {
	for i := 0; i < len(cmd); i++ {
		if cmd[i] == '|' {
			prev := byte(0)
			next := byte(0)
			if i > 0 {
				prev = cmd[i-1]
			}
			if i+1 < len(cmd) {
				next = cmd[i+1]
			}
			if prev != '|' && next != '|' {
				return true
			}
		}
	}
	return false
}

func stripTrailingComment(s string) string {
	inQuote := byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote != 0 {
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
			continue
		}
		if c == '#' {
			return s[:i]
		}
	}
	return s
}

func isLiteralSecret(val string) bool {
	if val == "" || len(val) < 4 {
		return false
	}
	if strings.Contains(val, "$(") || strings.Contains(val, "${") || strings.HasPrefix(val, "$") {
		return false
	}
	low := strings.ToLower(val)
	if low == "true" || low == "false" || low == "none" || low == "null" || low == "changeme" {
		return false
	}
	return true
}

func parseIgnores(content string) (map[string]bool, map[int]map[string]bool) {
	fileIg := make(map[string]bool)
	lineIg := make(map[int]map[string]bool)
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	for i, l := range lines {
		lineNo := i + 1
		if m := ignoreFileRe.FindStringSubmatch(l); m != nil {
			for _, id := range splitRuleIDs(m[1]) {
				fileIg[id] = true
			}
		} else if m := ignoreLineRe.FindStringSubmatch(l); m != nil {
			if lineIg[lineNo] == nil {
				lineIg[lineNo] = make(map[string]bool)
			}
			for _, id := range splitRuleIDs(m[1]) {
				lineIg[lineNo][id] = true
			}
		}
	}
	return fileIg, lineIg
}

func splitRuleIDs(raw string) []string {
	var out []string
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		p := strings.ToUpper(strings.TrimSpace(part))
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func computeScore(file string, findings []Finding) FileScore {
	score := 100
	seen := make(map[string]int)
	for _, f := range findings {
		seen[f.RuleID]++
		if seen[f.RuleID] > 2 {
			continue
		}
		switch f.Severity {
		case SeverityCritical:
			score -= 20
		case SeverityHigh:
			score -= 10
		case SeverityMedium:
			score -= 5
		case SeverityLow:
			score -= 2
		}
	}
	if score < 0 {
		score = 0
	}
	grade := "HARDENED"
	switch {
	case score < 40:
		grade = "CRITICAL"
	case score < 70:
		grade = "WEAK"
	case score < 90:
		grade = "MODERATE"
	}
	return FileScore{
		File:     file,
		Score:    score,
		Grade:    grade,
		Findings: len(findings),
	}
}

func sortFindings(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		ri := SeverityRank(findings[i].Severity)
		rj := SeverityRank(findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		return findings[i].RuleID < findings[j].RuleID
	})
}
