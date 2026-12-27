package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/zhaizhoux/makevet/internal/analyzer"
)

func TestReportFormats(t *testing.T) {
	res := analyzer.Result{
		FilesScanned: 1,
		Scores: []analyzer.FileScore{
			{File: "Makefile", Score: 60, Grade: "WEAK", Findings: 1},
		},
		Findings: []analyzer.Finding{
			{
				RuleID:   "MK001",
				RuleName: "curl-pipe-shell",
				Severity: analyzer.SeverityCritical,
				Category: "supply-chain",
				CWE:      "CWE-829",
				File:     "Makefile",
				Line:     6,
				Target:   "build",
				Message:  `Target "build" pipes remote download directly into shell`,
				Fix:      "Verify SHA-256 before executing.",
			},
		},
	}

	var tb bytes.Buffer
	if err := WriteTable(&tb, res); err != nil {
		t.Fatalf("WriteTable error: %v", err)
	}
	if !strings.Contains(tb.String(), "hardening score 60/100") || !strings.Contains(tb.String(), "MK001") {
		t.Fatalf("unexpected table output:\n%s", tb.String())
	}

	var jb bytes.Buffer
	if err := WriteJSON(&jb, res); err != nil {
		t.Fatalf("WriteJSON error: %v", err)
	}
	var parsed JSONReport
	if err := json.Unmarshal(jb.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if parsed.Summary.Critical != 1 {
		t.Fatalf("unexpected JSON summary: %+v", parsed.Summary)
	}

	var sb bytes.Buffer
	if err := WriteSARIF(&sb, res, "0.1.0"); err != nil {
		t.Fatalf("WriteSARIF error: %v", err)
	}
	if !strings.Contains(sb.String(), `"version": "2.1.0"`) || !strings.Contains(sb.String(), `"ruleId": "MK001"`) {
		t.Fatalf("unexpected SARIF output:\n%s", sb.String())
	}

	var empty bytes.Buffer
	if err := WriteTable(&empty, analyzer.Result{FilesScanned: 0}); err != nil {
		t.Fatalf("WriteTable empty error: %v", err)
	}
	if !strings.Contains(empty.String(), "No Makefiles") {
		t.Fatalf("unexpected empty output: %s", empty.String())
	}
}
