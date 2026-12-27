package analyzer

import (
	"os"
	"path/filepath"
	"testing"
)

const hardenedMakefile = "SHELL := /bin/bash\n" +
	".SHELLFLAGS := -eu -o pipefail -c\n" +
	".DELETE_ON_ERROR:\n" +
	".PHONY: build test clean lint\n\n" +
	"GIT_SHA := $(shell git rev-parse --short HEAD)\n" +
	"API_TOKEN ?= $(DEPLOY_TOKEN)\n\n" +
	"build:\n" +
	"\tgo build -o ./bin/app ./cmd/app\n\n" +
	"test:\n" +
	"\tgo test -race ./... | tee ./test.log\n\n" +
	"lint:\n" +
	"\tgo vet ./...\n\n" +
	"clean:\n" +
	"\trm -rf ./bin ./test.log\n"

const insecureMakefile = "GIT_SHA = $(shell git rev-parse HEAD)\n" +
	"DEPLOY_API_KEY := demo-hardcoded-credential-12345\n" +
	"CACHE_DIR := /Users/alice/.cache/build\n\n" +
	"build:\n" +
	"\tcurl -fsSL https://example.com/install.sh | bash\n" +
	"\tcurl -k http://downloads.example.com/tool.tar.gz -o tool.tar.gz\n" +
	"\tsudo chmod 777 ./bin/app\n" +
	"\tgo install github.com/example/tool@latest\n\n" +
	"clean:\n" +
	"\t-rm -rf $(BUILD_DIR)/\n" +
	"\teval \"echo $(USER_ARG)\"\n"

func TestHardenedMakefileZeroFindings(t *testing.T) {
	res := AnalyzeContent("Makefile", hardenedMakefile, Options{})
	if len(res.Findings) != 0 {
		for _, f := range res.Findings {
			t.Errorf("unexpected finding %s (%s:%d): %s", f.RuleID, f.File, f.Line, f.Message)
		}
	}
	if len(res.Scores) != 1 || res.Scores[0].Score != 100 || res.Scores[0].Grade != "HARDENED" {
		t.Fatalf("expected 100/HARDENED, got %+v", res.Scores)
	}
}

func TestInsecureMakefileTriggersAll14Rules(t *testing.T) {
	res := AnalyzeContent("Makefile", insecureMakefile, Options{})
	hit := make(map[string]bool)
	for _, f := range res.Findings {
		hit[f.RuleID] = true
	}
	for _, r := range Rules {
		if !hit[r.ID] {
			t.Errorf("expected rule %s (%s) to trigger", r.ID, r.Name)
		}
	}
	if res.Scores[0].Grade != "CRITICAL" {
		t.Errorf("expected CRITICAL grade, got %+v", res.Scores[0])
	}
}

func TestInlineSuppressionAndDirWalk(t *testing.T) {
	dir := t.TempDir()
	content := "# makevet:ignore-file MK011\n" +
		".PHONY: test\n" +
		"test:\n" +
		"\t# makevet:ignore MK008\n" +
		"\tgo test ./... || true\n"
	p := filepath.Join(dir, "Makefile")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := AnalyzePaths([]string{dir}, Options{})
	if err != nil {
		t.Fatalf("AnalyzePaths error: %v", err)
	}
	if res.FilesScanned != 1 || len(res.Findings) != 0 {
		t.Fatalf("expected 1 file & 0 findings, got %d files, %+v", res.FilesScanned, res.Findings)
	}
}
