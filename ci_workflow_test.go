// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// workflowFile holds the workflow fields the CI shape tests read.
type workflowFile struct {
	Jobs map[string]struct {
		If   string         `yaml:"if"`
		Uses string         `yaml:"uses"`
		With map[string]any `yaml:"with"`
	} `yaml:"jobs"`
}

// TestImageLaneRunsOnGoSources keeps the shipped artifact validated on
// PRs that change what it embeds: the Dockerfile COPYs go.mod/go.sum,
// COPYs the whole context (which keeps .go sources), and go-builds the
// binary, so a Go-source or go.mod PR must select the image lane. A
// go.mod toolchain bump past the pinned base would otherwise pass every
// Go lane yet break docker build, surfacing only as post-merge red main.
func TestImageLaneRunsOnGoSources(t *testing.T) {
	t.Parallel()

	workflow := readCIWorkflow(t)
	job, ok := workflow.Jobs["go-ci"]
	if !ok {
		t.Fatal("ci.yml has no go-ci reusable caller job")
	}
	if !strings.Contains(job.Uses, "eshu-hq/.github/.github/workflows/go-collector-ci.yml@") {
		t.Errorf("job go-ci uses = %q, want org reusable go-collector-ci.yml", job.Uses)
	}
	runImage, hasRunImage := job.With["run-image"]
	if !hasRunImage {
		t.Fatal("job go-ci with has no run-image input")
	}
	switch v := runImage.(type) {
	case bool:
		if !v {
			t.Error("job go-ci with.run-image = false, want true or a go-selecting expression")
		}
	case string:
		if !strings.Contains(v, "needs.changes.outputs.go == 'true'") {
			t.Errorf("job go-ci with.run-image = %q, want true or the go selecting clause", v)
		}
		if strings.Contains(v, "needs.changes.outputs.go !=") || strings.Contains(v, "needs.changes.outputs.go == 'false'") {
			t.Errorf("job go-ci with.run-image = %q, want == 'true', not an inverted comparison", v)
		}
	default:
		t.Errorf("job go-ci with.run-image = %v (%T), want bool or string", v, v)
	}
	if got := fmt.Sprint(job.With["boundary-command"]); !strings.Contains(got, "TestImportBoundary") {
		t.Errorf("job go-ci with.boundary-command = %q, want TestImportBoundary", got)
	}

	raw, err := os.ReadFile(".github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	goIdx := strings.Index(text, "\n            go:\n")
	if goIdx < 0 {
		t.Fatal("ci.yml changes job has no go: filter")
	}
	rest := text[goIdx:]
	end := strings.Index(rest, "\n            fixtures:")
	if end < 0 {
		t.Fatal("ci.yml changes job has no fixtures: filter after go:")
	}
	if !strings.Contains(rest[:end], "'**/*.go'") {
		t.Errorf("ci.yml go: filter lacks '**/*.go': Go sources would not select the Go lanes")
	}
}

func readCIWorkflow(t *testing.T) workflowFile {
	t.Helper()

	raw, err := os.ReadFile(".github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	var workflow workflowFile
	if err := yaml.Unmarshal(raw, &workflow); err != nil {
		t.Fatal(err)
	}
	if len(workflow.Jobs) == 0 {
		t.Fatal("ci.yml defines no jobs")
	}
	return workflow
}
