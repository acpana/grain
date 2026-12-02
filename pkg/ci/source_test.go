// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package ci

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const unparseableGitHubPresubmitYAML = `name: CI Presubmit
on:
  pull_request:
    types: [opened, synchronize]
jobs:
  presubmit:
    runs-on: ubuntu-latest
    steps:
      - run: make test
`

const validGitHubWorkflowYAML = `name: GitHub Lint
on:
  push:
    branches: [main]
jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - run: echo lint
`

const planningErrorGitHubWorkflowYAML = `name: GitHub Unsupported
on:
  push:
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: make
  test:
    needs: build
    runs-on: ubuntu-latest
    steps:
      - run: make test ${{ needs.build.outputs.tag }}
`

const declaredVerifyWorkflowYAML = `name: KCC HA Verify
on:
  workflow_dispatch:
jobs:
  verify:
    steps:
      - run: echo verify
`

type stubTreeSource struct {
	workflows []Workflow
	commit    string
	tree      *Tree
	err       error
}

func (s stubTreeSource) Workflows(_ context.Context, _, _ string) ([]Workflow, string, error) {
	return s.workflows, s.commit, s.err
}

func (s stubTreeSource) WorkflowsAndTree(_ context.Context, _, _ string) ([]Workflow, string, *Tree, error) {
	return s.workflows, s.commit, s.tree, s.err
}

func writeTestFile(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", full, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
}

func TestLayeredDeclaredNativeWorkflowIgnoresGitHubFallback(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, ".github/workflows/ci-presubmit.yaml", unparseableGitHubPresubmitYAML)
	writeTestFile(t, root, ".github/workflows/lint.yaml", validGitHubWorkflowYAML)
	writeTestFile(t, root, ".github/workflows/planning-err.yaml", planningErrorGitHubWorkflowYAML)

	fsSrc := FSSource{Root: root}
	// Sanity-check: FSSource alone fails on the GitHub-only pull_request.types trigger.
	if _, _, err := fsSrc.Workflows(context.Background(), "example/app", "main"); err == nil || !strings.Contains(err.Error(), "ci-presubmit.yaml") {
		t.Fatalf("FSSource alone = %v, want parse error naming ci-presubmit.yaml", err)
	}

	declSrc := declaredSourceOf(DeclaredWorkflow{
		Path: ".grain/workflows/verify.yml",
		Text: declaredVerifyWorkflowYAML,
	})

	workflows, _, _, err := (Layered{fsSrc, declSrc}).WorkflowsAndTree(context.Background(), "example/app", "main")
	if err != nil {
		t.Fatalf("Layered with declared native workflow failed: %v", err)
	}
	if len(workflows) != 1 {
		t.Fatalf("got %d workflows (%+v), want only .grain/workflows/verify.yml", len(workflows), workflows)
	}
	if workflows[0].Path != ".grain/workflows/verify.yml" {
		t.Fatalf("workflow path = %q, want .grain/workflows/verify.yml", workflows[0].Path)
	}

	// Commit and tree from an earlier TreeSource are preserved even when its
	// `.github/workflows/` fallback returned a workflowDefinitionError.
	fsWorkflows, _, fsErr := LoadDir(os.DirFS(root))
	wantTree := &Tree{Files: []TreeFile{{Path: "README.md", Blob: "100644:deadbeef"}}}
	gitSrc := stubTreeSource{
		workflows: fsWorkflows,
		commit:    "0123456789abcdef",
		tree:      wantTree,
		err:       fsErr,
	}
	workflows, commit, tree, err := (Layered{gitSrc, declSrc}).WorkflowsAndTree(context.Background(), "example/app", "main")
	if err != nil {
		t.Fatalf("Layered with stubTreeSource failed: %v", err)
	}
	if commit != "0123456789abcdef" || tree != wantTree {
		t.Fatalf("commit=%q tree=%v, want commit 0123456789abcdef and preserved tree", commit, tree)
	}
	if len(workflows) != 1 || workflows[0].Path != ".grain/workflows/verify.yml" {
		t.Fatalf("workflows = %+v, want only .grain/workflows/verify.yml", workflows)
	}
}

func TestLayeredBrokenNativeWorkflowStillFails(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, ".grain/workflows/bad.yml", unparseableGitHubPresubmitYAML)

	fsSrc := FSSource{Root: root}
	declSrc := declaredSourceOf(DeclaredWorkflow{
		Path: ".grain/workflows/verify.yml",
		Text: declaredVerifyWorkflowYAML,
	})

	_, _, _, err := (Layered{fsSrc, declSrc}).WorkflowsAndTree(context.Background(), "example/app", "main")
	if err == nil {
		t.Fatal("expected error for broken .grain/workflows/bad.yml, got nil")
	}
	if !strings.Contains(err.Error(), ".grain/workflows/bad.yml") {
		t.Fatalf("err = %v, want error naming .grain/workflows/bad.yml", err)
	}
	if !isWorkflowDefinitionError(err) {
		t.Fatalf("expected workflowDefinitionError, got %T: %v", err, err)
	}
}

func TestLayeredBrokenDeclaredNativeWorkflowOverridesGitHubFallbackError(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, ".github/workflows/ci-presubmit.yaml", unparseableGitHubPresubmitYAML)

	fsSrc := FSSource{Root: root}
	declSrc := declaredSourceOf(DeclaredWorkflow{
		Path: ".grain/workflows/broken.yml",
		Text: "on: [push\n",
	})

	_, _, _, err := (Layered{fsSrc, declSrc}).WorkflowsAndTree(context.Background(), "example/app", "main")
	if err == nil {
		t.Fatal("expected error for broken declared .grain/workflows/broken.yml, got nil")
	}
	if !strings.Contains(err.Error(), ".grain/workflows/broken.yml") {
		t.Fatalf("err = %v, want error naming .grain/workflows/broken.yml rather than .github/workflows fallback", err)
	}
}

func TestLayeredPreservesGitHubWorkflowBehaviorWithoutNativeWorkflows(t *testing.T) {
	// Overriding a .github/workflows/ci.yml via DeclaredSource still works when
	// no .grain/workflows/ file exists in any layer.
	root := t.TempDir()
	writeTestFile(t, root, ".github/workflows/ci.yml", validGitHubWorkflowYAML)

	fsSrc := FSSource{Root: root}
	overrideYAML := strings.Replace(validGitHubWorkflowYAML, "GitHub Lint", "Overridden Lint", 1)
	declSrc := declaredSourceOf(DeclaredWorkflow{
		Path: ".github/workflows/ci.yml",
		Text: overrideYAML,
	})

	workflows, _, _, err := (Layered{fsSrc, declSrc}).WorkflowsAndTree(context.Background(), "owner/repo", "main")
	if err != nil {
		t.Fatalf("Layered override of .github/workflows/ci.yml failed: %v", err)
	}
	if len(workflows) != 1 || workflows[0].Path != ".github/workflows/ci.yml" || workflows[0].Name != "Overridden Lint" {
		t.Fatalf("workflows = %+v, want overridden .github/workflows/ci.yml", workflows)
	}

	// Without any .grain/workflows/ file in any layer, a broken .github/workflows
	// file still surfaces its workflowDefinitionError.
	writeTestFile(t, root, ".github/workflows/ci-presubmit.yaml", unparseableGitHubPresubmitYAML)
	_, _, _, err = (Layered{fsSrc, DeclaredSource{}}).WorkflowsAndTree(context.Background(), "owner/repo", "main")
	if err == nil || !strings.Contains(err.Error(), ".github/workflows/ci-presubmit.yaml") {
		t.Fatalf("err = %v, want .github/workflows/ci-presubmit.yaml error when no native workflow exists", err)
	}
}
