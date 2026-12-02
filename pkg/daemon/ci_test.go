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

package daemon

import (
	"context"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ai-on-gke/grain/pkg/ci"
	"github.com/ai-on-gke/grain/pkg/gitproxy"
	"github.com/ai-on-gke/grain/pkg/model"
)

const testUnparseableGitHubPresubmit = `name: CI Presubmit
on:
  pull_request:
    types: [opened, synchronize]
jobs:
  presubmit:
    runs-on: ubuntu-latest
    steps:
      - run: make test
`

const testNativeGrainWorkflow = `name: Native Verify
on:
  workflow_dispatch:
jobs:
  verify:
    steps:
      - run: echo ok
`

func setupGitHubPresubmitTestRepo(t *testing.T, owner, name string) (gitRoot, headMain, headNative string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}

	gitRoot = t.TempDir()
	repoDir := filepath.Join(gitRoot, owner, name+".git")
	gitIn(t, gitRoot, "init", "-q", "--bare", repoDir)
	gitIn(t, repoDir, "symbolic-ref", "HEAD", "refs/heads/main")

	seed := filepath.Join(t.TempDir(), "seed")
	gitIn(t, gitRoot, "clone", "-q", repoDir, seed)
	gitIn(t, seed, "config", "user.email", "test@example.com")
	gitIn(t, seed, "config", "user.name", "test")
	gitIn(t, seed, "checkout", "-b", "main")

	if err := os.WriteFile(filepath.Join(seed, "README.md"), []byte("# test repo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(seed, ".github", "workflows"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(seed, ".github", "workflows", "ci-presubmit.yaml"), []byte(testUnparseableGitHubPresubmit), 0o644); err != nil {
		t.Fatal(err)
	}
	gitIn(t, seed, "add", ".")
	gitIn(t, seed, "commit", "-q", "-m", "add github workflow")
	headMain = gitIn(t, seed, "rev-parse", "HEAD")
	gitIn(t, seed, "push", "-q", "origin", "main")

	gitIn(t, seed, "checkout", "-b", "with-native")
	if err := os.MkdirAll(filepath.Join(seed, ".grain", "workflows"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(seed, ".grain", "workflows", "native.yml"), []byte(testNativeGrainWorkflow), 0o644); err != nil {
		t.Fatal(err)
	}
	gitIn(t, seed, "add", ".")
	gitIn(t, seed, "commit", "-q", "-m", "add native grain workflow")
	headNative = gitIn(t, seed, "rev-parse", "HEAD")
	gitIn(t, seed, "push", "-q", "origin", "with-native")

	return gitRoot, headMain, headNative
}

func treeHasPath(tree *ci.Tree, target string) bool {
	if tree == nil {
		return false
	}
	for _, f := range tree.Files {
		if f.Path == target {
			return true
		}
	}
	return false
}

func TestCiWorkflowSourceNativeOnlyIgnoresGitHubWorkflows(t *testing.T) {
	t.Parallel()
	gitRoot, headMain, headNative := setupGitHubPresubmitTestRepo(t, "example", "app")

	const token = "native-only-test-token"
	upstream := httptest.NewServer(gitHTTPBackendWithAuth(gitRoot, token))
	defer upstream.Close()
	upstreamHost := strings.TrimPrefix(upstream.URL, "http://")

	baseSource := CiWorkflowSource{
		GitHubHost:   upstreamHost,
		InsecureHTTP: true,
		TempDir:      t.TempDir(),
		TeamCredential: func(context.Context, model.RepoRef) (string, error) {
			return token, nil
		},
	}

	ctx := context.Background()

	// Without NativeOnly, LoadDir falls back to .github/workflows/ci-presubmit.yaml and fails.
	if _, _, _, err := baseSource.WorkflowsAndTree(ctx, "example/app", "main"); err == nil || !strings.Contains(err.Error(), "ci-presubmit.yaml") {
		t.Fatalf("WorkflowsAndTree without NativeOnly = %v, want error naming ci-presubmit.yaml", err)
	}

	// With NativeOnly enabled, .github/workflows/ci-presubmit.yaml is ignored while
	// commit and tree are still resolved cleanly.
	nativeSource := baseSource
	nativeSource.NativeOnly = func(_ context.Context, repo model.RepoRef) bool {
		return repo.Same(model.RepoRef{Owner: "example", Name: "app"})
	}

	workflows, commit, tree, err := nativeSource.WorkflowsAndTree(ctx, "example/app", "main")
	if err != nil {
		t.Fatalf("WorkflowsAndTree with NativeOnly on main failed: %v", err)
	}
	if len(workflows) != 0 {
		t.Fatalf("workflows on main = %+v, want none when .grain/workflows is absent", workflows)
	}
	if commit != headMain {
		t.Fatalf("commit = %q, want %q", commit, headMain)
	}
	if !treeHasPath(tree, "README.md") {
		t.Fatalf("tree missing README.md: %+v", tree)
	}

	// Native .grain/workflows/*.yml files are still loaded when present alongside
	// an unparseable .github/workflows/ci-presubmit.yaml.
	workflows, commit, tree, err = nativeSource.WorkflowsAndTree(ctx, "example/app", "with-native")
	if err != nil {
		t.Fatalf("WorkflowsAndTree with NativeOnly on with-native failed: %v", err)
	}
	if len(workflows) != 1 || workflows[0].Path != ".grain/workflows/native.yml" {
		t.Fatalf("workflows on with-native = %+v, want only .grain/workflows/native.yml", workflows)
	}
	if commit != headNative {
		t.Fatalf("commit = %q, want %q", commit, headNative)
	}
	if !treeHasPath(tree, ".grain/workflows/native.yml") {
		t.Fatalf("tree missing .grain/workflows/native.yml: %+v", tree)
	}
}

func TestCiWorkflowSourceCIModeGitHubWiresNativeOnlyInBuildCIService(t *testing.T) {
	t.Parallel()
	gitRoot, headMain, _ := setupGitHubPresubmitTestRepo(t, "example", "app")

	const token = "ci-mode-github-token"
	upstream := httptest.NewServer(gitHTTPBackendWithAuth(gitRoot, token))
	defer upstream.Close()
	upstreamHost := strings.TrimPrefix(upstream.URL, "http://")

	credDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(credDir, "grain-team-default.token"), []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	credentials, err := gitproxy.LoadCredentialSet(credDir)
	if err != nil {
		t.Fatal(err)
	}
	credentials.ForwardHost = upstreamHost

	store := teamConfigTestStore(t)
	store.GitDefaultHost = upstreamHost
	ctx := context.Background()
	if err := store.UpdateConfig(ctx, func(tm *model.Config) error {
		tm.GitConnections = []model.TeamGitConnection{{Credential: "grain-team-default", Host: upstreamHost}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	kcc := model.RepoRef{Owner: "example", Name: "app"}
	grainRepo := model.RepoRef{Owner: "example", Name: "grain-native"}
	unsetRepo := model.RepoRef{Owner: "acpana", Name: "unset-repo"}
	if err := store.PutRepoConfig(ctx, model.RepoConfig{Repo: kcc, CIMode: model.CIModeGitHub}); err != nil {
		t.Fatal(err)
	}
	if err := store.PutRepoConfig(ctx, model.RepoConfig{Repo: grainRepo, CIMode: model.CIModeGrain}); err != nil {
		t.Fatal(err)
	}
	if err := store.PutRepoWorkflows(ctx, kcc, []model.RepoWorkflow{{
		Repo: kcc,
		Path: ".grain/workflows/verify.yml",
		Text: testNativeGrainWorkflow,
	}}); err != nil {
		t.Fatal(err)
	}

	cfg := Config{
		DataDir:            t.TempDir(),
		GithubHost:         upstreamHost,
		GithubInsecureHTTP: true,
	}
	service := BuildCIService(ctx, cfg, nil, nil, nil, store, nil, credentials, "", nil, nil, nil, nil, nil, nil, nil, nil, nil)

	layered, ok := service.Source.(ci.Layered)
	if !ok || len(layered) == 0 {
		t.Fatalf("expected service.Source to be non-empty ci.Layered, got %T", service.Source)
	}
	src, ok := layered[0].(CiWorkflowSource)
	if !ok {
		t.Fatalf("expected layered[0] to be CiWorkflowSource, got %T", layered[0])
	}
	if src.NativeOnly == nil {
		t.Fatal("expected BuildCIService to wire CiWorkflowSource.NativeOnly when store is provided")
	}
	if !src.NativeOnly(ctx, kcc) {
		t.Fatalf("NativeOnly(%s) = false, want true for ci_mode: github", kcc)
	}
	if !src.NativeOnly(ctx, model.RepoRef{Owner: "Example", Name: "App"}) {
		t.Fatal("NativeOnly(case-insensitive spelling) = false, want true for ci_mode: github")
	}
	if src.NativeOnly(ctx, grainRepo) {
		t.Fatalf("NativeOnly(%s) = true, want false for ci_mode: grain", grainRepo)
	}
	if src.NativeOnly(ctx, unsetRepo) {
		t.Fatalf("NativeOnly(%s) = true, want false when RepoConfig is unset", unsetRepo)
	}

	// End-to-end through BuildCIService's Layered source: git repo has only an
	// unparseable .github/workflows/ci-presubmit.yaml, while DeclaredSource
	// declares .grain/workflows/verify.yml.
	ts, ok := service.Source.(ci.TreeSource)
	if !ok {
		t.Fatalf("expected service.Source to implement ci.TreeSource, got %T", service.Source)
	}
	workflows, commit, tree, err := ts.WorkflowsAndTree(ctx, "example/app", "main")
	if err != nil {
		t.Fatalf("service.Source.WorkflowsAndTree on ci_mode: github repo failed: %v", err)
	}
	if commit != headMain {
		t.Fatalf("commit = %q, want %q", commit, headMain)
	}
	if !treeHasPath(tree, "README.md") {
		t.Fatalf("tree missing README.md: %+v", tree)
	}
	if len(workflows) != 1 || workflows[0].Path != ".grain/workflows/verify.yml" {
		t.Fatalf("workflows = %+v, want only .grain/workflows/verify.yml", workflows)
	}
}
