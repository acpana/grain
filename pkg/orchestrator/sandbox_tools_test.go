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

package orchestrator

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ai-on-gke/grain/pkg/model"
)

func TestSandboxImageValidation(t *testing.T) {
	t.Parallel()

	digest := "sha256:6b2003bc1c0cfbb39c62a68421ab9fa9d4fc82183ab8f3775c4892cf54e02203"
	valid := []string{
		"kcc-sandbox:local",
		"docker.io/grainai/sandbox-k8s:latest",
		"docker.io/grainai/sandbox-k8s:sha-0123456789ab@" + digest,
		"us-central1-docker.pkg.dev/my-proj/repo/kcc-sandbox:v1.2.3",
		"us-central1-docker.pkg.dev/my-proj/repo/kcc-sandbox@" + digest,
		"localhost:5000/kcc-sandbox:local",
		"127.0.0.1:5000/team/kcc_sandbox.img:1.0_rc-1",
		"gcr.io/google.com/cloudsdktool/google-cloud-cli:slim",
		"ubuntu:24.04",
		"ubuntu",
		"registry.example/grain/sandbox:v1",
		"localhost:5000/grain/sandbox:v1",
		"grain/guest:sha-0123456789ab@" + digest,
		"grain/guest@" + digest,
		"docker.io/grain/guest@" + digest,
	}
	for _, ref := range valid {
		if err := ValidateSandboxImage(ref); err != nil {
			t.Errorf("ValidateSandboxImage(%q) = %v, want nil", ref, err)
		}
	}

	invalid := []struct {
		name string
		ref  string
	}{
		{"empty", ""},
		{"spaces only", "   "},
		{"leading space", " kcc-sandbox:local"},
		{"trailing space", "kcc-sandbox:local "},
		{"newline", "kcc-sandbox:local\n--privileged"},
		{"carriage return", "kcc-sandbox:local\r"},
		{"nul byte", "kcc-sandbox:local\x00"},
		{"semicolon", "kcc-sandbox:local;id"},
		{"subshell", "kcc-sandbox:$(id)"},
		{"backtick", "kcc-sandbox:`id`"},
		{"pipe", "kcc-sandbox:local|cat"},
		{"ampersand", "kcc-sandbox:local&"},
		{"space in middle", "kcc-sandbox:local --privileged"},
		{"single quote", "kcc-sandbox:'local'"},
		{"double quote", "kcc-sandbox:\"local\""},
		{"leading dash", "-v"},
		{"leading double dash", "--privileged"},
		{"http url", "http://registry.example/img:v1"},
		{"https url", "https://docker.io/grainai/sandbox:latest"},
		{"digest-less grain pull", "grain/sandbox:latest"},
		{"digest-less grain guest tag", "grain/guest:sha-0123456789ab"},
		{"digest-less grain untagged", "grain/guest"},
		{"digest-less docker.io grain", "docker.io/grain/sandbox:latest"},
		{"digest-less index.docker.io grain", "index.docker.io/grain/sandbox:latest"},
		{"uppercase path segment", "UPPERCASE/sandbox:latest"},
		{"uppercase single segment", "KCC-Sandbox:local"},
		{"leading slash", "/repo/img:v1"},
		{"trailing slash", "repo/img/:v1"},
		{"double slash", "repo//img:v1"},
		{"empty tag", "kcc-sandbox:"},
		{"empty digest", "kcc-sandbox@"},
		{"multiple digests", "kcc-sandbox@" + digest + "@" + digest},
		{"double tag colon", "kcc-sandbox:v1:v2"},
		{"short sha256 digest", "kcc-sandbox@sha256:abcd"},
		{"non-hex sha256 digest", "kcc-sandbox@sha256:" + strings.Repeat("z", 64)},
		{"tag starts with dot", "kcc-sandbox:.bad"},
		{"tag starts with dash", "kcc-sandbox:-bad"},
		{"tag too long", "kcc-sandbox:" + strings.Repeat("a", 129)},
		{"invalid port zero", "localhost:0/kcc-sandbox:v1"},
		{"invalid port overflow", "localhost:70000/kcc-sandbox:v1"},
		{"ref too long", "registry.example/" + strings.Repeat("a", 512) + ":v1"},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateSandboxImage(tc.ref); err == nil {
				t.Errorf("ValidateSandboxImage(%q) = nil, want error", tc.ref)
			}
		})
	}
}

func TestToolVolumeValidation(t *testing.T) {
	t.Parallel()

	valid := []ToolVolume{
		{Source: "/opt/google-cloud-sdk", Target: "/opt/google-cloud-sdk"},
		{Source: "/usr/local/bin/kubectl", Target: "/usr/local/bin/kubectl"},
		{Source: "/home/alice/tools", Target: "/home/debian/tools"},
		{Source: "/var/lib/grain/tools/kubectl", Target: "/home/debian/.grain/bin/kubectl"},
	}
	for _, v := range valid {
		if err := ValidateToolVolume(v); err != nil {
			t.Errorf("ValidateToolVolume(%+v) = %v, want nil", v, err)
		}
	}
	if err := ValidateToolVolumes(valid); err != nil {
		t.Errorf("ValidateToolVolumes(valid) = %v, want nil", err)
	}

	invalid := []struct {
		name string
		vol  ToolVolume
	}{
		{"empty source", ToolVolume{Source: "", Target: "/opt/tools"}},
		{"empty target", ToolVolume{Source: "/opt/tools", Target: ""}},
		{"relative source", ToolVolume{Source: "opt/tools", Target: "/opt/tools"}},
		{"relative target", ToolVolume{Source: "/opt/tools", Target: "opt/tools"}},
		{"root source", ToolVolume{Source: "/", Target: "/opt/tools"}},
		{"root target", ToolVolume{Source: "/opt/tools", Target: "/"}},
		{"dotdot in source", ToolVolume{Source: "/opt/../etc", Target: "/opt/tools"}},
		{"dotdot in target", ToolVolume{Source: "/opt/tools", Target: "/opt/../etc/passwd"}},
		{"dot in source", ToolVolume{Source: "/opt/./tools", Target: "/opt/tools"}},
		{"dot in target", ToolVolume{Source: "/opt/tools", Target: "/opt/./tools"}},
		{"double slash in source", ToolVolume{Source: "/opt//tools", Target: "/opt/tools"}},
		{"trailing slash in target", ToolVolume{Source: "/opt/tools", Target: "/opt/tools/"}},
		{"nul in source", ToolVolume{Source: "/opt/tools\x00x", Target: "/opt/tools"}},
		{"nul in target", ToolVolume{Source: "/opt/tools", Target: "/opt/tools\x00x"}},
		{"newline in target", ToolVolume{Source: "/opt/tools", Target: "/opt/tools\n"}},
		{"colon rw smuggling in target", ToolVolume{Source: "/opt/tools", Target: "/opt/tools:rw"}},
		{"colon smuggling in source", ToolVolume{Source: "/host:/etc/passwd:rw", Target: "/opt/tools"}},
		// capabilities.spec.md §5.1.2 reserved paths and ancestors:
		{"reserved home ancestor", ToolVolume{Source: "/opt/tools", Target: "/home"}},
		{"reserved home/debian ancestor", ToolVolume{Source: "/opt/tools", Target: "/home/debian"}},
		{"reserved etc ancestor", ToolVolume{Source: "/opt/tools", Target: "/etc"}},
		{"reserved .grain dir", ToolVolume{Source: "/opt/tools", Target: "/home/debian/.grain"}},
		{"reserved .grain child", ToolVolume{Source: "/opt/tools", Target: "/home/debian/.grain/capability-ports"}},
		{"reserved .grain/bin dir", ToolVolume{Source: "/opt/tools", Target: "/home/debian/.grain/bin"}},
		{"reserved .grain/bin/grain", ToolVolume{Source: "/opt/tools", Target: "/home/debian/.grain/bin/grain"}},
		{"reserved .grain/bin nested", ToolVolume{Source: "/opt/tools", Target: "/home/debian/.grain/bin/sub/tool"}},
		{"reserved .claude", ToolVolume{Source: "/opt/tools", Target: "/home/debian/.claude/settings.json"}},
		{"reserved .claude.json", ToolVolume{Source: "/opt/tools", Target: "/home/debian/.claude.json"}},
		{"reserved .codex", ToolVolume{Source: "/opt/tools", Target: "/home/debian/.codex"}},
		{"reserved .gemini", ToolVolume{Source: "/opt/tools", Target: "/home/debian/.gemini/config"}},
		{"reserved .bashrc", ToolVolume{Source: "/opt/tools", Target: "/home/debian/.bashrc"}},
		{"reserved .bash_profile", ToolVolume{Source: "/opt/tools", Target: "/home/debian/.bash_profile"}},
		{"reserved .profile", ToolVolume{Source: "/opt/tools", Target: "/home/debian/.profile"}},
		{"reserved .git-credentials", ToolVolume{Source: "/opt/tools", Target: "/home/debian/.git-credentials"}},
		{"reserved .gitconfig", ToolVolume{Source: "/opt/tools", Target: "/home/debian/.gitconfig"}},
		{"reserved .github-sandbox-token", ToolVolume{Source: "/opt/tools", Target: "/home/debian/.github-sandbox-token"}},
		{"reserved /etc/sudoers", ToolVolume{Source: "/opt/tools", Target: "/etc/sudoers"}},
		{"reserved /etc/sudoers.d", ToolVolume{Source: "/opt/tools", Target: "/etc/sudoers.d/custom"}},
		{"reserved /etc/passwd", ToolVolume{Source: "/opt/tools", Target: "/etc/passwd"}},
		{"reserved /etc/shadow", ToolVolume{Source: "/opt/tools", Target: "/etc/shadow"}},
		{"reserved /etc/group", ToolVolume{Source: "/opt/tools", Target: "/etc/group"}},
		{"reserved /etc/ld.so.preload", ToolVolume{Source: "/opt/tools", Target: "/etc/ld.so.preload"}},
		{"reserved /etc/profile.d", ToolVolume{Source: "/opt/tools", Target: "/etc/profile.d/tools.sh"}},
		{"reserved /etc/cron.d", ToolVolume{Source: "/opt/tools", Target: "/etc/cron.d/job"}},
		{"reserved /etc/crontab", ToolVolume{Source: "/opt/tools", Target: "/etc/crontab"}},
		{"reserved /proc", ToolVolume{Source: "/opt/tools", Target: "/proc"}},
		{"reserved /sys", ToolVolume{Source: "/opt/tools", Target: "/sys/fs"}},
		{"reserved /dev", ToolVolume{Source: "/opt/tools", Target: "/dev/null"}},
		{"reserved /boot", ToolVolume{Source: "/opt/tools", Target: "/boot/vmlinuz"}},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateToolVolume(tc.vol); err == nil {
				t.Errorf("ValidateToolVolume(%+v) = nil, want error", tc.vol)
			}
		})
	}

	dupErr := ValidateToolVolumes([]ToolVolume{
		{Source: "/opt/a", Target: "/opt/tools"},
		{Source: "/opt/b", Target: "/opt/tools"},
	})
	if dupErr == nil || !strings.Contains(dupErr.Error(), "duplicate") {
		t.Errorf("ValidateToolVolumes(duplicate target) = %v, want duplicate error", dupErr)
	}
}

func TestSandboxImageMerge(t *testing.T) {
	t.Parallel()

	if got, err := MergeSandboxImage(nil); err != nil || got != "" {
		t.Fatalf("MergeSandboxImage(nil) = %q, %v; want \"\", nil", got, err)
	}
	if got, err := MergeSandboxImage([]string{"", ""}); err != nil || got != "" {
		t.Fatalf("MergeSandboxImage(empty strings) = %q, %v; want \"\", nil", got, err)
	}
	if got, err := MergeSandboxImage([]string{"", "kcc-sandbox:local", ""}); err != nil || got != "kcc-sandbox:local" {
		t.Fatalf("MergeSandboxImage(single) = %q, %v; want kcc-sandbox:local, nil", got, err)
	}
	if got, err := MergeSandboxImage([]string{"kcc-sandbox:local", "kcc-sandbox:local"}); err != nil || got != "kcc-sandbox:local" {
		t.Fatalf("MergeSandboxImage(identical) = %q, %v; want kcc-sandbox:local, nil", got, err)
	}

	// Conflicting distinct non-empty sandbox_image values across grants must fail cleanly.
	_, err := MergeSandboxImage([]string{"kcc-sandbox:local", "other-sandbox:v2"})
	if err == nil {
		t.Fatal("MergeSandboxImage(conflicting) = nil, want conflict error")
	}
	for _, want := range []string{"conflicting", "kcc-sandbox:local", "other-sandbox:v2"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("conflict error %q does not mention %q", err, want)
		}
	}

	// Invalid refs (including digest-less grain/... or whitespace) fail validation.
	for _, bad := range []string{"   ", "grain/sandbox:latest", "bad image ref"} {
		if _, err := MergeSandboxImage([]string{bad}); err == nil {
			t.Errorf("MergeSandboxImage(%q) = nil, want validation error", bad)
		}
	}
}

func TestRequiredToolsPreflight(t *testing.T) {
	t.Parallel()

	if got, err := BuildRequiredToolsPreflight(nil, "kcc-sandbox:local"); err != nil || got != "" {
		t.Fatalf("BuildRequiredToolsPreflight(nil) = %q, %v; want \"\", nil", got, err)
	}

	// Invalid executable names must be refused before generating any script.
	for _, bad := range []string{
		"",
		".",
		"..",
		"bad tool",
		"/usr/bin/kubectl",
		"kubectl;rm",
		"$(id)",
		"`id`",
		"tool\nnext",
		strings.Repeat("a", 65),
	} {
		if _, err := BuildRequiredToolsPreflight([]string{bad}, "kcc-sandbox:local"); err == nil {
			t.Errorf("BuildRequiredToolsPreflight(%q) = nil, want error", bad)
		}
	}
	if _, err := BuildRequiredToolsPreflight([]string{"go"}, "bad\x00image"); err == nil {
		t.Error("BuildRequiredToolsPreflight with NUL in image = nil, want error")
	}

	tools := []string{"gcloud", "kubectl", "gke-gcloud-auth-plugin", "go", "go"}
	script, err := BuildRequiredToolsPreflight(tools, "kcc-sandbox:local")
	if err != nil {
		t.Fatalf("BuildRequiredToolsPreflight: %v", err)
	}
	if !strings.HasPrefix(script, "#!/bin/sh\n") {
		t.Errorf("preflight script missing POSIX shebang:\n%s", script)
	}

	runPreflight := func(t *testing.T, script string, present []string) (int, string, string) {
		t.Helper()
		binDir := t.TempDir()
		for _, name := range present {
			writeExecutableStub(t, filepath.Join(binDir, name), "#!/bin/sh\nexit 0\n")
		}
		scriptPath := filepath.Join(t.TempDir(), "preflight.sh")
		writeExecutableStub(t, scriptPath, script)
		cmd := exec.Command("/bin/sh", scriptPath)
		cmd.Env = []string{"PATH=" + binDir}
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		code := 0
		if err != nil {
			if exitErr, ok := err.(*exec.ExitError); ok {
				code = exitErr.ExitCode()
			} else {
				t.Fatalf("running preflight script: %v", err)
			}
		}
		return code, stdout.String(), stderr.String()
	}

	// All required tools present -> exits 0 silently.
	code, stdout, stderr := runPreflight(t, script, []string{"gcloud", "kubectl", "gke-gcloud-auth-plugin", "go"})
	if code != 0 || stdout != "" || stderr != "" {
		t.Fatalf("all tools present: exit=%d stdout=%q stderr=%q, want 0/empty/empty", code, stdout, stderr)
	}

	// Missing kubectl: exits non-zero naming kubectl and sandbox_image.
	code, _, stderr = runPreflight(t, script, []string{"gcloud", "gke-gcloud-auth-plugin", "go"})
	if code == 0 {
		t.Fatal("missing kubectl: preflight exited 0, want non-zero")
	}
	for _, want := range []string{"kubectl", "kcc-sandbox:local"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr %q does not mention %q", stderr, want)
		}
	}
	if strings.Contains(stderr, "gcloud,") {
		t.Errorf("stderr %q falsely reports present tools as missing", stderr)
	}

	// Multiple missing tools: reports ALL missing tools in one run without stopping early.
	code, _, stderr = runPreflight(t, script, []string{"gcloud"})
	if code == 0 {
		t.Fatal("multiple missing tools: preflight exited 0, want non-zero")
	}
	for _, want := range []string{"kubectl", "gke-gcloud-auth-plugin", "go", "kcc-sandbox:local"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr %q does not mention %q", stderr, want)
		}
	}

	// Empty image falls back cleanly to "(default)".
	defaultScript, err := BuildRequiredToolsPreflight([]string{"kubectl"}, "")
	if err != nil {
		t.Fatalf("BuildRequiredToolsPreflight(empty image): %v", err)
	}
	code, _, stderr = runPreflight(t, defaultScript, nil)
	if code == 0 || !strings.Contains(stderr, "kubectl") || !strings.Contains(stderr, "(default)") {
		t.Fatalf("empty image preflight: exit=%d stderr=%q, want non-zero naming kubectl and (default)", code, stderr)
	}
}

func TestShapeDefaultsAndOverrides(t *testing.T) {
	t.Parallel()

	if !(Shape{}).IsZero() {
		t.Error("zero Shape reported IsZero() == false")
	}
	if (Shape{Image: "kcc-sandbox:local"}).IsZero() {
		t.Error("Shape with Image reported IsZero() == true")
	}
	if (Shape{ToolVolumes: []ToolVolume{{Source: "/opt/a", Target: "/opt/a"}}}).IsZero() {
		t.Error("Shape with ToolVolumes reported IsZero() == true")
	}

	def := Shape{
		CPUs:          4,
		MemoryMB:      4096,
		DiskGB:        20,
		NetworkAccess: model.NetworkOpen,
		Image:         "default-img:v1",
		ToolVolumes:   []ToolVolume{{Source: "/opt/default", Target: "/opt/default"}},
	}
	got := (Shape{CPUs: 2}).orDefault(def)
	if got.Image != "default-img:v1" || len(got.ToolVolumes) != 1 || got.ToolVolumes[0].Target != "/opt/default" {
		t.Fatalf("orDefault did not carry default Image/ToolVolumes: %+v", got)
	}
	// Mutating the resolved ToolVolumes must not mutate def's slice.
	got.ToolVolumes[0].Target = "/opt/mutated"
	if def.ToolVolumes[0].Target != "/opt/default" {
		t.Fatal("orDefault aliased def.ToolVolumes")
	}

	custom := Shape{
		Image:       "kcc-sandbox:local",
		ToolVolumes: []ToolVolume{{Source: "/opt/sdk", Target: "/opt/sdk"}},
	}
	merged := custom.AtLeast(def)
	if merged.CPUs != 4 || merged.Image != "kcc-sandbox:local" || len(merged.ToolVolumes) != 1 || merged.ToolVolumes[0].Target != "/opt/sdk" {
		t.Fatalf("AtLeast did not preserve custom Image/ToolVolumes: %+v", merged)
	}

	// sessionSandboxKey must distinguish different per-run images and tool volumes.
	task := model.Task{Target: &model.RepoRef{Owner: "acme", Name: "kcc"}, Base: "main"}
	baseKey := sessionSandboxKey(Shape{NetworkAccess: model.NetworkOpen}, task, nil)
	imgKey := sessionSandboxKey(Shape{NetworkAccess: model.NetworkOpen, Image: "kcc-sandbox:local"}, task, nil)
	volKey := sessionSandboxKey(Shape{NetworkAccess: model.NetworkOpen, ToolVolumes: []ToolVolume{{Source: "/opt/sdk", Target: "/opt/sdk"}}}, task, nil)
	if imgKey == baseKey {
		t.Error("sessionSandboxKey did not change when Shape.Image was set")
	}
	if volKey == baseKey {
		t.Error("sessionSandboxKey did not change when Shape.ToolVolumes was set")
	}
}

func TestShapeUnsupportedBackends(t *testing.T) {
	t.Parallel()

	shapes := []struct {
		name  string
		shape Shape
		want  string
	}{
		{"custom image", Shape{Image: "kcc-sandbox:local"}, "sandbox_image"},
		{"tool volumes", Shape{ToolVolumes: []ToolVolume{{Source: "/opt/sdk", Target: "/opt/sdk"}}}, "tool_volumes"},
		{
			"both",
			Shape{Image: "kcc-sandbox:local", ToolVolumes: []ToolVolume{{Source: "/opt/sdk", Target: "/opt/sdk"}}},
			"sandbox_image",
		},
	}

	hostDir := t.TempDir()
	host := NewHostSandboxes(hostDir)
	granule := NewGranuleSandboxes(GranuleConfig{})
	k8s := NewK8sSandboxes(K8sConfig{})
	k8sGranule := NewK8sGranuleSandboxes(K8sGranuleConfig{})

	backends := []struct {
		name    string
		pool    Sandboxes
		wantMsg string
	}{
		{"host", host, "host-directory"},
		{"granule", granule, "granule VM"},
		{"k8s", k8s, "Kubernetes pod"},
		{"k8s-granule", k8sGranule, "Kubernetes granule VM"},
	}

	for _, b := range backends {
		for _, tc := range shapes {
			t.Run(b.name+"/"+tc.name, func(t *testing.T) {
				_, err := b.pool.Acquire(t.Context(), "t1-1", tc.shape)
				if err == nil {
					t.Fatalf("%s.Acquire(%+v) succeeded, want unsupported error", b.name, tc.shape)
				}
				for _, want := range []string{"not yet supported", tc.want, b.wantMsg} {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("%s.Acquire error %q does not mention %q", b.name, err, want)
					}
				}
			})
		}
	}

	// HostSandboxes must fail before creating the sandbox directory.
	if entries, err := os.ReadDir(hostDir); err != nil || len(entries) != 0 {
		t.Errorf("HostSandboxes created %v on refused Acquire (err=%v)", entries, err)
	}
}
